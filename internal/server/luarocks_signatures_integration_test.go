//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock LuaRocks signs what it uploads with gpg and verifies what it installs
// (ADR 0209). A publisher uploads words and greeter, which requires words,
// with luarocks upload --sign, and plain unsigned. A consumer whose keyring
// holds the publisher's key installs greeter with luarocks install --verify
// from the hosted repository, a group over it, a proxy of it and a replica of
// it in another tenant, each signature checked by gpg against the exact rock
// served. Without the key, or for the unsigned rock, --verify fails. A
// signature over other bytes is refused at upload, publishing nothing; plain
// is signed later, once; a proxy refuses a remote signature that names other
// bytes; and a denial of a signature or of the file it signs withdraws it.
func TestLuaRocksSignaturesWithStockLuaRocksAndGPG(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required by luarocks --sign and --verify; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "rocks-signatures-replica", false, false)
	defer done()
	const hosted, group, proxy, forged = "rocks", "rocks-all", "rocks-remote", "rocks-forged"
	p.repositories(hosted, store.LuaRocksFormat)
	originURL := p.base + "/luarocks/" + hosted
	p.s.UpstreamCredentials[p.source.Tenant+"/rocks-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	remote := func(name string) store.Repository {
		return store.Repository{Name: name, Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "rocks-origin"},
				// A cratectl origin marks downloads no-store.
				Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}}}
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: group, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{hosted}}},
		remote(proxy), remote(forged))

	runGPG := gpgRunner(t, gpg)
	publisher, verifier, keyID := luaRocksSigningKeys(t, gpg)
	stranger, rogue := gpgHome(t, "s"), gpgHome(t, "r")
	runGPG(rogue, "--quick-gen-key", "Rogue Publisher <rogue@example.invalid>", "ed25519", "sign", "1d")

	private := t.TempDir()
	home := filepath.Join(private, "home")
	if err := os.MkdirAll(filepath.Join(home, ".luarocks"), 0700); err != nil {
		t.Fatal(err)
	}
	configured := func(key string) string {
		cmd := exec.Command(luarocks, "config", key)
		cmd.Env = []string{"PATH=" + filepath.Dir(luarocks) + ":/usr/bin:/bin", "HOME=" + home}
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	luaVersion := configured("lua_version")
	lua := configured("variables.LUA")
	if lua == "" {
		lua = filepath.Join(configured("variables.LUA_BINDIR"), configured("lua_interpreter"))
	}
	if !regexp.MustCompile(`^5\.[1-9]$`).MatchString(luaVersion) || !filepath.IsAbs(lua) {
		t.Fatal("stock luarocks names no Lua interpreter; integration never silently skips", luaVersion, lua)
	}
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), filepath.Dir(gpg), "/usr/bin", "/bin"}, ":")
	runs := 0
	run := func(keyring, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		cache := filepath.Join(private, "cache", strconv.Itoa(runs))
		config := "variables = { WGET = " + luaString(filepath.Join(private, "no-wget")) + ", CURL = " + luaString(curl) + ", GPG = " + luaString(gpg) + " }\nlocal_cache = " + luaString(cache) + "\n"
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "GNUPGHOME=" + keyring, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run(verifier, private, "--version")
	gpgVersion := strings.SplitN(string(runGPG(verifier, "--version")), "\n", 2)[0]
	t.Logf("stock %s; %s", strings.ReplaceAll(strings.TrimSpace(version), "\n", " "), gpgVersion)

	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	rockspecIn := func(dir, name, version, module, dependency string) string {
		t.Helper()
		upstreamVersion := strings.Split(version, "-")[0]
		archive := filepath.Join(dir, name+"-"+upstreamVersion+".tar.gz")
		writeTarGz(t, archive, map[string]string{name + "-" + upstreamVersion + "/src/" + name + ".lua": module})
		dependencies := `"lua >= 5.1"`
		if dependency != "" {
			dependencies += `, "` + dependency + `"`
		}
		spec := "package = \"" + name + "\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"" + name + "-" + upstreamVersion +
			"\",\n}\ndescription = {\n   summary = \"cratectl " + name + " signature proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   " +
			dependencies + ",\n}\nbuild = {\n   type = \"builtin\",\n   modules = {\n      [\"" + name + "\"] = \"src/" + name + ".lua\",\n   },\n}\n"
		file := filepath.Join(dir, name+"-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	rockspec := func(name, module, dependency string) string {
		return rockspecIn(work, name, "1.0-1", module, dependency)
	}
	signed := map[string]string{
		"words":   rockspec("words", "return { punct = \"!\" }\n", ""),
		"greeter": rockspec("greeter", "local words = require(\"words\")\nreturn { greet = function() return \"Hello, signed\" .. words.punct end }\n", "words >= 1.0"),
	}
	for _, name := range []string{"words", "greeter"} {
		if out, err := run(publisher, work, "upload", "--sign", "--server="+originURL, "--temp-key="+p.sourceOwner, signed[name]); err != nil || !strings.Contains(out, "Signed packed rock") {
			t.Fatal("upload --sign", name, err, out)
		}
	}
	if out, err := run(publisher, work, "upload", "--server="+originURL, "--temp-key="+p.sourceOwner, rockspec("plain", "return { plain = true }\n", "")); err != nil {
		t.Fatal("upload plain", err, out)
	}

	// The hosted repository serves each signature luarocks wrote, bound to
	// the file it signs.
	get := func(s *Server, token, path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, http.MethodGet, path, nil, "")
	}
	for _, file := range []string{"words-1.0-1.rockspec", "words-1.0-1.src.rock", "greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock"} {
		w := get(p.s, p.sourceOwner, "/luarocks/"+hosted+"/"+file+".asc")
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), mustRead(t, filepath.Join(work, file+".asc"))) {
			t.Fatal("served signature", file, w.Code, w.Body.String())
		}
	}
	if w := get(p.s, p.sourceOwner, "/luarocks/"+hosted+"/plain-1.0-1.src.rock.asc"); w.Code != 404 {
		t.Fatal("a signature for an unsigned rock", w.Code, w.Body.String())
	}
	// luarocks install --verify checks the rock it installs; gpg checks the
	// served rockspec's signature.
	served := filepath.Join(private, "served")
	if err := os.MkdirAll(served, 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.rockspec.asc"} {
		if err := os.WriteFile(filepath.Join(served, file), get(p.s, p.sourceOwner, "/luarocks/"+hosted+"/"+file).Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runGPG(verifier, "--verify", filepath.Join(served, "greeter-1.0-1.rockspec.asc"), filepath.Join(served, "greeter-1.0-1.rockspec"))
	record, err := p.s.DB.Artifact(context.Background(), p.source, hosted, "greeter-1.0-1.src.rock.asc")
	var sig store.LuaRockSignature
	if err == nil {
		sig, err = store.ValidateLuaRockSignatureArtifact(record)
	}
	if err != nil || sig.KeyID != keyID || sig.Signs != p.artifacts(hosted)["greeter-1.0-1.src.rock"] {
		t.Fatal("signature record", err, sig, keyID)
	}

	endpoint := func(base, repo, token string) string {
		u, err := url.Parse(base + "/luarocks/" + repo)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("rocks", token)
		return u.String()
	}
	installs := 0
	install := func(keyring, server, rock string, verify bool) (string, string, error) {
		installs++
		tree := filepath.Join(private, "tree", strconv.Itoa(installs))
		args := []string{"--tree=" + tree, "install"}
		if verify {
			args = append(args, "--verify")
		}
		out, err := run(keyring, private, append(args, "--only-server="+server, rock)...)
		return tree, out, err
	}
	greets := func(tree string) bool {
		cmd := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("greeter").greet())`)
		cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
		greeting, err := cmd.CombinedOutput()
		return err == nil && string(greeting) == "Hello, signed!"
	}
	verified := func(name, server string) {
		t.Helper()
		tree, out, err := install(verifier, server, "greeter", true)
		if err != nil || strings.Count(out, "Good signature") < 2 || !greets(tree) {
			t.Fatal("install --verify", name, err, out)
		}
	}
	hostedURL := endpoint(p.base, hosted, p.sourceOwner)
	verified("hosted", hostedURL)
	if _, out, err := install(stranger, hostedURL, "greeter", true); err == nil || !strings.Contains(out, "Failed signature verification") {
		t.Fatal("install --verify without the publisher's key", err, out)
	}
	if _, out, err := install(verifier, hostedURL, "plain", true); err == nil || !strings.Contains(out, "Could not fetch signature file") {
		t.Fatal("install --verify of an unsigned rock", err, out)
	}
	if _, out, err := install(verifier, hostedURL, "plain", false); err != nil {
		t.Fatal("install of an unsigned rock without --verify", err, out)
	}
	verified("group", endpoint(p.base, group, p.sourceOwner))

	// A proxy fills each signature after the file it signs, with the origin's
	// bytes; a remote rock without a signature has none.
	verified("proxy", endpoint(p.base, proxy, p.sourceOwner))
	cached := func(repo, path string) string {
		a, err := p.s.DB.LuaRocksProxyCached(context.Background(), p.source, repo, path)
		if err != nil {
			return ""
		}
		return a.Digest
	}
	origin := p.artifacts(hosted)
	for _, file := range []string{"words-1.0-1.src.rock.asc", "greeter-1.0-1.src.rock.asc"} {
		if digest := cached(proxy, file); digest == "" || digest != origin[file] {
			t.Fatal("the proxy cached another signature", file, digest, origin[file])
		}
	}
	if _, out, err := install(verifier, endpoint(p.base, proxy, p.sourceOwner), "plain", true); err == nil || !strings.Contains(out, "Could not fetch signature file") {
		t.Fatal("install --verify of an unsigned rock through the proxy", err, out)
	}
	// A remote that answers greeter's signature for words' rock is refused.
	forgedPath := "/luarocks/" + hosted + "/words-1.0-1.src.rock.asc"
	greeterSignature := mustRead(t, filepath.Join(work, "greeter-1.0-1.src.rock.asc"))
	intercept := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != forgedPath {
			return false
		}
		_, _ = w.Write(greeterSignature)
		return true
	}
	p.intercept.Store(&intercept)
	if _, out, err := install(verifier, endpoint(p.base, forged, p.sourceOwner), "greeter", true); err == nil || !strings.Contains(out, "Could not fetch signature file") {
		t.Fatal("install --verify through a proxy whose remote forged a signature", out)
	}
	p.intercept.Store(nil)
	if cached(forged, "words-1.0-1.src.rock") == "" {
		t.Fatal("the forged proxy did not cache the rock it was asked for")
	}
	if digest := cached(forged, "words-1.0-1.src.rock.asc"); digest != "" {
		t.Fatal("a proxy kept a signature naming other bytes", digest)
	}

	// A signature binds exactly the bytes uploaded with it.
	form := func(method string, files map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for field, file := range files {
			part, err := mw.CreateFormFile(field, filepath.Base(file))
			if err == nil {
				_, err = part.Write(mustRead(t, file))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/luarocks/"+hosted+"/api/1/"+p.sourceOwner+"/"+method, &body)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		p.s.ServeHTTP(w, r)
		return w
	}
	other := rockspec("other", "return { other = true }\n", "")
	if w := form("upload", map[string]string{"rockspec_file": other, "rockspec_sig": filepath.Join(work, "words-1.0-1.rockspec.asc")}); w.Code != 422 ||
		!strings.Contains(w.Body.String(), "detached signature") {
		t.Fatal("a signature over other bytes", w.Code, w.Body.String())
	}
	if _, ok := p.artifacts(hosted)["other-1.0-1.rockspec"]; ok {
		t.Fatal("a refused signature's rockspec was published")
	}
	// plain, published unsigned, is signed later, once.
	plainSpec, plainRock := filepath.Join(work, "plain-1.0-1.rockspec"), filepath.Join(work, "plain-1.0-1.src.rock")
	for _, file := range []string{plainSpec, plainRock} {
		runGPG(publisher, "--armor", "--output", file+".asc", "--detach-sign", file)
	}
	w := form("upload", map[string]string{"rockspec_file": plainSpec, "rockspec_sig": plainSpec + ".asc"})
	var uploaded struct {
		Version struct {
			ID int64 `json:"id"`
		} `json:"version"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &uploaded) != nil || uploaded.Version.ID == 0 {
		t.Fatal("sign a published rockspec", w.Code, w.Body.String())
	}
	rockMethod := "upload_rock/" + strconv.FormatInt(uploaded.Version.ID, 10)
	if w := form(rockMethod, map[string]string{"rock_file": plainRock, "rock_sig": plainRock + ".asc"}); w.Code != 200 {
		t.Fatal("sign a published rock", w.Code, w.Body.String())
	}
	if _, out, err := install(verifier, hostedURL, "plain", true); err != nil || !strings.Contains(out, "Good signature") {
		t.Fatal("install --verify of a rock signed later", err, out)
	}
	resigned := filepath.Join(private, "plain-1.0-1.src.rock.asc")
	runGPG(rogue, "--armor", "--output", resigned, "--detach-sign", plainRock)
	if w := form(rockMethod, map[string]string{"rock_file": plainRock, "rock_sig": resigned}); w.Code != 409 {
		t.Fatal("a second signature for a signed rock", w.Code, w.Body.String())
	}

	// A replica in another tenant carries the signatures.
	if got := p.replicate(hosted); got["copied"] != 12 {
		t.Fatal("first pass copies six files and their signatures", got)
	}
	replicaURL := endpoint(p.rbase, hosted, p.replicaReader)
	verified("replica", replicaURL)
	if _, out, err := install(verifier, replicaURL, "plain", true); err != nil {
		t.Fatal("install --verify of the later-signed rock from the replica", err, out)
	}

	// Denying a signature withdraws it, not the rock; denying a rock
	// withdraws its signature too.
	words := "words-1.0-1.src.rock.asc"
	p.deny(hosted, words, p.artifacts(hosted)[words])
	if w := get(p.s, p.sourceOwner, "/luarocks/"+hosted+"/"+words); w.Code != 403 {
		t.Fatal("a denied signature", w.Code, w.Body.String())
	}
	if _, out, err := install(verifier, hostedURL, "greeter", true); err == nil || !strings.Contains(out, "Could not fetch signature file") {
		t.Fatal("install --verify with a denied dependency signature", out)
	}
	if tree, out, err := install(verifier, hostedURL, "greeter", false); err != nil || !greets(tree) {
		t.Fatal("install without --verify after a signature denial", err, out)
	}
	if got := p.replicate(hosted); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := install(verifier, replicaURL, "greeter", true); err == nil || !strings.Contains(out, "Could not fetch signature file") {
		t.Fatal("install --verify from the replica with a withdrawn signature", out)
	}
	p.deny(hosted, "plain-1.0-1.src.rock", p.artifacts(hosted)["plain-1.0-1.src.rock"])
	if w := get(p.s, p.sourceOwner, "/luarocks/"+hosted+"/plain-1.0-1.src.rock.asc"); w.Code != 403 {
		t.Fatal("the signature of a denied rock", w.Code, w.Body.String())
	}

	// Retention retires a version's signatures with its files.
	const kept = "rocks-kept"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: kept, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"})
	again := filepath.Join(private, "again")
	if err := os.MkdirAll(again, 0700); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.0-1", "1.1-1"} {
		spec := rockspecIn(again, "words", version, "return { punct = \"!\", version = \""+version+"\" }\n", "")
		if out, err := run(publisher, again, "upload", "--sign", "--server="+p.base+"/luarocks/"+kept, "--temp-key="+p.sourceOwner, spec); err != nil {
			t.Fatal("upload --sign to the retained repository", version, err, out)
		}
	}
	items, progress := retainWith(t, p.s, p.ownerDSN, p.sourceOwner, p.source, kept,
		store.RetentionSettings{MinAgeSeconds: 60, KeepLast: 1, Enabled: true, Reason: "Keep the newest version"})
	for file, status := range map[string]string{"words-1.0-1.rockspec.asc": "eligible", "words-1.0-1.src.rock.asc": "eligible",
		"words-1.1-1.rockspec.asc": "newest", "words-1.1-1.src.rock.asc": "newest"} {
		if items[file].Status != status {
			t.Fatal("retention plan", file, items)
		}
	}
	if progress["retired"] != int64(4) {
		t.Fatal("retention retires the old version's two files and two signatures", progress)
	}
	if w := get(p.s, p.sourceOwner, "/luarocks/"+kept+"/words-1.0-1.src.rock.asc"); w.Code == 200 {
		t.Fatal("a retired version's signature is served", w.Code)
	}
	if _, out, err := install(verifier, endpoint(p.base, kept, p.sourceOwner), "words", true); err != nil || !strings.Contains(out, "words 1.1-1") {
		t.Fatal("install --verify of the kept version", err, out)
	}
}

// gpgHome makes a private gpg home at a short path, since gpg keeps its
// sockets there, and stops its daemons when the test ends.
func gpgHome(t *testing.T, name string) string {
	t.Helper()
	home, err := os.MkdirTemp("", "lr"+name)
	if err != nil || os.Chmod(home, 0700) != nil {
		t.Fatal("gpg home", err)
	}
	t.Cleanup(func() {
		if gpgconf, err := exec.LookPath("gpgconf"); err == nil {
			_ = exec.Command(gpgconf, "--homedir", home, "--kill", "all").Run()
		}
		_ = os.RemoveAll(home)
	})
	return home
}

// gpgRunner runs stock gpg in batch mode against one home.
func gpgRunner(t *testing.T, gpg string) func(home string, args ...string) []byte {
	return func(home string, args ...string) []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(gpg, append([]string{"--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}, &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("gpg", args, err, stderr.String())
		}
		return out.Bytes()
	}
}

// luaRocksSigningKeys makes a publisher home holding a fresh Ed25519 signing
// key, as luarocks upload --sign uses, and a verifier home holding only its
// public key, as luarocks install --verify uses. It returns the key's ID.
func luaRocksSigningKeys(t *testing.T, gpg string) (string, string, string) {
	t.Helper()
	runGPG := gpgRunner(t, gpg)
	publisher, verifier := gpgHome(t, "p"), gpgHome(t, "v")
	runGPG(publisher, "--quick-gen-key", "Rock Publisher <publisher@example.invalid>", "ed25519", "sign", "1d")
	public := runGPG(publisher, "--armor", "--export", "publisher@example.invalid")
	keyID, err := crypt.OpenPGPKeyID(public)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "publisher.asc")
	if err := os.WriteFile(keyFile, public, 0600); err != nil {
		t.Fatal(err)
	}
	runGPG(verifier, "--import", keyFile)
	return publisher, verifier, keyID
}
