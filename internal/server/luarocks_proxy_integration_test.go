//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/luarock"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock luarocks installs, searches and runs a dependency graph through a
// LuaRocks proxy of a remote server with the remote's exact bytes. The
// remote's Lua manifest is read without running it. A rockspec naming another
// rock, a source rock that is not a valid zip and one carrying a different
// rockspec are never listed until the remote serves verifying bytes, and a
// remote that later serves other bytes cannot replace a cached file. Denial,
// deletion and review withdraw versions, cached versions install with the
// remote down, and uploads and another tenant fail closed.
func TestLuaRocksProxyWithStockLuaRocksVerifiesRocksAcrossPolicyAndOutage(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy, review = "cratectl-rocks-origin", "cratectl-rocks-proxy", "cratectl-rocks-proxy-review"
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("rocks-proxy-reader"), provision("rocks-proxy-origin")

	// The remote is a hosted repository behind an origin path that answers
	// without cratectl's private cache headers, and can go offline or answer
	// other bytes for a path.
	const originBase = "/origin/"
	var offline atomic.Bool
	var foreignAuth atomic.Int64
	var static atomic.Pointer[map[string][]byte]
	static.Store(&map[string][]byte{})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if body, ok := (*static.Load())[rest]; ok {
			_, _ = w.Write(body)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/luarocks/" + origin + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			switch k {
			case "Cache-Control", "Pragma", "Expires", "Content-Length":
			default:
				w.Header()[k] = v
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "rocks-proxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: review, Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	endpoint := func(name string) string { return server.URL + "/luarocks/" + name }
	withToken := func(name, token string) string {
		u, err := url.Parse(endpoint(name))
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("rocks", token)
		return u.String()
	}

	// Each command runs with a private home, a fresh download cache and curl
	// as the downloader, so manifests are never served from an earlier run.
	private := t.TempDir()
	home := filepath.Join(private, "home")
	if err := os.MkdirAll(filepath.Join(home, ".luarocks"), 0700); err != nil {
		t.Fatal(err)
	}
	configured := func(key string) string {
		t.Helper()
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
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), "/usr/bin", "/bin"}, ":")
	runs := 0
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		cache := filepath.Join(private, "cache", strconv.Itoa(runs))
		config := "variables = { WGET = " + luaString(filepath.Join(private, "no-wget")) + ", CURL = " + luaString(curl) + " }\nlocal_cache = " + luaString(cache) + "\n"
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	version, err := run(private, "--version")
	if err != nil {
		t.Fatal("luarocks --version", err, version)
	}
	t.Logf("stock %s; lua_version %s at %s", strings.ReplaceAll(strings.TrimSpace(version), "\n", " "), luaVersion, lua)

	work := filepath.Join(private, "work")
	rock := func(name, version, module, dependency string) string {
		t.Helper()
		if err := os.MkdirAll(work, 0700); err != nil {
			t.Fatal(err)
		}
		upstreamVersion := strings.Split(version, "-")[0]
		archive := filepath.Join(work, name+"-"+upstreamVersion+".tar.gz")
		writeTarGz(t, archive, map[string]string{name + "-" + upstreamVersion + "/src/" + name + ".lua": module})
		dependencies := `"lua >= 5.1"`
		if dependency != "" {
			dependencies += `, "` + dependency + `"`
		}
		spec := "package = \"" + name + "\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"" +
			name + "-" + upstreamVersion + "\",\n}\ndescription = {\n   summary = \"cratectl " + name + " proxy proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   " +
			dependencies + ",\n}\nbuild = {\n   type = \"builtin\",\n   modules = {\n      [\"" + name + "\"] = \"src/" + name + ".lua\",\n   },\n}\n"
		file := filepath.Join(work, name+"-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	publish := func(spec string) {
		t.Helper()
		out, err := run(work, "upload", "--server="+endpoint(origin), "--temp-key="+owner, spec)
		if err != nil || !strings.Contains(out, "Done: "+endpoint(origin)+"/") {
			t.Fatal("upload", filepath.Base(spec), err, out)
		}
	}
	bytesOf := func(file string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(work, file))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	greeterModule := "local words = require(\"words\")\nreturn { greet = function() return \"Hello, registry\" .. words.punct end }\n"
	publish(rock("words", "1.0-1", "return { punct = \"!\" }\n", ""))
	publish(rock("words", "1.1-1", "return { punct = \"!!\" }\n", ""))
	publish(rock("greeter", "1.0-1", greeterModule, "words >= 1.0"))
	// words 1.3-1 is written now but published later; until then the remote
	// serves its rockspec with a source rock that is not a zip.
	words13 := rock("words", "1.3-1", "return { punct = \"!!!\" }\n", "")

	call := func(method, path, auth string, header ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if auth != "" {
			r.SetBasicAuth("rocks", auth)
		}
		for n := 0; n+1 < len(header); n += 2 {
			r.Header.Set(header[n], header[n+1])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	listed := func(repo, name string) []string {
		t.Helper()
		w := call("GET", "/luarocks/"+repo+"/manifest-"+luaVersion, reader)
		if w.Code != 200 {
			t.Fatal("manifest", repo, w.Code, w.Body.String())
		}
		rocks, err := luarock.ParseManifest(w.Body.Bytes(), 1000)
		if err != nil {
			t.Fatal("proxy manifest does not parse", err, w.Body.String())
		}
		versions := slices.Clone(rocks[name])
		slices.Sort(versions)
		return versions
	}
	expect := func(repo, name string, want ...string) {
		t.Helper()
		if got := listed(repo, name); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s lists %s %v, want %v", repo, name, got, want)
		}
	}
	trees := 0
	install := func(repo, token string, args ...string) (string, string, error) {
		trees++
		tree := filepath.Join(private, "tree", strconv.Itoa(trees))
		out, err := run(private, append([]string{"--tree=" + tree, "install", "--only-server=" + withToken(repo, token)}, args...)...)
		return tree, out, err
	}
	greet := func(tree string) string {
		t.Helper()
		cmd := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("greeter").greet())`)
		cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("lua", err, string(out))
		}
		return string(out)
	}
	installGreeter := func(repo, want string) {
		t.Helper()
		tree, out, err := install(repo, reader, "greeter")
		if err != nil {
			t.Fatal("install through", repo, err, out)
		}
		if got := greet(tree); got != want {
			t.Fatalf("greeter through %s printed %q, want %q", repo, got, want)
		}
	}
	held := func(file string, want []byte) {
		t.Helper()
		a, err := s.DB.ArtifactForPublication(ctx, admin, proxy, file)
		if err != nil || a.Digest != crypt.Digest(want) || a.Size != int64(len(want)) {
			t.Fatal("proxy does not hold the remote's exact bytes", file, err)
		}
	}

	// The proxy lists the remote's versions and installs the graph with the
	// remote's exact bytes.
	expect(proxy, "words", "1.0-1", "1.1-1")
	expect(proxy, "greeter", "1.0-1")
	installGreeter(proxy, "Hello, registry!!")
	if out, err := run(private, "search", "--only-server="+withToken(proxy, reader), "words"); err != nil || !strings.Contains(out, "1.1-1") || !strings.Contains(out, "1.0-1") {
		t.Fatal("search through the proxy", err, out)
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock", "words-1.1-1.rockspec", "words-1.1-1.src.rock"} {
		held(file, bytesOf(file))
	}
	for _, file := range []string{"words-1.0-1.rockspec", "words-1.0-1.src.rock"} {
		if w := call("GET", "/luarocks/"+proxy+"/"+file, reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf(file)) {
			t.Fatal("direct read through the proxy", file, w.Code)
		}
	}

	// A remote whose files do not verify: words 1.2-1's rockspec names
	// another rock, 1.3-1's source rock is not a zip, and 1.4-1's source rock
	// carries a different rockspec than the one the remote serves.
	zipOf := func(files map[string][]byte) []byte {
		t.Helper()
		var out bytes.Buffer
		z := zip.NewWriter(&out)
		for name, data := range files {
			f, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(data)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	spec14 := []byte("package = \"words\"\nversion = \"1.4-1\"\n")
	manifest, err := luarock.Manifest(map[string]map[string][]string{
		"words":   {"1.0-1": {"rockspec", "src"}, "1.1-1": {"rockspec", "src"}, "1.2-1": {"rockspec", "src"}, "1.3-1": {"rockspec", "src"}, "1.4-1": {"rockspec", "src"}},
		"greeter": {"1.0-1": {"rockspec", "src"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	broken := map[string][]byte{
		"manifest":             []byte(manifest),
		"words-1.2-1.rockspec": []byte("package = \"other\"\nversion = \"1.2-1\"\n"),
		"words-1.2-1.src.rock": zipOf(map[string][]byte{"words-1.2-1.rockspec": []byte("package = \"other\"\nversion = \"1.2-1\"\n")}),
		"words-1.3-1.rockspec": bytesOf("words-1.3-1.rockspec"),
		"words-1.3-1.src.rock": []byte("not a zip at all"),
		"words-1.4-1.rockspec": spec14,
		"words-1.4-1.src.rock": zipOf(map[string][]byte{"words-1.4-1.rockspec": append(append([]byte{}, spec14...), "-- tampered\n"...)}),
		// The remote serves 9.0-1 but its manifest does not offer it.
		"words-9.0-1.rockspec": []byte("package = \"words\"\nversion = \"9.0-1\"\n"),
	}
	static.Store(&broken)
	time.Sleep(1100 * time.Millisecond)
	expect(proxy, "words", "1.0-1", "1.1-1", "1.2-1", "1.3-1", "1.4-1")
	for _, file := range []string{"words-1.2-1.rockspec", "words-1.3-1.src.rock", "words-1.4-1.src.rock"} {
		if w := call("GET", "/luarocks/"+proxy+"/"+file, reader); w.Code == 200 {
			t.Fatal("a file that does not verify was served", file)
		}
	}
	expect(proxy, "words", "1.0-1", "1.1-1")
	if w := call("GET", "/luarocks/"+proxy+"/words-9.0-1.rockspec", reader); w.Code != 404 {
		t.Fatal("a file the remote manifest does not offer was served", w.Code)
	}
	installGreeter(proxy, "Hello, registry!!")
	// After the retry window they stay unlisted: they never verified.
	time.Sleep(2100 * time.Millisecond)
	expect(proxy, "words", "1.0-1", "1.1-1")
	for _, file := range []string{"words-1.3-1.src.rock", "words-1.4-1.src.rock"} {
		if _, err := s.DB.ArtifactForPublication(ctx, admin, proxy, file); err == nil {
			t.Fatal("a source rock that did not verify was cached", file)
		}
	}

	// Once the remote serves verifying bytes, a direct read refills 1.3-1
	// against the rockspec the proxy already holds.
	publish(words13)
	fixed := map[string][]byte{"manifest": []byte(manifest)}
	for k, v := range broken {
		if strings.HasPrefix(k, "words-1.2-1") || strings.HasPrefix(k, "words-1.4-1") {
			fixed[k] = v
		}
	}
	static.Store(&fixed)
	if w := call("GET", "/luarocks/"+proxy+"/words-1.3-1.src.rock", reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf("words-1.3-1.src.rock")) {
		t.Fatal("refill of a source rock that now verifies", w.Code, w.Body.String())
	}
	expect(proxy, "words", "1.0-1", "1.1-1", "1.3-1")
	installGreeter(proxy, "Hello, registry!!!")

	// A remote that later serves other bytes cannot replace cached files,
	// even when the client asks for a fresh copy.
	moved := map[string][]byte{"manifest": []byte(manifest),
		"words-1.0-1.rockspec": bytesOf("words-1.1-1.rockspec"), "words-1.0-1.src.rock": bytesOf("words-1.1-1.src.rock")}
	static.Store(&moved)
	time.Sleep(1100 * time.Millisecond)
	for _, file := range []string{"words-1.0-1.rockspec", "words-1.0-1.src.rock"} {
		for _, header := range [][]string{nil, {"Cache-Control", "no-cache"}} {
			if w := call("GET", "/luarocks/"+proxy+"/"+file, reader, header...); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf(file)) {
				t.Fatal("moved remote bytes replaced a cached file", file, header, w.Code)
			}
		}
	}
	static.Store(&fixed)

	// Policy: denying a cached file withdraws its version; deletion withdraws
	// it until it is restored with the exact bytes.
	decide := func(repo, file, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, file, crypt.Digest(bytesOf(file)), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(proxy, "words-1.3-1.src.rock", "denied")
	expect(proxy, "words", "1.0-1", "1.1-1")
	if w := call("GET", "/luarocks/"+proxy+"/words-1.3-1.src.rock", reader); w.Code != 403 {
		t.Fatal("denied cached rock", w.Code)
	}
	installGreeter(proxy, "Hello, registry!!")
	decide(proxy, "words-1.3-1.src.rock", "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(file, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, proxy, file)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+proxy+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: file, Digest: crypt.Digest(bytesOf(file)),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned LuaRocks proxy lifecycle proof"}, "luarocks-proxy-"+action+"-"+file); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("words-1.3-1.rockspec", "delete")
	expect(proxy, "words", "1.0-1", "1.1-1")
	if w := call("GET", "/luarocks/"+proxy+"/words-1.3-1.rockspec", reader); w.Code == 200 {
		t.Fatal("deleted cached rockspec served")
	}
	lifecycle("words-1.3-1.rockspec", "restore")
	expect(proxy, "words", "1.0-1", "1.1-1", "1.3-1")

	// Review: nothing unassessed is listed or served; approved versions are.
	if got := listed(review, "greeter"); got != nil {
		t.Fatal("review proxy listed an unassessed rock", got)
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock", "words-1.3-1.rockspec", "words-1.3-1.src.rock"} {
		if w := call("GET", "/luarocks/"+review+"/"+file, reader); w.Code != 403 {
			t.Fatal("review proxy served an unassessed file", file, w.Code)
		}
	}
	if _, out, err := install(review, reader, "greeter"); err == nil {
		t.Fatal("review proxy installed unassessed rocks", out)
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock", "words-1.3-1.rockspec", "words-1.3-1.src.rock"} {
		decide(review, file, "allowed")
	}
	expect(review, "words", "1.3-1")
	installGreeter(review, "Hello, registry!!!")

	// A group may list the proxy (ADR 0105). words, which a hosted member
	// holds, comes only from it although the proxy is listed first; greeter,
	// which no hosted member holds, comes through the proxy member. The
	// group's manifest lists both, so stock luarocks installs the graph.
	const local, mix, pinnedMix, reviewedMix = "cratectl-rocks-local", "cratectl-rocks-mix", "cratectl-rocks-pinned", "cratectl-rocks-mix-review"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin,
		store.Repository{Name: mix, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy, local}}},
		store.Repository{Name: pinnedMix, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{proxy, local}, NamespaceOwners: map[string]string{"greeter/": local}}},
		store.Repository{Name: reviewedMix, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{proxy, local}}})
	if out, err := run(work, "upload", "--server="+endpoint(local), "--temp-key="+owner, rock("words", "2.0-1", "return { punct = \"?\" }\n", "")); err != nil {
		t.Fatal("upload words to the hosted member", err, out)
	}
	expect(mix, "words", "2.0-1")
	expect(mix, "greeter", "1.0-1")
	installGreeter(mix, "Hello, registry?")
	if w := call("GET", "/luarocks/"+mix+"/words-1.1-1.rockspec", reader); w.Code != 404 {
		t.Fatal("the group served the proxy's words, which a hosted member holds", w.Code)
	}
	if w := call("GET", "/luarocks/"+mix+"/greeter-1.0-1.src.rock", reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf("greeter-1.0-1.src.rock")) {
		t.Fatal("greeter through the mixed group", w.Code)
	}
	// A namespace owner pinning greeter to the hosted member confines it
	// there: the group never falls through to the proxy for it.
	if got := listed(pinnedMix, "greeter"); got != nil {
		t.Fatal("a rock pinned to the hosted member came through the proxy", got)
	}
	if w := call("GET", "/luarocks/"+pinnedMix+"/greeter-1.0-1.rockspec", reader); w.Code == 200 {
		t.Fatal("the pinned group served the proxy's greeter")
	}
	// A reviewed group lists and serves only what is allowed in the proxy.
	if got := listed(reviewedMix, "greeter"); got != nil {
		t.Fatal("a reviewed group listed an unassessed proxy rock", got)
	}
	if w := call("GET", "/luarocks/"+reviewedMix+"/greeter-1.0-1.rockspec", reader); w.Code == 200 {
		t.Fatal("a reviewed group served an unassessed proxy rock")
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock"} {
		decide(proxy, file, "allowed")
	}
	expect(reviewedMix, "greeter", "1.0-1")
	if w := call("GET", "/luarocks/"+reviewedMix+"/greeter-1.0-1.rockspec", reader); w.Code != 200 {
		t.Fatal("a reviewed group after approval in the proxy", w.Code)
	}

	// The remote now offers words 0.9-1, which nobody has read. With the
	// remote down, the stale catalog lists only cached versions and installs
	// from them; an uncached version is neither listed nor served.
	offered, err := luarock.Manifest(map[string]map[string][]string{
		"words":   {"0.9-1": {"rockspec", "src"}, "1.0-1": {"rockspec", "src"}, "1.1-1": {"rockspec", "src"}, "1.2-1": {"rockspec", "src"}, "1.3-1": {"rockspec", "src"}, "1.4-1": {"rockspec", "src"}},
		"greeter": {"1.0-1": {"rockspec", "src"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	newer := map[string][]byte{"manifest": []byte(offered)}
	for k, v := range fixed {
		if k != "manifest" {
			newer[k] = v
		}
	}
	static.Store(&newer)
	time.Sleep(1100 * time.Millisecond)
	expect(proxy, "words", "0.9-1", "1.0-1", "1.1-1", "1.3-1")
	offline.Store(true)
	time.Sleep(1100 * time.Millisecond)
	expect(proxy, "words", "1.0-1", "1.1-1", "1.3-1")
	expect(proxy, "greeter", "1.0-1")
	installGreeter(proxy, "Hello, registry!!!")
	for _, file := range []string{"words-0.9-1.rockspec", "words-0.9-1.src.rock", "words-1.4-1.src.rock"} {
		if w := call("GET", "/luarocks/"+proxy+"/"+file, reader); w.Code == 200 {
			t.Fatal("an uncached rock was served with the remote down", file)
		}
	}
	offline.Store(false)

	// Uploads to a proxy are refused; another tenant reads nothing.
	errorsOf := func(w *httptest.ResponseRecorder) []string {
		var body struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body.Errors
	}
	if w := call("GET", "/luarocks/"+proxy+"/api/1/"+owner+"/status", ""); w.Code != 405 || len(errorsOf(w)) != 1 {
		t.Fatal("proxy upload API", w.Code, w.Body.String())
	}
	if out, err := run(work, "upload", "--server="+endpoint(proxy), "--temp-key="+owner, words13); err == nil {
		t.Fatal("stock upload to a proxy succeeded", out)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-rocks-proxy-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"manifest", "words-1.0-1.src.rock"} {
		if w := call("GET", "/luarocks/"+proxy+"/"+path, other); w.Code == 200 {
			t.Fatal("another tenant read the proxy", path)
		}
	}
	if n := foreignAuth.Load(); n != 0 {
		t.Fatal("the remote saw requests without the configured credential", n)
	}
}

// Stock LuaRocks installs luassert 1.9.0-1 and the say version it depends on
// from https://luarocks.org through a cratectl proxy of the public server.
// The proxy reads luarocks.org's manifest (several MB of Lua) with its
// literal-only parser and verifies each rockspec and the source rock that
// carries it. Both rockspecs compute their version (luassert from locals
// and concatenation beside a top-level if, say with a format call), which
// cratectl reads as constants without running Lua. The cached files equal
// luarocks.org's own, and a local denial of luassert's source rock stops a
// fresh install until it is lifted.
func TestLuaRocksProxyOfLuaRocksOrgWithStockLuaRocks(t *testing.T) {
	if publicJourney(t) {
		return
	}
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	s, database, _, admin := schemaServer(t)
	ctx := context.Background()
	// The public manifest is several MB; the shared fixture keeps at most 1 MiB.
	if s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "rocks-public-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	const proxy = "cratectl-rocks-public"
	public := []string{"0.0.0.0/0", "::/0"}
	mavenRepositories(t, s, admin, store.Repository{Name: proxy, Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://luarocks.org/", Networks: public},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	source, err := url.Parse(server.URL + "/luarocks/" + proxy)
	if err != nil {
		t.Fatal(err)
	}
	source.User = url.UserPassword("rocks", reader)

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
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), "/usr/bin", "/bin"}, ":")
	runs := 0
	install := func() (string, string, error) {
		t.Helper()
		runs++
		cache := filepath.Join(private, "cache", strconv.Itoa(runs))
		tree := filepath.Join(private, "tree", strconv.Itoa(runs))
		config := "variables = { WGET = " + luaString(filepath.Join(private, "no-wget")) + ", CURL = " + luaString(curl) + " }\nlocal_cache = " + luaString(cache) + "\n"
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, "--tree="+tree, "install", "--only-server="+source.String(), "luassert", "1.9.0-1")
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return tree, out.String(), err
	}
	tree, out, err := install()
	if err != nil {
		t.Fatal("luarocks install of public rocks through the proxy", err, out)
	}
	check := exec.Command(lua, "-e", `local tree, v = os.getenv("CRATECTL_ROCK_TREE"), os.getenv("CRATECTL_LUA_VERSION")
package.path = tree .. "/share/lua/" .. v .. "/?.lua;" .. tree .. "/share/lua/" .. v .. "/?/init.lua"
local say, assert = require("say"), require("luassert")
io.write(type(say), " ", type(assert))`)
	check.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
	if got, err := check.CombinedOutput(); err != nil || string(got) != "table table" {
		t.Fatal("the installed rocks do not load", err, string(got))
	}
	// The dependency's version is the one luarocks selected from the proxy.
	installed, err := os.ReadDir(filepath.Join(tree, "lib", "luarocks", "rocks-"+luaVersion, "say"))
	if err != nil || len(installed) != 1 {
		t.Fatal("say is not installed once", err, installed)
	}
	say := installed[0].Name()
	digests := map[string]string{}
	for _, file := range []string{"luassert-1.9.0-1.rockspec", "luassert-1.9.0-1.src.rock", "say-" + say + ".rockspec", "say-" + say + ".src.rock"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://luarocks.org/"+file, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal("luarocks.org", file, err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("luarocks.org", file, response.StatusCode, err)
		}
		cached, err := s.DB.ArtifactForPublication(ctx, admin, proxy, file)
		if err != nil || cached.Digest != crypt.Digest(data) {
			t.Fatal("the proxy's file differs from luarocks.org's", file, err)
		}
		digests[file] = cached.Digest
	}
	decide := func(decision string) {
		t.Helper()
		file := "luassert-1.9.0-1.src.rock"
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, proxy, file, digests[file], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if _, out, err := install(); err == nil {
		t.Fatal("installed a denied public rock", out)
	}
	decide("allowed")
	if _, out, err := install(); err != nil {
		t.Fatal("install after the denial was lifted", err, out)
	}
}

// Stock luarocks builds a C module rock and packs it as a binary rock for its
// platform. The rockspec and source rock are published with stock luarocks
// upload, the binary rock through the same upload API. With no working
// compiler, stock luarocks installs the binary rock from the hosted
// repository, from a proxy of it and through a group; luarocks search lists
// its arch; the proxy caches it byte for byte. A denial of the binary rock withdraws it, so
// an install without a compiler fails until the denial is lifted.
func TestLuaRocksBinaryRocksWithStockLuaRocks(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("rocks-binary-reader"), provision("rocks-binary-origin")
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	const hosted, proxy, group = "cratectl-rocks-binary", "cratectl-rocks-binary-proxy", "cratectl-rocks-binary-all"
	endpoint := func(name string) string { return server.URL + "/luarocks/" + name }
	config := upstream.Config{URL: endpoint(hosted) + "/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "rocks-binary-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	mavenRepositories(t, s, admin,
		store.Repository{Name: hosted, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: group, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{hosted}}})
	withToken := func(name string) string {
		u, err := url.Parse(endpoint(name))
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("rocks", reader)
		return u.String()
	}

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
	luaVersion, arch := configured("lua_version"), configured("arch")
	lua := configured("variables.LUA")
	if lua == "" {
		lua = filepath.Join(configured("variables.LUA_BINDIR"), configured("lua_interpreter"))
	}
	if !regexp.MustCompile(`^5\.[1-9]$`).MatchString(luaVersion) || !filepath.IsAbs(lua) || !luarock.ValidBinaryArch(arch) {
		t.Fatal("stock luarocks names no Lua interpreter or platform; integration never silently skips", luaVersion, lua, arch)
	}
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), "/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"}, ":")
	runs := 0
	// compiler false configures a C compiler and linker that do not exist,
	// so only an installed binary rock can succeed.
	run := func(dir string, compiler bool, args ...string) (string, error) {
		t.Helper()
		runs++
		cache := filepath.Join(private, "cache", strconv.Itoa(runs))
		variables := "WGET = " + luaString(filepath.Join(private, "no-wget")) + ", CURL = " + luaString(curl)
		if !compiler {
			missing := luaString(filepath.Join(private, "no-compiler"))
			variables += ", CC = " + missing + ", LD = " + missing
		}
		config := "variables = { " + variables + " }\nlocal_cache = " + luaString(cache) + "\n"
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}

	// A C module rock, published as a rockspec and source rock, then built
	// and packed as a binary rock for this platform.
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(work, "hello-1.0.tar.gz")
	writeTarGz(t, archive, map[string]string{"hello-1.0/hello.c": `#include "lua.h"
#include "lauxlib.h"
static int greet(lua_State *L) { lua_pushstring(L, "hello from a binary rock"); return 1; }
int luaopen_hello(lua_State *L) { lua_newtable(L); lua_pushcfunction(L, greet); lua_setfield(L, -2, "greet"); return 1; }
`})
	spec := filepath.Join(work, "hello-1.0-1.rockspec")
	if err := os.WriteFile(spec, []byte("package = \"hello\"\nversion = \"1.0-1\"\nsource = {\n   url = \"file://"+archive+"\",\n   dir = \"hello-1.0\",\n}\n"+
		"description = {\n   summary = \"cratectl binary rock proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   \"lua >= 5.1\",\n}\n"+
		"build = {\n   type = \"builtin\",\n   modules = {\n      hello = \"hello.c\",\n   },\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(work, true, "upload", "--server="+endpoint(hosted), "--temp-key="+owner, spec); err != nil || !strings.Contains(out, "Done: "+endpoint(hosted)+"/") {
		t.Fatal("upload", err, out)
	}
	build := filepath.Join(private, "build")
	if out, err := run(work, true, "--tree="+build, "build", spec); err != nil {
		t.Fatal("luarocks build", err, out)
	}
	if out, err := run(work, true, "--tree="+build, "pack", "hello", "1.0-1"); err != nil {
		t.Fatal("luarocks pack", err, out)
	}
	file := luarock.FileName("hello", "1.0-1", arch)
	binary, err := os.ReadFile(filepath.Join(work, file))
	if err != nil {
		t.Fatal("luarocks pack wrote no binary rock for this platform", err)
	}
	var upload bytes.Buffer
	cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--form", "rock_file=@"+file,
		endpoint(hosted)+"/api/1/"+owner+"/upload_rock/"+strconv.FormatInt(luaRocksVersionID("hello", "1.0-1"), 10))
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, &upload, &upload
	if err := cmd.Run(); err != nil || !strings.HasSuffix(upload.String(), "\n200") || !strings.Contains(upload.String(), file) {
		t.Fatal("binary rock upload", err, upload.String())
	}

	install := func(repo string) (string, string, error) {
		tree := filepath.Join(private, "tree", strconv.Itoa(runs+1))
		out, err := run(private, false, "--tree="+tree, "install", "--only-server="+withToken(repo), "hello")
		return tree, out, err
	}
	greet := func(tree string) string {
		t.Helper()
		cmd := exec.Command(lua, "-e", `package.cpath = os.getenv("CRATECTL_ROCK_TREE") .. "/lib/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.so"; io.write(require("hello").greet())`)
		cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("lua", err, string(out))
		}
		return string(out)
	}
	for _, repo := range []string{hosted, proxy, group} {
		if out, err := run(private, false, "search", "--only-server="+withToken(repo), "hello"); err != nil || !strings.Contains(out, arch) {
			t.Fatal("luarocks search does not list the binary rock", repo, err, out)
		}
		tree, out, err := install(repo)
		if err != nil || !strings.Contains(out, file) {
			t.Fatal("install of the binary rock without a compiler", repo, err, out)
		}
		if got := greet(tree); got != "hello from a binary rock" {
			t.Fatal("the installed binary rock printed", repo, got)
		}
	}
	cached, err := s.DB.ArtifactForPublication(ctx, admin, proxy, file)
	if err != nil || cached.Digest != crypt.Digest(binary) {
		t.Fatal("the proxy did not cache the binary rock byte for byte", err)
	}
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, hosted, file, crypt.Digest(binary), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if out, err := run(private, false, "search", "--only-server="+withToken(hosted), "hello"); err != nil || strings.Contains(out, arch) || !strings.Contains(out, "src") {
		t.Fatal("a denied binary rock is still listed", err, out)
	}
	if _, out, err := install(hosted); err == nil {
		t.Fatal("installed without a compiler while the binary rock is denied", out)
	}
	decide("allowed")
	if tree, out, err := install(hosted); err != nil || greet(tree) != "hello from a binary rock" {
		t.Fatal("install after the denial was lifted", err, out)
	}
}
