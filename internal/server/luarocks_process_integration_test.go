//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock luarocks uploads rockspecs and the source rocks it packs to a hosted
// repository with a writer's API key, then installs a rock and its dependency
// from the generated manifest with a reader's token; a stock Lua interpreter
// runs the result. Reader and unknown keys, changed bytes, computed rockspec
// identities, mismatched source rocks, denial, delete and restore, review and
// another tenant's equal repository all fail closed.
func TestLuaRocksWithStockLuaRocksAcrossPolicyLifecycleAndTenants(t *testing.T) {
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
	const repo, reviewRepo = "rocks", "rocks-review"
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader := provision("rocks-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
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
	// The interpreter and Lua version are the ones this luarocks is configured
	// for, whatever the platform packages: Homebrew's Lua 5.5 or Ubuntu's.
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
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := run(dir, args...)
		if err != nil {
			t.Fatal("luarocks", args, err, out)
		}
		return out
	}
	version := strings.TrimSpace(must(private, "--version"))
	interpreter, err := exec.Command(lua, "-v").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stock %s; %s at %s; lua_version %s", strings.ReplaceAll(version, "\n", " "), strings.TrimSpace(string(interpreter)), lua, luaVersion)

	// Two rocks: greeter depends on words. Sources are local tarballs the
	// client packs into source rocks itself.
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	rock := func(name, version, module, dependency string) string {
		t.Helper()
		upstream := strings.Split(version, "-")[0]
		archive := filepath.Join(work, name+"-"+upstream+".tar.gz")
		writeTarGz(t, archive, map[string]string{name + "-" + upstream + "/src/" + name + ".lua": module})
		dependencies := `"lua >= 5.1"`
		if dependency != "" {
			dependencies += `, "` + dependency + `"`
		}
		spec := "-- " + name + " rockspec\npackage = \"" + name + "\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"" +
			name + "-" + upstream + "\",\n}\ndescription = {\n   summary = \"cratectl " + name + " proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   " + dependencies +
			",\n}\nbuild = {\n   type = \"builtin\",\n   modules = {\n      " + name + " = \"src/" + name + ".lua\",\n   },\n}\n"
		file := filepath.Join(work, name+"-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	words10 := rock("words", "1.0-1", "return { punct = \"!\" }\n", "")
	words11 := rock("words", "1.1-1", "return { punct = \"!!\" }\n", "")
	greeter := rock("greeter", "1.0-1", "local words = require(\"words\")\nreturn { greet = function() return \"Hello, registry\" .. words.punct end }\n", "words >= 1.0")
	upload := func(dir, name, key string, args ...string) (string, error) {
		return run(dir, append([]string{"upload", "--server=" + endpoint(name), "--temp-key=" + key}, args...)...)
	}
	for _, spec := range []string{words10, words11, greeter} {
		if out, err := upload(work, repo, owner, spec); err != nil || !strings.Contains(out, "Done: "+endpoint(repo)+"/") {
			t.Fatal("upload", filepath.Base(spec), err, out)
		}
	}
	bytesOf := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	held := func(name, file string, data []byte) bool {
		t.Helper()
		a, err := s.DB.ArtifactForPublication(ctx, admin, name, file)
		return err == nil && a.Digest == crypt.Digest(data) && a.Size == int64(len(data))
	}
	for _, file := range []string{"words-1.0-1", "words-1.1-1", "greeter-1.0-1"} {
		if !held(repo, file+".rockspec", bytesOf(filepath.Join(work, file+".rockspec"))) || !held(repo, file+".src.rock", bytesOf(filepath.Join(work, file+".src.rock"))) {
			t.Fatal("stored rock bytes differ from the client's", file)
		}
	}

	// A reader installs greeter and its dependency; stock Lua runs them.
	install := func(name, token, tree string, args ...string) (string, error) {
		return run(private, append([]string{"--tree=" + tree, "install", "--only-server=" + withToken(name, token)}, args...)...)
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
	trees := 0
	tree := func() string { trees++; return filepath.Join(private, "tree", strconv.Itoa(trees)) }
	first := tree()
	if out, err := install(repo, reader, first, "greeter"); err != nil {
		t.Fatal("install", err, out)
	}
	if got := greet(first); got != "Hello, registry!!" {
		t.Fatal("installed greeter", got)
	}
	// A reader credential revoked through credential administration stops
	// stock luarocks' next install at once.
	revocableReader, revokeReader := issuedReader(t, s, owner, "luarocks-revoked-reader")
	if out, err := install(repo, revocableReader, tree(), "greeter"); err != nil {
		t.Fatal("install with an issued reader credential", err, out)
	}
	revokeReader()
	if out, err := install(repo, revocableReader, tree(), "greeter"); err == nil {
		t.Fatal("stock luarocks installed with a revoked credential", out)
	}
	if out := must(private, "search", "--only-server="+withToken(repo, reader), "words"); !strings.Contains(out, "1.1-1") || !strings.Contains(out, "1.0-1") {
		t.Fatal("search", out)
	}

	// The upload API: the version probe needs no key; every keyed call needs
	// a writer's token; reads need a credential.
	call := func(method, path, auth string, body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if auth != "" {
			r.SetBasicAuth("rocks", auth)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	errorsOf := func(w *httptest.ResponseRecorder) []string {
		var body struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body.Errors
	}
	if w := call("GET", "/luarocks/"+repo+"/api/tool_version?current=3.13.0", "", nil, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"3.13.0"`) {
		t.Fatal("tool version", w.Code, w.Body.String())
	}
	if w := call("GET", "/luarocks/"+repo+"/manifest", "", nil, ""); w.Code != 401 {
		t.Fatal("anonymous manifest", w.Code)
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+reader+"/check_rockspec?package=words&version=1.0-1", "", nil, ""); w.Code != 403 || len(errorsOf(w)) != 1 {
		t.Fatal("reader key accepted for upload API", w.Code, w.Body.String())
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+reader+"/status", "", nil, ""); w.Code != 403 || len(errorsOf(w)) != 1 {
		t.Fatal("reader key accepted for the upload status call", w.Code, w.Body.String())
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+owner+"/status", "", nil, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"user_id"`) {
		t.Fatal("writer status", w.Code, w.Body.String())
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/short/check_rockspec?package=words&version=1.0-1", "", nil, ""); w.Code != 401 {
		t.Fatal("malformed key", w.Code)
	}
	if out, err := upload(work, repo, reader, words10, "--force"); err == nil {
		t.Fatal("reader uploaded", out)
	}
	// A writer's upload key revoked through credential administration is
	// refused to stock luarocks at once.
	revocableKey, revokeKey := issuedCredential(t, s, owner, "luarocks-revoked-writer", "writer")
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+revocableKey+"/check_rockspec?package=words&version=1.0-1", "", nil, ""); w.Code != 200 {
		t.Fatal("an issued writer key", w.Code, w.Body.String())
	}
	revokeKey()
	if out, err := upload(work, repo, revocableKey, words10, "--force"); err == nil {
		t.Fatal("stock luarocks uploaded with a revoked key", out)
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+owner+"/check_rockspec?package=words&version=1.0-1", "", nil, ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"version"`) {
		t.Fatal("existing version", w.Code, w.Body.String())
	}
	if w := call("GET", "/luarocks/"+repo+"/api/1/"+owner+"/check_rockspec?package=words&version=9.0-1", "", nil, ""); w.Code != 200 ||
		strings.TrimSpace(w.Body.String()) != "{}" {
		t.Fatal("new version", w.Code, w.Body.String())
	}
	form := func(field, name string, data []byte) ([]byte, string) {
		t.Helper()
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		part, err := w.CreateFormFile(field, name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(data)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return body.Bytes(), w.FormDataContentType()
	}
	apiPath := func(method string) string { return "/luarocks/" + repo + "/api/1/" + owner + "/" + method }
	// The same bytes are accepted again; different bytes for a published
	// version conflict.
	// Repacking writes new zip timestamps, so resend the published rock.
	publishedRock := filepath.Join(work, "words-1.0-1.src.rock")
	published := bytesOf(publishedRock)
	out, err := upload(work, repo, owner, words10, "words-1.0-1.src.rock", "--force")
	if strings.Contains(out, "Packing words") {
		// LuaRocks without the optional source rock argument (Ubuntu's 3.8.0)
		// packs again instead. Packed within the same two-second zip
		// timestamp, the bytes are identical and accepted again; new bytes
		// for a published version must conflict. Either way the identical
		// rock then goes through the stock calls.
		if repacked := bytesOf(publishedRock); bytes.Equal(repacked, published) {
			if err != nil {
				t.Fatal("an identical repacked rock was refused", err, out)
			}
		} else if err == nil || !strings.Contains(out, "Use a new coordinate or idempotency key for different content") {
			t.Fatal("a repacked re-upload replaced the published rock", err, out)
		}
		if err := os.WriteFile(publishedRock, published, 0600); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal("identical re-upload", err, out)
	}
	// The identical rockspec and source rock are also accepted through the
	// stock upload calls, whatever the client does.
	{
		var again struct {
			Version struct {
				ID int64 `json:"id"`
			} `json:"version"`
		}
		body, contentType := form("rockspec_file", "words-1.0-1.rockspec", bytesOf(words10))
		if w := call("POST", apiPath("upload"), "", body, contentType); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &again) != nil || again.Version.ID == 0 {
			t.Fatal("identical rockspec re-upload", w.Code, w.Body.String())
		}
		body, contentType = form("rock_file", "words-1.0-1.src.rock", published)
		if w := call("POST", apiPath("upload_rock/"+strconv.FormatInt(again.Version.ID, 10)), "", body, contentType); w.Code != 200 {
			t.Fatal("identical source rock re-upload", w.Code, w.Body.String())
		}
	}
	if !held(repo, "words-1.0-1.src.rock", published) {
		t.Fatal("re-upload changed the published rock")
	}
	repack := filepath.Join(private, "repack")
	if err := os.MkdirAll(repack, 0700); err != nil || os.WriteFile(filepath.Join(repack, filepath.Base(words10)), bytesOf(words10), 0600) != nil {
		t.Fatal("repack", err)
	}
	// A repack within the published rock's two-second zip timestamp yields
	// identical bytes, which are accepted again; different bytes must
	// conflict. The altered rockspec below always conflicts.
	out, err = upload(repack, repo, owner, filepath.Join(repack, filepath.Base(words10)), "--force")
	if repacked := bytesOf(filepath.Join(repack, "words-1.0-1.src.rock")); bytes.Equal(repacked, published) {
		if err != nil {
			t.Fatal("an identical repacked rock was refused", err, out)
		}
	} else if err == nil {
		t.Fatal("a repacked source rock with different bytes replaced the published one", out)
	}
	changed := filepath.Join(private, "changed")
	if err := os.MkdirAll(changed, 0700); err != nil {
		t.Fatal(err)
	}
	altered := filepath.Join(changed, "words-1.0-1.rockspec")
	if err := os.WriteFile(altered, append(bytesOf(words10), "-- changed\n"...), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := upload(changed, repo, owner, altered, "--force", "--skip-pack"); err == nil {
		t.Fatal("changed rockspec bytes replaced a published version", out)
	}
	for label, spec := range map[string]string{
		"computed version":   "package = \"evil\"\nversion = os.getenv(\"V\") .. \"-1\"\n",
		"escaped name":       "package = \"ev\\105l\"\nversion = \"1.0-1\"\n",
		"conditional":        "package = \"evil\"\nif os then version = \"1.0-1\" end\nversion = \"2.0-1\"\n",
		"local shadow":       "local version = \"1.0-1\"\npackage = \"evil\"\nversion = \"2.0-1\"\n",
		"two versions":       "package = \"evil\"\nversion = \"1.0-1\"\nversion = \"2.0-1\"\n",
		"function call":      "package = \"evil\"\nversion = (\"1.0-1\")\n",
		"no revision":        "package = \"evil\"\nversion = \"1.0\"\n",
		"unterminated table": "package = \"evil\"\nversion = \"1.0-1\"\nsource = {\n",
	} {
		body, contentType := form("rockspec_file", "evil.rockspec", []byte(spec))
		if w := call("POST", apiPath("upload"), "", body, contentType); w.Code != 422 || len(errorsOf(w)) != 1 {
			t.Fatal(label, "accepted", w.Code, w.Body.String())
		}
	}
	if _, err := s.DB.ArtifactForPublication(ctx, admin, repo, "evil-1.0-1.rockspec"); err == nil {
		t.Fatal("refused rockspec stored")
	}
	// A source rock must carry exactly the published rockspec of the version
	// its upload names.
	var uploaded struct {
		Version struct {
			ID int64 `json:"id"`
		} `json:"version"`
	}
	body, contentType := form("rockspec_file", "words-1.1-1.rockspec", bytesOf(words11))
	if w := call("POST", apiPath("upload"), "", body, contentType); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &uploaded) != nil || uploaded.Version.ID == 0 {
		t.Fatal("rockspec upload", w.Code, w.Body.String())
	}
	rockFor := func(spec []byte, specName string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := zip.NewWriter(&out)
		for name, data := range map[string][]byte{specName: spec, "words-1.1.tar.gz": []byte("not used")} {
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
	for label, rock := range map[string][]byte{
		"tampered rockspec":    rockFor(append(bytesOf(words11), "-- tampered\n"...), "words-1.1-1.rockspec"),
		"other version":        rockFor(bytesOf(words10), "words-1.0-1.rockspec"),
		"unpublished rockspec": rockFor([]byte("package = \"words\"\nversion = \"7.0-1\"\n"), "words-7.0-1.rockspec"),
		"not a zip":            []byte("plain bytes, not an archive at all"),
	} {
		body, contentType := form("rock_file", "words-1.1-1.src.rock", rock)
		if w := call("POST", apiPath("upload_rock/"+strconv.FormatInt(uploaded.Version.ID, 10)), "", body, contentType); w.Code != 422 {
			t.Fatal(label, "accepted", w.Code, w.Body.String())
		}
	}
	if !held(repo, "words-1.1-1.src.rock", bytesOf(filepath.Join(work, "words-1.1-1.src.rock"))) {
		t.Fatal("a refused source rock replaced the published one")
	}

	// Policy: a denied file withdraws its version from the manifest, so the
	// resolver falls back; direct downloads of it are refused.
	decide := func(name, file, decision string) {
		t.Helper()
		// The client's own file names the exact bytes; the publication view
		// refuses denied ones.
		digest := crypt.Digest(bytesOf(filepath.Join(work, file)))
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, file, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, "words-1.1-1.src.rock", "denied")
	if w := call("GET", "/luarocks/"+repo+"/words-1.1-1.src.rock", reader, nil, ""); w.Code != 403 {
		t.Fatal("denied rock served", w.Code)
	}
	if w := call("GET", "/luarocks/"+repo+"/manifest-"+luaVersion, reader, nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), `"1.1-1"`) || !strings.Contains(w.Body.String(), `"1.0-1"`) {
		t.Fatal("manifest after denial", w.Code, w.Body.String())
	}
	fallback := tree()
	if out, err := install(repo, reader, fallback, "greeter"); err != nil {
		t.Fatal("install after denial", err, out)
	}
	if got := greet(fallback); got != "Hello, registry!" {
		t.Fatal("denied version installed", got)
	}
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(file, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, file)
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.DB.ArtifactForPublication(ctx, admin, repo, file)
		if err != nil && action != "restore" {
			t.Fatal(err)
		}
		digest := a.Digest
		if action == "restore" {
			digest = crypt.Digest(bytesOf(filepath.Join(work, file)))
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: file, Digest: digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned LuaRocks lifecycle proof"}, "luarocks-"+action+"-"+file); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("words-1.0-1.src.rock", "delete")
	if w := call("GET", "/luarocks/"+repo+"/words-1.0-1.src.rock", reader, nil, ""); w.Code == 200 {
		t.Fatal("deleted rock served")
	}
	if out, err := install(repo, reader, tree(), "greeter"); err == nil {
		t.Fatal("installed with every words version withdrawn", out)
	}
	lifecycle("words-1.0-1.src.rock", "restore")
	decide(repo, "words-1.1-1.src.rock", "allowed")
	restored := tree()
	if out, err := install(repo, reader, restored, "greeter"); err != nil {
		t.Fatal("install after restore", err, out)
	}
	if got := greet(restored); got != "Hello, registry!!" {
		t.Fatal("restored install", got)
	}

	// Review: unreviewed rocks are held, not listed, until both files of the
	// version are allowed.
	if out, err := upload(work, reviewRepo, owner, words10, "words-1.0-1.src.rock"); err != nil {
		t.Fatal("upload to the review repository", err, out)
	}
	if !held(reviewRepo, "words-1.0-1.src.rock", bytesOf(filepath.Join(work, "words-1.0-1.src.rock"))) {
		t.Fatal("review repository rock")
	}
	if out, err := install(reviewRepo, reader, tree(), "words"); err == nil {
		t.Fatal("unreviewed rock installed", out)
	}
	decide(reviewRepo, "words-1.0-1.rockspec", "allowed")
	if w := call("GET", "/luarocks/"+reviewRepo+"/manifest", reader, nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), `"words"`) {
		t.Fatal("a version listed with its source rock unreviewed", w.Code, w.Body.String())
	}
	decide(reviewRepo, "words-1.0-1.src.rock", "allowed")
	if out, err := install(reviewRepo, reader, tree(), "words"); err != nil {
		t.Fatal("approved rock", err, out)
	}

	// Retention keeps each rock's newest version (ADR 0155) and retires an
	// older version's rockspec and source rock together.
	const retainedRepo = "rocks-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"})
	words20 := rock("words", "2.0-1", "return { punct = \"!!!\" }\n", "")
	for _, spec := range []string{words10, words11, words20} {
		if out, err := upload(work, retainedRepo, owner, spec); err != nil || !strings.Contains(out, "Done: "+endpoint(retainedRepo)+"/") {
			t.Fatal("upload", filepath.Base(spec), err, out)
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	for _, version := range []string{"1.0-1", "1.1-1", "2.0-1"} {
		want := "eligible"
		if version == "2.0-1" {
			want = "newest"
		}
		for _, suffix := range []string{".rockspec", ".src.rock"} {
			if items["words-"+version+suffix].Status != want {
				t.Fatal("rock retention plan", version, suffix, items)
			}
		}
	}
	if progress["retired"] != int64(4) {
		t.Fatal("rock retention", progress)
	}
	installed := func(tree string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(tree, "share", "lua", luaVersion, "words.lua"))
		if err != nil {
			t.Fatal("installed words", err)
		}
		return string(raw)
	}
	newest := tree()
	if out, err := install(retainedRepo, reader, newest, "words"); err != nil {
		t.Fatal("the newest rock after retention", err, out)
	}
	if got := installed(newest); !strings.Contains(got, `"!!!"`) {
		t.Fatal("installed newest rock", got)
	}
	if out, err := install(retainedRepo, reader, tree(), "words", "1.1-1"); err == nil {
		t.Fatal("stock luarocks installed a retired version", out)
	}
	for _, suffix := range []string{".rockspec", ".src.rock"} {
		restoreRetired(t, s, owner, retainedRepo, items["words-1.1-1"+suffix])
	}
	restoredTree := tree()
	if out, err := install(retainedRepo, reader, restoredTree, "words", "1.1-1"); err != nil {
		t.Fatal("a restored rock", err, out)
	}
	if got := installed(restoredTree); !strings.Contains(got, `"!!"`) {
		t.Fatal("installed restored rock", got)
	}

	// Another tenant's equal repository is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "rocks-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"})
	if w := call("GET", "/luarocks/"+repo+"/words-1.0-1.src.rock", other, nil, ""); w.Code != 404 {
		t.Fatal("another tenant read this tenant's rock", w.Code)
	}
	if out, err := install(repo, other, tree(), "words"); err == nil {
		t.Fatal("another tenant installed this tenant's rock", out)
	}
}

func luaString(s string) string {
	return "[==[" + s + "]==]"
}

func writeTarGz(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("tar.gz")
	}
	if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

// The LuaRocks template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, the template's
// first lines turn on stock luarocks' certificate checks in the user's
// configuration (luarocks config cannot set it in LuaRocks 3.8, Ubuntu
// 24.04's), a writer packs a rock and publishes its rockspec and source rock
// with the template's curl lines, and a reader installs it with the
// template's luarocks install line through curl trusting the operator's CA.
// With the checks on, the same install refuses a server whose certificate the
// downloader cannot verify, before any token is sent; luarocks would
// otherwise pass curl -k.
func TestClientConfigurationLuaRocksTemplateWorksWithStockLuaRocks(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatal("stock jq is required by the template; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "luarocks-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "rocks-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.LuaRocksFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	sections := strings.Split(template, "\n\n")
	if len(sections) != 3 || !strings.Contains(sections[0], `echo 'check_certificates = true' >> "$CONFIG"`) ||
		!strings.Contains(sections[1], "luarocks install NAME") || !strings.Contains(sections[2], "luarocks pack NAME-VERSION.rockspec") {
		t.Fatal("the LuaRocks template changed shape", template)
	}
	fill := func(text string, pairs ...string) string {
		t.Helper()
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(text, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], text)
			}
			text = strings.ReplaceAll(text, pairs[n], pairs[n+1])
		}
		return text
	}

	private := t.TempDir()
	home := filepath.Join(private, "home")
	work := filepath.Join(private, "work")
	for _, dir := range []string{filepath.Join(home, ".luarocks"), work} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configured := func(key string) string {
		t.Helper()
		cmd := exec.Command(luarocks, "config", key)
		cmd.Env = []string{"PATH=" + filepath.Dir(luarocks) + ":/usr/bin:/bin", "HOME=" + home}
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out))
	}
	luaVersion, lua := configured("lua_version"), configured("variables.LUA")
	if !regexp.MustCompile(`^5\.[1-9]$`).MatchString(luaVersion) || !filepath.IsAbs(lua) {
		t.Fatal("stock luarocks names no Lua interpreter; integration never silently skips", luaVersion, lua)
	}
	// The installation's own luarocks configuration: curl as the downloader
	// and the user's tree, never the system's. The template adds its line.
	if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte("variables = { WGET = "+
		luaString(filepath.Join(private, "no-wget"))+", CURL = "+luaString(curl)+" }\nlocal_by_default = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), filepath.Dir(jq), "/usr/bin", "/bin"}, ":")
	run := func(script string, trusted bool) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "TMPDIR=" + private, "XDG_CACHE_HOME=" + filepath.Join(private, "cache"), "NO_PROXY=*", "no_proxy=*"}
		if trusted {
			cmd.Env = append(cmd.Env, "CURL_CA_BUNDLE="+p.caFile)
		}
		err := cmd.Run()
		return out.String(), err
	}
	if got := configured("variables.CURLNOCERTFLAG"); got != "-k" {
		t.Fatal("stock luarocks passes curl no -k before the template", got)
	}
	if out, err := run(sections[0], true); err != nil {
		t.Fatal("turn on certificate checks with the template", err, out)
	}
	if got, flag := configured("check_certificates"), configured("variables.CURLNOCERTFLAG"); got != "true" || flag != "" {
		t.Fatal("luarocks still passes curl", got, flag)
	}

	// A writer packs words 1.0-1 and publishes it with the template's lines.
	archive := filepath.Join(work, "words-1.0.tar.gz")
	writeTarGz(t, archive, map[string]string{"words-1.0/src/words.lua": "return \"template words\"\n"})
	spec := "package = \"words\"\nversion = \"1.0-1\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"words-1.0\",\n}\n" +
		"description = {\n   summary = \"cratectl template proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   \"lua >= 5.1\",\n}\n" +
		"build = {\n   type = \"builtin\",\n   modules = {\n      words = \"src/words.lua\",\n   },\n}\n"
	writerToken := filepath.Join(private, "writer.token")
	if os.WriteFile(filepath.Join(work, "words-1.0-1.rockspec"), []byte(spec), 0o600) != nil || os.WriteFile(writerToken, []byte(p.sourceOwner), 0o600) != nil {
		t.Fatal("rock fixture")
	}
	if out, err := run(fill(sections[2], "NAME-VERSION", "words-1.0-1", "/private/path/writer.token", writerToken), true); err != nil {
		t.Fatal("publish with the template's lines", err, out)
	}

	// A reader installs it with the template's line: refused while the
	// downloader cannot verify the server, installed once it trusts the CA.
	install := fill(sections[1], "NAME", "words", "TOKEN", url.QueryEscape(reader))
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/luarocks/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	out, err := run(install, false)
	p.intercept.Store(nil)
	if err == nil || !strings.Contains(out, "Failed downloading") || reached.Load() != 0 {
		t.Fatal("luarocks sent a request to a server it could not verify", err, reached.Load(), out)
	}
	if out, err := run(install, true); err != nil {
		t.Fatal("install with the template's line", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(home, ".luarocks", "share", "lua", luaVersion, "words.lua")); err != nil || string(got) != "return \"template words\"\n" {
		t.Fatal("the installed module", err, string(got))
	}
}
