//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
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
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock luarocks installs and searches through LuaRocks groups. Each rock
// name comes from the member that owns it, by explicit owner or member order,
// so a lower member's newer version of an owned rock is never listed or
// served. A denied, deleted or unreviewed owner file is never replaced by a
// lower member's bytes. Group and member review, a restricted member, another
// tenant and uploads to the group fail closed.
func TestLuaRocksGroupWithStockLuaRocksOwnsNamesAcrossPolicyAndTenants(t *testing.T) {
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
	const team, shared, held, extra, secret = "cratectl-rocks-team", "cratectl-rocks-shared", "cratectl-rocks-held", "cratectl-rocks-extra", "cratectl-rocks-secret"
	const all, sharedFirst, explicit, extraFirst, review, guarded = "cratectl-rocks-all", "cratectl-rocks-shared-first", "cratectl-rocks-explicit",
		"cratectl-rocks-extra-first", "cratectl-rocks-review", "cratectl-rocks-guarded"
	hosted := func(name, access string, review bool) store.Repository {
		return store.Repository{Name: name, Format: store.LuaRocksFormat, Mode: "hosted", Access: access, RequireReview: review}
	}
	group := func(name string, review bool, owners map[string]string, members ...string) store.Repository {
		return store.Repository{Name: name, Format: store.LuaRocksFormat, Mode: "group", Access: "tenant", RequireReview: review,
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: owners}}
	}
	mavenRepositories(t, s, admin, hosted(team, "tenant", false), hosted(shared, "tenant", false), hosted(held, "tenant", true),
		hosted(extra, "tenant", false), hosted(secret, "restricted", false),
		group(all, false, nil, team, shared, held), group(sharedFirst, false, nil, shared, team),
		group(explicit, false, map[string]string{"words/": shared}, team, shared), group(extraFirst, false, nil, extra, team),
		group(review, true, nil, team, shared), group(guarded, false, nil, secret))
	mavenRepositories(t, s, admin, store.Repository{Name: "cratectl-rocks-pub", Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	for label, invalid := range map[string]store.Repository{
		"group of groups":        group("cratectl-rocks-nested", false, nil, all),
		"uppercase owner":        group("cratectl-rocks-upper", false, map[string]string{"Words/": shared}, team, shared),
		"owner without slash":    group("cratectl-rocks-bare", false, map[string]string{"words": shared}, team, shared),
		"owner of a file path":   group("cratectl-rocks-path", false, map[string]string{"words/1.0-1/": shared}, team, shared),
		"other format member":    group("cratectl-rocks-mixed", false, nil, "cratectl-rocks-pub"),
		"proxy without upstream": {Name: "cratectl-rocks-proxy", Format: store.LuaRocksFormat, Mode: "proxy", Access: "tenant"},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, invalid) }); err == nil {
			t.Fatal("accepted", label)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "rocks-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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

	// Each member publishes from its own directory, so one rock version can
	// have different bytes in different members.
	rock := func(dir, name, version, module, dependency string) string {
		t.Helper()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		upstream := strings.Split(version, "-")[0]
		archive := filepath.Join(dir, name+"-"+upstream+".tar.gz")
		writeTarGz(t, archive, map[string]string{name + "-" + upstream + "/src/" + name + ".lua": module})
		dependencies := `"lua >= 5.1"`
		if dependency != "" {
			dependencies += `, "` + dependency + `"`
		}
		spec := "package = \"" + name + "\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"" +
			name + "-" + upstream + "\",\n}\ndescription = {\n   summary = \"cratectl " + name + " group proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   " +
			dependencies + ",\n}\nbuild = {\n   type = \"builtin\",\n   modules = {\n      [\"" + name + "\"] = \"src/" + name + ".lua\",\n   },\n}\n"
		file := filepath.Join(dir, name+"-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	publish := func(repo, spec string) {
		t.Helper()
		out, err := run(filepath.Dir(spec), "upload", "--server="+endpoint(repo), "--temp-key="+owner, spec)
		if err != nil || !strings.Contains(out, "Done: "+endpoint(repo)+"/") {
			t.Fatal("upload", repo, filepath.Base(spec), err, out)
		}
	}
	dir := func(repo string) string { return filepath.Join(private, "work", repo) }
	greeterModule := "local words = require(\"words\")\nreturn { greet = function() return \"Hello, registry\" .. words.punct end }\n"
	publish(team, rock(dir(team), "words", "1.0-1", "return { punct = \"!\" }\n", ""))
	publish(team, rock(dir(team), "greeter", "1.0-1", greeterModule, "words >= 1.0"))
	// A lower member offers other bytes for words 1.0-1 and a newer words.
	publish(shared, rock(dir(shared), "words", "1.0-1", "return { punct = \"?\" }\n", ""))
	publish(shared, rock(dir(shared), "words", "2.0-1", "return { punct = \"??\" }\n", ""))
	publish(shared, rock(dir(shared), "tools", "1.0-1", "return {}\n", ""))
	publish(held, rock(dir(held), "held", "1.0-1", "return {}\n", ""))
	// A rock whose name extends another's owns only its own name.
	publish(extra, rock(dir(extra), "words-extra", "1.0-1", "return {}\n", ""))
	publish(secret, rock(dir(secret), "hidden", "1.0-1", "return {}\n", ""))
	bytesOf := func(repo, file string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir(repo), file))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	call := func(method, path, auth string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if auth != "" {
			r.SetBasicAuth("rocks", auth)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	manifest := func(token, repo string) string {
		t.Helper()
		w := call("GET", "/luarocks/"+repo+"/manifest-"+luaVersion, token)
		if w.Code != 200 {
			t.Fatal("manifest", repo, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	listed := func(text, name string) []string {
		t.Helper()
		start := strings.Index(text, "[\""+name+"\"] = {")
		if start < 0 {
			start = strings.Index(text, "\n      "+name+" = {")
		}
		if start < 0 {
			return nil
		}
		block := text[start:]
		if end := strings.Index(block, "\n   },"); end >= 0 {
			block = block[:end]
		}
		var versions []string
		for _, match := range regexp.MustCompile(`\["([^"]+)"\] = \{`).FindAllStringSubmatch(block, -1)[1:] {
			versions = append(versions, match[1])
		}
		return versions
	}
	expectVersions := func(repo, name string, want ...string) {
		t.Helper()
		if got := listed(manifest(reader, repo), name); strings.Join(got, ",") != strings.Join(want, ",") {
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

	// Member order decides ownership: the first member holding words owns
	// every version of it, so shared's newer 2.0-1 is not offered.
	expectVersions(all, "words", "1.0-1")
	expectVersions(all, "greeter", "1.0-1")
	expectVersions(all, "tools", "1.0-1")
	installGreeter(all, "Hello, registry!")
	if out, err := run(private, "search", "--only-server="+withToken(all, reader), "words"); err != nil || !strings.Contains(out, "1.0-1") || strings.Contains(out, "2.0-1") {
		t.Fatal("search through the group", err, out)
	}
	for file, want := range map[string][]byte{"words-1.0-1.src.rock": bytesOf(team, "words-1.0-1.src.rock"), "words-1.0-1.rockspec": bytesOf(team, "words-1.0-1.rockspec"),
		"tools-1.0-1.src.rock": bytesOf(shared, "tools-1.0-1.src.rock")} {
		if w := call("GET", "/luarocks/"+all+"/"+file, reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), want) {
			t.Fatal("group file is not the owner's", file, w.Code)
		}
	}
	for _, file := range []string{"words-2.0-1.src.rock", "words-2.0-1.rockspec"} {
		if w := call("GET", "/luarocks/"+all+"/"+file, reader); w.Code != 404 {
			t.Fatal("a lower member's version of an owned rock was served", file, w.Code)
		}
	}
	// Reordered or explicitly owned, shared's words wins everywhere.
	for _, repo := range []string{sharedFirst, explicit} {
		expectVersions(repo, "words", "1.0-1", "2.0-1")
		installGreeter(repo, "Hello, registry??")
		if w := call("GET", "/luarocks/"+repo+"/words-1.0-1.src.rock", reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf(shared, "words-1.0-1.src.rock")) {
			t.Fatal("owner bytes", repo, w.Code)
		}
	}
	// words-extra does not claim words.
	expectVersions(extraFirst, "words-extra", "1.0-1")
	expectVersions(extraFirst, "words", "1.0-1")
	if w := call("GET", "/luarocks/"+extraFirst+"/words-1.0-1.src.rock", reader); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bytesOf(team, "words-1.0-1.src.rock")) {
		t.Fatal("a rock with a longer name claimed words", w.Code)
	}
	installGreeter(extraFirst, "Hello, registry!")

	// Member review applies through the group: held's unreviewed rock is not
	// listed or served until both of its files are allowed.
	if listed(manifest(reader, all), "held") != nil {
		t.Fatal("unreviewed member rock listed")
	}
	if w := call("GET", "/luarocks/"+all+"/held-1.0-1.src.rock", reader); w.Code != 403 {
		t.Fatal("unreviewed member rock served", w.Code)
	}
	decide := func(repo, file, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, file, crypt.Digest(bytesOf(repo, file)), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(held, "held-1.0-1.rockspec", "allowed")
	decide(held, "held-1.0-1.src.rock", "allowed")
	expectVersions(all, "held", "1.0-1")

	// Denied owner files withdraw the version but still hold the name; the
	// group never falls through to shared's bytes or versions of words.
	wordsFiles := []string{"words-1.0-1.rockspec", "words-1.0-1.src.rock"}
	for _, file := range wordsFiles {
		decide(team, file, "denied")
	}
	expectVersions(all, "words")
	for _, file := range wordsFiles {
		if w := call("GET", "/luarocks/"+all+"/"+file, reader); w.Code != 403 {
			t.Fatal("denied owner file", file, w.Code)
		}
	}
	if w := call("GET", "/luarocks/"+all+"/words-2.0-1.src.rock", reader); w.Code != 404 {
		t.Fatal("a lower member's version served with the owner's files denied", w.Code)
	}
	if _, out, err := install(all, reader, "greeter"); err == nil {
		t.Fatal("installed with the owner's words denied", out)
	}
	for _, file := range wordsFiles {
		decide(team, file, "allowed")
	}
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(file, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, team, file)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+team+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: file, Digest: crypt.Digest(bytesOf(team, file)),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned LuaRocks group lifecycle proof"}, "luarocks-group-"+action+"-"+file); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	for _, file := range wordsFiles {
		lifecycle(file, "delete")
	}
	expectVersions(all, "words")
	for _, file := range wordsFiles {
		if w := call("GET", "/luarocks/"+all+"/"+file, reader); w.Code == 200 {
			t.Fatal("deleted owner file served", file)
		}
	}
	if _, out, err := install(all, reader, "greeter"); err == nil {
		t.Fatal("installed with the owner's words deleted", out)
	}
	for _, file := range wordsFiles {
		lifecycle(file, "restore")
	}
	installGreeter(all, "Hello, registry!")

	// Group review: nothing is listed or served until the owner's files are
	// allowed.
	if listed(manifest(reader, review), "greeter") != nil {
		t.Fatal("review group listed an unassessed rock")
	}
	if w := call("GET", "/luarocks/"+review+"/greeter-1.0-1.src.rock", reader); w.Code != 403 {
		t.Fatal("review group served an unassessed rock", w.Code)
	}
	if _, out, err := install(review, reader, "greeter"); err == nil {
		t.Fatal("review group installed unassessed rocks", out)
	}
	for _, file := range []string{"greeter-1.0-1.rockspec", "greeter-1.0-1.src.rock", "words-1.0-1.rockspec"} {
		decide(team, file, "allowed")
	}
	installGreeter(review, "Hello, registry!")

	// Uploads to a group are refused, whatever the key.
	errorsOf := func(w *httptest.ResponseRecorder) []string {
		var body struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body.Errors
	}
	for _, method := range []string{"status", "check_rockspec?package=words&version=3.0-1"} {
		if w := call("GET", "/luarocks/"+all+"/api/1/"+owner+"/"+method, ""); w.Code != 405 || len(errorsOf(w)) != 1 {
			t.Fatal("group upload API", method, w.Code, w.Body.String())
		}
	}
	if w := call("POST", "/luarocks/"+all+"/api/1/"+owner+"/upload", ""); w.Code != 405 {
		t.Fatal("group upload", w.Code)
	}
	upload := rock(filepath.Join(private, "work", "to-group"), "words", "3.0-1", "return { punct = \"!!!\" }\n", "")
	if out, err := run(filepath.Dir(upload), "upload", "--server="+endpoint(all), "--temp-key="+owner, upload); err == nil {
		t.Fatal("stock upload to a group succeeded", out)
	}
	for _, member := range []string{team, shared} {
		if _, err := s.DB.ArtifactForPublication(ctx, admin, member, "words-3.0-1.rockspec"); err == nil {
			t.Fatal("a group upload reached a member", member)
		}
	}

	// A group never widens access to a restricted member, and another tenant
	// cannot read the group.
	if w := call("GET", "/luarocks/"+guarded+"/manifest", reader); w.Code == 200 {
		t.Fatal("reader read a restricted member's manifest through the group")
	}
	if w := call("GET", "/luarocks/"+guarded+"/hidden-1.0-1.src.rock", reader); w.Code == 200 {
		t.Fatal("reader read a restricted member's rock through the group")
	}
	if got := listed(manifest(owner, guarded), "hidden"); strings.Join(got, ",") != "1.0-1" {
		t.Fatal("administrator view of the guarded group", got)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-rocks-group-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"manifest", "words-1.0-1.src.rock"} {
		if w := call("GET", "/luarocks/"+all+"/"+path, other); w.Code == 200 {
			t.Fatal("another tenant read the group", path)
		}
	}
	if _, out, err := install(all, other, "words"); err == nil {
		t.Fatal("another tenant installed through the group", out)
	}
}
