//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/luarock"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock luarocks uploads a two-rock graph to a source tenant; a replica in
// another tenant pulls it, and stock luarocks installs and runs the graph
// from the replica. The replica refuses uploads, and a source denial of the
// dependency's source rock makes a fresh install fail.
func TestReplicationPullsLuaRocksWithStockLuaRocks(t *testing.T) {
	replicationLuaRocksJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsLuaRocksWithStockLuaRocks(t *testing.T) {
	replicationLuaRocksJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesLuaRocksWithStockLuaRocks(t *testing.T) {
	replicationLuaRocksJourney(t, true, false)
}

func replicationLuaRocksJourney(t *testing.T, push, installations bool) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "rocks-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "rocks"
	p.replicaRepositories(repo, store.LuaRocksFormat)
	// The replica's credentials address the replica's installation.
	endpointOn := func(base, token string) string {
		u, err := url.Parse(base + "/luarocks/" + repo)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			u.User = url.UserPassword("rocks", token)
		}
		return u.String()
	}
	endpoint := func(token string) string {
		if token == p.replicaReader || token == p.replicaAdmin {
			return endpointOn(p.rbase, token)
		}
		return endpointOn(p.base, token)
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
	version, _ := run(private, "--version")
	t.Logf("stock %s", strings.ReplaceAll(strings.TrimSpace(version), "\n", " "))

	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	rock := func(name, version, module, dependency string) string {
		t.Helper()
		upstreamVersion := strings.Split(version, "-")[0]
		archive := filepath.Join(work, name+"-"+upstreamVersion+".tar.gz")
		writeTarGz(t, archive, map[string]string{name + "-" + upstreamVersion + "/src/" + name + ".lua": module})
		dependencies := `"lua >= 5.1"`
		if dependency != "" {
			dependencies += `, "` + dependency + `"`
		}
		spec := "package = \"" + name + "\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"" +
			name + "-" + upstreamVersion + "\",\n}\ndescription = {\n   summary = \"cratectl " + name + " replication proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   " +
			dependencies + ",\n}\nbuild = {\n   type = \"builtin\",\n   modules = {\n      [\"" + name + "\"] = \"src/" + name + ".lua\",\n   },\n}\n"
		file := filepath.Join(work, name+"-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for _, spec := range []string{rock("words", "1.0-1", "return { punct = \"!\" }\n", ""),
		rock("greeter", "1.0-1", "local words = require(\"words\")\nreturn { greet = function() return \"Hello, replica\" .. words.punct end }\n", "words >= 1.0")} {
		if out, err := run(work, "upload", "--server="+endpoint(""), "--temp-key="+p.sourceOwner, spec); err != nil {
			t.Fatal("upload", filepath.Base(spec), err, out)
		}
	}
	if got := p.sync(repo); got["copied"] != 4 {
		t.Fatal("first pass", got)
	}
	installs := 0
	install := func() (string, string, error) {
		installs++
		tree := filepath.Join(private, "tree", strconv.Itoa(installs))
		out, err := run(private, "--tree="+tree, "install", "--only-server="+endpoint(p.replicaReader), "greeter")
		return tree, out, err
	}
	tree, out, err := install()
	if err != nil {
		t.Fatal("install from the replica", err, out)
	}
	cmd := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("greeter").greet())`)
	cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
	if greeting, err := cmd.CombinedOutput(); err != nil || string(greeting) != "Hello, replica!" {
		t.Fatal("installed graph from the replica", err, string(greeting))
	}
	if out, err := run(work, "upload", "--server="+endpointOn(p.rbase, ""), "--temp-key="+p.replicaAdmin, filepath.Join(work, "words-1.0-1.rockspec")); err == nil {
		t.Fatal("upload to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	words := luarock.FileName("words", "1.0-1", luarock.ArchSource)
	digest := p.artifacts(repo)[words]
	if digest == "" || digest != crypt.Digest(mustRead(t, filepath.Join(work, words))) {
		t.Fatal("source does not hold the uploaded source rock", words, digest)
	}
	p.deny(repo, words, digest)
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := install(); err == nil {
		t.Fatal("install succeeded without the withdrawn dependency", out)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
