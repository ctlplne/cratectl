//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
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
)

// Stock luarocks against a real cratectld process: an upload cut off
// midway leaves no rock; after a full upload the daemon is killed and
// restarted, and stock luarocks installs both versions and stock Lua runs
// them, with the stored files equal to the client's; a repeated upload of a
// published version with other bytes is still refused.
func TestLuaRocksSurviveDaemonRestartAndInterruptedUpload(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	const tenant = "rocks-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-rocks")
	if code, out := f.request("POST", "/api/v1/repositories", "rocks-process-repository", map[string]any{"name": "rocks", "format": "luarocks", "mode": "hosted"}); code != 0 {
		t.Fatal("create the LuaRocks repository", string(out))
	}
	if code, out := f.request("POST", "/api/v1/repositories", "rocks-process-group", map[string]any{"name": "rocks-all", "format": "luarocks", "mode": "group",
		"settings": map[string]any{"members": []string{"rocks"}}}); code != 0 {
		t.Fatal("create the LuaRocks group", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "rocks-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	endpoint := reclaimPublicURL + "/luarocks/rocks"
	withToken := func() string {
		u, _ := url.Parse(endpoint)
		u.User = url.UserPassword("rocks", reader)
		return u.String()
	}
	groupWithToken := func() string {
		u, _ := url.Parse(reclaimPublicURL + "/luarocks/rocks-all")
		u.User = url.UserPassword("rocks", reader)
		return u.String()
	}
	private := t.TempDir()
	home := filepath.Join(private, "home")
	if err := os.MkdirAll(filepath.Join(home, ".luarocks"), 0o700); err != nil {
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
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	rock := func(version, punct string) string {
		t.Helper()
		upstream := strings.Split(version, "-")[0]
		archive := filepath.Join(work, "words-"+upstream+".tar.gz")
		writeTarGz(t, archive, map[string]string{"words-" + upstream + "/src/words.lua": "return { punct = \"" + punct + "\" }\n"})
		spec := "package = \"words\"\nversion = \"" + version + "\"\nsource = {\n   url = \"file://" + archive + "\",\n   dir = \"words-" + upstream + "\",\n}\n" +
			"description = {\n   summary = \"cratectl restart proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   \"lua >= 5.1\",\n}\n" +
			"build = {\n   type = \"builtin\",\n   modules = {\n      words = \"src/words.lua\",\n   },\n}\n"
		file := filepath.Join(work, "words-"+version+".rockspec")
		if err := os.WriteFile(file, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	upload := func(spec string) (string, error) {
		return run(work, "upload", "--server="+endpoint, "--temp-key="+f.admin, spec)
	}
	if out, err := upload(rock("1.0-1", "!")); err != nil {
		t.Fatal("upload 1.0-1", err, out)
	}

	// An upload cut off midway leaves no rock.
	spec11 := rock("1.1-1", "!!")
	data, err := os.ReadFile(spec11)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /luarocks/rocks/api/1/%s/upload HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nContent-Type: multipart/form-data; boundary=cut\r\nContent-Length: %d\r\n\r\n--cut\r\nContent-Disposition: form-data; name=\"rockspec_file\"; filename=\"words-1.1-1.rockspec\"\r\n\r\n",
		f.admin, len(data)+4096)
	conn.Write(data[:len(data)/2])
	conn.Close()
	if code, _ := f.hosted("GET", "/luarocks/rocks/words-1.1-1.rockspec", nil); code != 404 {
		t.Fatal("an interrupted upload made a rockspec visible", code)
	}

	// A full upload, then the daemon restarts.
	if out, err := upload(spec11); err != nil {
		t.Fatal("upload 1.1-1", err, out)
	}
	_, before := f.hosted("GET", "/luarocks/rocks/words-1.1-1.src.rock", nil)
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-rocks-restarted")
	trees := 0
	for _, v := range [][2]string{{"1.0-1", "!"}, {"1.1-1", "!!"}} {
		trees++
		tree := filepath.Join(private, "tree", strconv.Itoa(trees))
		if out, err := run(private, "--tree="+tree, "install", "--only-server="+withToken(), "words", v[0]); err != nil {
			t.Fatal("install after restart", v[0], err, out)
		}
		cmd := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("words").punct)`)
		cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != v[1] {
			t.Fatal("lua after restart", v[0], err, string(out))
		}
	}
	if code, after := f.hosted("GET", "/luarocks/rocks/words-1.1-1.src.rock", nil); code != 200 || !bytes.Equal(after, before) {
		t.Fatal("the restarted daemon changed a rock's bytes", code)
	}
	// The group over the repository serves the same rock after the restart,
	// and stock luarocks installs it from the group.
	if code, after := f.hosted("GET", "/luarocks/rocks-all/words-1.1-1.src.rock", nil); code != 200 || !bytes.Equal(after, before) {
		t.Fatal("the group served other bytes after the restart", code)
	}
	trees++
	groupTree := filepath.Join(private, "tree", strconv.Itoa(trees))
	if out, err := run(private, "--tree="+groupTree, "install", "--only-server="+groupWithToken(), "words", "1.1-1"); err != nil {
		t.Fatal("install through the group after restart", err, out)
	}
	groupLua := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("words").punct)`)
	groupLua.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + groupTree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
	if out, err := groupLua.CombinedOutput(); err != nil || string(out) != "!!" {
		t.Fatal("lua through the group after restart", err, string(out))
	}
	if local, err := os.ReadFile(filepath.Join(work, "words-1.1-1.src.rock")); err != nil || !bytes.Equal(local, before) {
		t.Fatal("the stored rock differs from the client's", err)
	}
	if out, err := upload(rock("1.1-1", "replaced")); err == nil {
		t.Fatal("a published version was replaced after restart", out)
	}
}
