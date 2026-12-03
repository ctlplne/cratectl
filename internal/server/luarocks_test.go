// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLuaRocksAPIKeyIsTakenOnlyFromTheUploadPath(t *testing.T) {
	key := strings.Repeat("k", 40)
	for path, want := range map[string]string{
		"/luarocks/rocks/api/1/" + key + "/upload":            key,
		"/luarocks/rocks/api/1/" + key + "/upload_rock/12345": key,
		"/luarocks/rocks/api/1/" + key:                        "",
		"/luarocks/rocks/api/2/" + key + "/upload":            "",
		"/luarocks/Rocks/api/1/" + key + "/upload":            "",
		"/lfs/rocks/api/1/" + key + "/upload":                 "",
		"/luarocks/rocks/manifest":                            "",
	} {
		got, ok := luaRocksAPIKey(strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3))
		if got != want || ok != (want != "") {
			t.Fatal(path, got, ok)
		}
	}
	r := httptest.NewRequest("GET", "/luarocks/rocks/api/1/short/check_rockspec", nil)
	r.SetBasicAuth("x", key)
	if _, err := requestCredential(r); err == nil {
		t.Fatal("a malformed path key fell back to basic authentication")
	}
	r = httptest.NewRequest("GET", "/luarocks/rocks/manifest", nil)
	r.SetBasicAuth("x", key)
	if got, err := requestCredential(r); err != nil || got != key {
		t.Fatal("reads use basic authentication", got, err)
	}
}

func TestLuaRocksVersionIDIsStableAndDistinct(t *testing.T) {
	a, b := luaRocksVersionID("words", "1.0-1"), luaRocksVersionID("words", "1.1-1")
	if a != luaRocksVersionID("words", "1.0-1") || a == b || a <= 0 || a >= 1<<48 {
		t.Fatal(a, b)
	}
}

func TestLuaRocksToolVersionNeedsNoCredential(t *testing.T) {
	w := httptest.NewRecorder()
	serveLuaRocksToolVersion(w, httptest.NewRequest("GET", "/luarocks/rocks/api/tool_version?current=3.13.0", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"3.13.0"`) || !strings.Contains(w.Body.String(), `"force_update":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	serveLuaRocksToolVersion(w, httptest.NewRequest("GET", "/luarocks/rocks/api/tool_version?current=%3Cscript%3E", nil))
	if strings.Contains(w.Body.String(), "script") {
		t.Fatal("echoed an arbitrary version", w.Body.String())
	}
}
