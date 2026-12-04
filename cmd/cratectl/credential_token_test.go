// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCredentialTokenOutputIsRequiredAndNew(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "token")
	id := "/api/v1/credentials/ctk_" + strings.Repeat("a", 32)
	for _, c := range []struct {
		method, path, output string
		ok                   bool
	}{
		{"POST", "/api/v1/credentials", "", false},
		{"POST", id + "/rotate", "", false},
		{"POST", "/api/v1/credentials", out, true},
		{"POST", id + "/rotate", out, true},
		{"POST", id + "/revoke", out, false},
		{"POST", id + "/revoke", "", true},
		{"GET", "/api/v1/credentials", out, false},
		{"GET", "/api/v1/credentials", "", true},
	} {
		if e := checkTokenOutput(c.method, c.path, c.output); (e == nil) != c.ok {
			t.Error(c.method, c.path, c.output, e)
		}
	}
	if e := os.WriteFile(out, nil, 0o600); e != nil {
		t.Fatal(e)
	}
	if checkTokenOutput("POST", "/api/v1/credentials", out) == nil {
		t.Fatal("an existing token output was accepted")
	}
}

func TestCredentialResponseNeverPrintsTheToken(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "token")
	secret := "tok_" + strings.Repeat("Z", 40)
	var printed bytes.Buffer
	body := `{"id":"ctk_` + strings.Repeat("b", 32) + `","role":"reader","token":"` + secret + `"}`
	if e := writeCredentialResponse(&printed, strings.NewReader(body), out); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(printed.String(), secret) || !strings.Contains(printed.String(), `"role":"reader"`) {
		t.Fatal("printed response", printed.String())
	}
	data, e := os.ReadFile(out)
	if e != nil || string(data) != secret+"\n" {
		t.Fatal("token file", string(data), e)
	}
	if info, e := os.Stat(out); runtime.GOOS != "windows" && (e != nil || info.Mode().Perm() != 0o600) {
		t.Fatal("token file mode", info.Mode(), e)
	}
	// A replay carries no token and writes no file.
	printed.Reset()
	replay := filepath.Join(dir, "replay")
	if e := writeCredentialResponse(&printed, strings.NewReader(`{"id":"x","token":null}`), replay); e != nil || !strings.Contains(printed.String(), `"token":null`) {
		t.Fatal("replay", printed.String(), e)
	}
	if _, e := os.Stat(replay); e == nil {
		t.Fatal("a replay wrote a token file")
	}
	// An existing file is never overwritten.
	if e := writeCredentialResponse(&printed, strings.NewReader(body), out); e == nil || !strings.Contains(e.Error(), "revoke it") {
		t.Fatal("overwrite", e)
	}
}
