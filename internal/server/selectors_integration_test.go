//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// An administrator gives actors path-selected access to a restricted
// repository. With stock curl a selected reader reads only matching paths and
// a selected writer uploads only below its writable selector. Selected access
// never reveals the repository through listings or search, path tricks and
// other repositories are refused, owners can manage selectors, an invalid
// selector is rejected, and revoking the selectors removes access.
func TestPathSelectorsScopeRestrictedRepositoryAccessWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "selectors-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "other", Format: "generic", Mode: "hosted", Access: "restricted"})
	for path, body := range map[string]string{"com/acme/app/1.0/app.jar": "acme app\n", "com/acme/lib/1.0/lib.jar": "acme lib\n", "com/secret/core/1.0/core.jar": "secret core\n", "readme.txt": "readme\n"} {
		mavenPut(t, p.s, p.sourceOwner, "vault", path, body)
	}
	mavenPut(t, p.s, p.sourceOwner, "other", "com/acme/app/1.0/app.jar", "other app\n")
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, writer, owner := provision("acme-reader", "reader"), provision("acme-writer", "writer"), provision("vault-owner", "writer")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: selectors-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--path-as-is", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		if len(upload) == 1 {
			file := filepath.Join(private, "upload"+strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(upload[0]), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	setSelectors := func(token, actor, selectors string) int {
		code, _ := call(token, "PUT", "/api/v1/repositories/vault/selectors", `{"actor": "`+actor+`", "selectors": `+selectors+`}`)
		return code
	}
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 403 && code != 404 {
		t.Fatal("an ungranted reader read a restricted repository", code)
	}
	if code := setSelectors(writer, "acme-writer", `[{"selector": "com/", "write": true}]`); code != 403 {
		t.Fatal("a writer granted itself selectors", code)
	}
	for _, bad := range []string{`[{"selector": "/com/acme/"}]`, `[{"selector": "com/../secret/"}]`, `[{"selector": "com/*/"}]`} {
		if code := setSelectors(p.sourceOwner, "acme-reader", bad); code < 400 {
			t.Fatal("an invalid selector was accepted", bad, code)
		}
	}
	if code := setSelectors(p.sourceOwner, "acme-reader", `[{"selector": "com/acme/", "write": false}, {"selector": "readme.txt", "write": false}]`); code != 200 {
		t.Fatal("set reader selectors", code)
	}
	// Owners manage selectors on repositories they own.
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/owners", `{"owners": ["vault-owner"]}`); code != 200 {
		t.Fatal("owners", code)
	}
	if code := setSelectors(owner, "acme-writer", `[{"selector": "com/acme/app/", "write": true}, {"selector": "com/acme/", "write": false}]`); code != 200 {
		t.Fatal("an owner set selectors", code)
	}
	if code, body := call(owner, "GET", "/api/v1/repositories/vault/selectors?actor=acme-writer", ""); code != 200 || !strings.Contains(body, `"com/acme/app/"`) {
		t.Fatal("read selectors", code, body)
	}

	// The selected reader reads matching paths only.
	for target, want := range map[string]int{"/r/vault/com/acme/app/1.0/app.jar": 200, "/r/vault/com/acme/lib/1.0/lib.jar": 200, "/r/vault/readme.txt": 200,
		"/r/vault/com/secret/core/1.0/core.jar": 403, "/r/vault/com/acme/../secret/core/1.0/core.jar": 403, "/r/vault/com/acmeish/x.jar": 403, "/r/other/com/acme/app/1.0/app.jar": 403} {
		if code, body := call(reader, "GET", target, ""); code != want && !(want == 403 && code == 404) {
			t.Fatal("selected read", target, code, want, body)
		}
	}
	if _, body := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); body != "acme app\n" {
		t.Fatal("selected bytes", body)
	}
	// Selected access reveals nothing through listings, pages or search.
	if code, body := call(reader, "GET", "/api/v1/repositories", ""); code != 200 || strings.Contains(body, `"vault"`) {
		t.Fatal("listing revealed a selected repository", code, body)
	}
	if code, _ := call(reader, "GET", "/api/v1/repositories/vault/artifacts", ""); code == 200 {
		t.Fatal("artifact pages served to a selected reader")
	}
	if code, body := call(reader, "GET", "/api/v1/search?q="+url.QueryEscape("acme"), ""); code != 200 || strings.Contains(body, "vault") {
		t.Fatal("search revealed a selected repository", code, body)
	}
	// The reader cannot upload; the writer uploads only below its writable selector.
	if code, _ := call(reader, "PUT", "/r/vault/com/acme/app/2.0/app.jar", "", "reader app\n"); code < 400 {
		t.Fatal("a selected reader uploaded", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/app/2.0/app.jar", "", "writer app\n"); code != 201 && code != 200 {
		t.Fatal("selected writer upload", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/lib/2.0/lib.jar", "", "writer lib\n"); code != 403 {
		t.Fatal("a writer uploaded below a read-only selector", code)
	}
	if code, _ := call(writer, "GET", "/r/vault/com/acme/lib/1.0/lib.jar", ""); code != 200 {
		t.Fatal("writer read below a read-only selector", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/secret/core/2.0/core.jar", "", "nope\n"); code != 403 {
		t.Fatal("a writer uploaded outside its selectors", code)
	}
	// A repository grant and selectors combine: a revoked grant leaves the
	// selectors in force, and a read grant still writes below a writable
	// selector but nowhere else.
	grant := func(actor, rights string) {
		t.Helper()
		if code, body := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/grants", `{"actor": "`+actor+`", `+rights+`}`); code != 200 {
			t.Fatal("grant", actor, rights, code, body)
		}
	}
	grant("acme-reader", `"read": true, "write": false`)
	if code, _ := call(reader, "GET", "/r/vault/com/secret/core/1.0/core.jar", ""); code != 200 {
		t.Fatal("a granted reader could not read", code)
	}
	grant("acme-reader", `"read": false, "write": false`)
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 200 {
		t.Fatal("a revoked grant disabled the reader's selectors", code)
	}
	if code, _ := call(reader, "GET", "/r/vault/com/secret/core/1.0/core.jar", ""); code != 403 && code != 404 {
		t.Fatal("a revoked grant still read", code)
	}
	grant("acme-writer", `"read": true, "write": false`)
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/app/3.0/app.jar", "", "writer app 3\n"); code != 201 && code != 200 {
		t.Fatal("a read grant blocked a writable selector", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/secret/core/3.0/core.jar", "", "nope\n"); code != 403 {
		t.Fatal("a read grant wrote outside its writable selector", code)
	}
	grant("acme-writer", `"read": false, "write": false`)
	// Revocation removes access.
	if code := setSelectors(p.sourceOwner, "acme-reader", `[]`); code != 200 {
		t.Fatal("revoke", code)
	}
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 403 && code != 404 {
		t.Fatal("a revoked reader still read", code)
	}
	// Another tenant cannot see or manage these selectors.
	if code, _ := call(p.replicaAdmin, "GET", "/api/v1/repositories/vault/selectors?actor=acme-writer", ""); code != 404 {
		t.Fatal("another tenant read selectors", code)
	}
}
