//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Stock Composer reads a restricted hosted repository over HTTPS only with a
// credential granted on it. Anonymous, ungranted and unknown credentials are
// refused, a granted reader cannot upload, revoking the grant or denying the
// library's digest refuses the next install, and another tenant's repository
// with the same name serves only its own bytes.
func TestComposerAuthorizationWithStockComposer(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "composer-other-tenant", true)
	defer done()
	ctx := context.Background()
	const repo = "phpprivate"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "composer", Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: repo, Format: "composer", Mode: "hosted", Access: "tenant"})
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
	granted, ungranted := provision("composer-granted", "reader"), provision("composer-ungranted", "reader")
	grant := func(read bool, key string) {
		t.Helper()
		if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": "composer-granted", "read": read}, key); w.Code != 200 {
			t.Fatal("grant", read, w.Code, w.Body.String())
		}
	}
	grant(true, "composer-grant-read")
	private := t.TempDir()
	upload := func(token, base, repository, path string, data []byte) string {
		t.Helper()
		file := filepath.Join(private, "upload.zip")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		header := filepath.Join(private, "upload.header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header, "--header", "Content-Type: application/zip", "--upload-file", file, base+"/composer/"+repository+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	library := composerArchive(t, "cratectl/private-lib", "2.1.0", "", "Owned private library.\n")
	app := composerArchive(t, "cratectl/private-app", "1.4.0", "cratectl/private-lib", "Owned private application.\n")
	for path, data := range map[string][]byte{"dist/cratectl/private-lib/2.1.0.zip": library, "dist/cratectl/private-app/1.4.0.zip": app} {
		if code := upload(p.sourceOwner, p.base, repo, path, data); code != "201" {
			t.Fatal("owner upload", path, code)
		}
	}
	// The other tenant holds different bytes under the same names.
	otherLibrary := composerArchive(t, "cratectl/private-lib", "2.1.0", "", "Other tenant library.\n")
	otherApp := composerArchive(t, "cratectl/private-app", "1.4.0", "cratectl/private-lib", "Other tenant application.\n")
	for path, data := range map[string][]byte{"dist/cratectl/private-lib/2.1.0.zip": otherLibrary, "dist/cratectl/private-app/1.4.0.zip": otherApp} {
		if code := upload(p.replicaAdmin, p.base, repo, path, data); code != "201" {
			t.Fatal("other tenant upload", path, code)
		}
	}
	host := strings.TrimPrefix(p.base, "https://")
	installs := 0
	installFrom := func(repository, token string) (string, string, error) {
		installs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(installs))
		project, _ := json.Marshal(map[string]any{"name": "cratectl/private-consumer", "require": map[string]string{"cratectl/private-app": "^1.4"},
			"repositories": []any{map[string]string{"type": "composer", "url": p.base + "/composer/" + repository + "/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0700); err != nil || os.WriteFile(filepath.Join(dir, "composer.json"), project, 0600) != nil {
			t.Fatal("consumer", err)
		}
		env := []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + private, "COMPOSER_HOME=" + home, "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"),
			"COMPOSER_CAFILE=" + p.caFile, "COMPOSER_NO_INTERACTION=1", "NO_PROXY=*", "no_proxy=*"}
		if token != "" {
			auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{host: map[string]string{"username": "token", "password": token}}})
			env = append(env, "COMPOSER_AUTH="+string(auth))
		}
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Env = dir, &out, &out, env
		err := cmd.Run()
		payload, _ := os.ReadFile(filepath.Join(dir, "vendor", "cratectl", "private-lib", "src", "owned.txt"))
		return string(payload), out.String(), err
	}
	install := func(token string) (string, string, error) { return installFrom(repo, token) }
	if payload, out, err := install(granted); err != nil || payload != "Owned private library.\n" {
		t.Fatal("granted reader install", err, payload, out)
	}
	for name, token := range map[string]string{"anonymous": "", "ungranted": ungranted, "unknown": strings.Repeat("A", 43)} {
		if _, out, err := install(token); err == nil {
			t.Fatal(name+" install accepted", out)
		}
	}
	if code := upload(granted, p.base, repo, "dist/cratectl/private-lib/2.2.0.zip", composerArchive(t, "cratectl/private-lib", "2.2.0", "", "Rejected.\n")); code != "403" {
		t.Fatal("a reader uploaded", code)
	}
	// The other tenant's equal repository serves its own bytes.
	if payload, out, err := install(p.replicaReader); err != nil || payload != "Other tenant library.\n" {
		t.Fatal("other tenant install", err, payload, out)
	}

	// Revoking the grant refuses the next install; restoring it reads again.
	grant(false, "composer-grant-revoke")
	if _, out, err := install(granted); err == nil {
		t.Fatal("install after the grant was revoked", out)
	}
	grant(true, "composer-grant-restore")
	if payload, out, err := install(granted); err != nil || payload != "Owned private library.\n" {
		t.Fatal("install after the grant was restored", err, payload, out)
	}
	// A reader credential issued through credential administration and
	// granted on the repository installs, and is refused at once when
	// revoked.
	revocable, revoke := issuedReader(t, p.s, p.sourceOwner, "composer-revocable")
	if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": "composer-revocable", "read": true}, "composer-grant-revocable"); w.Code != 200 {
		t.Fatal("grant the revocable reader", w.Code, w.Body.String())
	}
	if payload, out, err := install(revocable); err != nil || payload != "Owned private library.\n" {
		t.Fatal("issued reader install", err, payload, out)
	}
	revoke()
	if _, out, err := install(revocable); err == nil {
		t.Fatal("install with a revoked credential", out)
	}
	// A group over the restricted repository serves its packages only to a
	// caller granted on that member.
	const group = "composer-private-group"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: group, Format: "composer", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo}}})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: group, Format: "composer", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo}}})
	discover := func(token string, want int) {
		t.Helper()
		w := nugetHTTP(t, p.s, token, "GET", "/composer/"+group+"/search.json?q=private-lib", nil, "")
		var doc struct {
			Results []composerSearchResult
			Total   int
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &doc) != nil || doc.Total != want || len(doc.Results) != want || want == 1 && doc.Results[0].Name != "cratectl/private-lib" {
			t.Fatal("Composer tenant search visibility", w.Code, doc.Total, want)
		}
	}
	discover(granted, 1)
	discover(ungranted, 0)
	discover(p.replicaReader, 1)
	if payload, out, err := installFrom(group, granted); err != nil || payload != "Owned private library.\n" {
		t.Fatal("granted reader install through the group", err, payload, out)
	}
	if _, out, err := installFrom(group, ungranted); err == nil {
		t.Fatal("an ungranted reader installed a restricted member's packages through the group", out)
	}
	// A digest denial of the library refuses the next install.
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, repo, "dist/cratectl/private-lib/2.1.0.zip", crypt.Digest(library), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	discover(granted, 0)
	discover(p.replicaReader, 1)
	if _, out, err := install(granted); err == nil {
		t.Fatal("install of a denied library", out)
	}
}
