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

	"ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A proxy of registry.npmjs.org that requires SLSA provenance from
// node-semver's GitHub repository, verified offline against Sigstore's
// trusted root: stock npm installs semver 7.8.6, whose provenance GitHub
// Actions signed keylessly and Rekor recorded, and the stored tarball names
// the signing workflow. semver 5.7.2, published before provenance, and
// @sigstore/core 4.0.2, whose provenance names another repository, are
// refused, and after the refusal semver 5.7.2 is withheld from the package
// metadata. Accepting sigstore-js's repository admits @sigstore/core. The
// policy is refused on a hosted repository and with an unusable trusted
// root.
func TestNPMProxyRequiresVerifiedProvenanceWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	trustedRoot, err := os.ReadFile("../crypto/testdata/sigstore/trusted_root.json")
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "npm-provenance")
	defer done()
	const repo = "npmjs-provenance"
	semver := crypto.SigstoreIdentity{Issuer: "https://token.actions.githubusercontent.com", SubjectPrefix: "https://github.com/npm/node-semver/"}
	proxy := func(identities ...crypto.SigstoreIdentity) store.Repository {
		return store.Repository{Name: repo, Format: "npm", Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: npmPublicRegistry, Networks: []string{"0.0.0.0/0", "::/0"}},
				Cache:         store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60},
				NPMProvenance: &store.NPMProvenancePolicy{TrustedRoot: string(trustedRoot), Identities: identities}}}
	}
	for name, r := range map[string]store.Repository{
		"a hosted repository": {Name: "npm-hosted-provenance", Format: "npm", Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{NPMProvenance: proxy(semver).Settings.NPMProvenance}},
		"an unusable trusted root": func() store.Repository {
			r := proxy(semver)
			r.Name, r.Settings.NPMProvenance = "npm-bad-root", &store.NPMProvenancePolicy{TrustedRoot: `{"mediaType": "application/json"}`, Identities: []crypto.SigstoreIdentity{semver}}
			return r
		}(),
	} {
		body, _ := json.Marshal(r)
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/repositories", string(body), "Content-Type", "application/json"); w.Code != 400 {
			t.Fatal("accepted npm provenance on", name, w.Code, w.Body.String())
		}
	}
	mavenRepositories(t, p.s, p.source, proxy(semver))
	reader := provisionReader(t, p, "provenance-consumer")
	private := t.TempDir()
	homes := 0
	install := func(name, version string) (string, error) {
		homes++
		home, dir := filepath.Join(private, "home", strconv.Itoa(homes)), filepath.Join(private, "app", strconv.Itoa(homes))
		registry := p.base + "/npm/" + repo + "/"
		host := strings.TrimPrefix(strings.TrimPrefix(p.base, "http://"), "https://")
		manifest, _ := json.Marshal(map[string]any{"name": "cratectl-provenance", "version": "1.0.0", "private": true, "dependencies": map[string]string{name: version}})
		if os.MkdirAll(home, 0700) != nil || os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry="+registry+"\n//"+host+"/npm/"+repo+"/:_authToken="+reader+"\naudit=false\nfund=false\nupdate-notifier=false\n"), 0600) != nil {
			t.Fatal("npm project")
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, "install", "--no-package-lock", "--cache", filepath.Join(home, "cache"), "--userconfig", filepath.Join(home, ".npmrc"))
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "npm_config_registry=" + registry}
		err := cmd.Run()
		if err == nil {
			got, readErr := os.ReadFile(filepath.Join(dir, "node_modules", name, "package.json"))
			if readErr != nil || !strings.Contains(string(got), `"version": "`+version+`"`) && !strings.Contains(string(got), `"version":"`+version+`"`) {
				t.Fatal("installed package", name, version, readErr)
			}
		}
		return out.String(), err
	}
	if out, err := install("semver", "7.8.6"); err != nil {
		t.Fatal("npm install of a version with accepted provenance", err, out)
	}
	var signer string
	if err := p.s.DB.Tx(context.Background(), p.source, false, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT metadata->'provenance'->>'subject' FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,'semver/-/cratectl/')`, repo).Scan(&signer)
	}); err != nil || !strings.HasPrefix(signer, "https://github.com/npm/node-semver/.github/workflows/") {
		t.Fatal("the stored tarball does not name its signing workflow", signer, err)
	}
	if out, err := install("semver", "5.7.2"); err == nil {
		t.Fatal("npm installed a version without provenance", out)
	}
	if out, err := install("@sigstore/core", "4.0.2"); err == nil {
		t.Fatal("npm installed a version whose provenance names another repository", out)
	}
	w := mavenHTTP(t, p.s, reader, "GET", "/npm/"+repo+"/semver", "")
	var packument struct {
		Versions map[string]any `json:"versions"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &packument) != nil || packument.Versions["7.8.6"] == nil || packument.Versions["5.7.2"] != nil {
		t.Fatal("the refused version is still offered", w.Code, len(packument.Versions))
	}

	// Accepting sigstore-js's repository through a reviewed configuration
	// change admits its package: the change lets refused versions be
	// fetched again under the new policy.
	var current struct {
		SourceRevision int64 `json:"source_revision"`
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/"+repo+"/configuration", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &current) != nil {
		t.Fatal("configuration", w.Code, w.Body.String())
	}
	sigstoreJS := crypto.SigstoreIdentity{Issuer: "https://token.actions.githubusercontent.com", SubjectPrefix: "https://github.com/sigstore/sigstore-js/"}
	change, _ := json.Marshal(map[string]any{"expected_revision": current.SourceRevision, "settings": proxy(semver, sigstoreJS).Settings, "reason": "Accept sigstore-js provenance", "dry_run": false})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/"+repo+"/configuration", string(change), "Content-Type", "application/json", "Idempotency-Key", "provenance-accept-1"); w.Code != 200 {
		t.Fatal("change the publisher identities", w.Code, w.Body.String())
	}
	if out, err := install("@sigstore/core", "4.0.2"); err != nil {
		t.Fatal("npm install of a version from a newly accepted publisher", err, out)
	}
}
