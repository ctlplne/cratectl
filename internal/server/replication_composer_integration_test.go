//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// composerArchive builds a library ZIP whose composer.json names the package.
func composerArchive(t *testing.T, name, version, require, payload string) []byte {
	t.Helper()
	manifest := map[string]any{"name": name, "version": version, "type": "library", "autoload": map[string]any{"psr-4": map[string]string{"Cratectl\\Replica\\": "src/"}}}
	if require != "" {
		manifest["require"] = map[string]string{require: "^2.1"}
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for path, body := range map[string][]byte{"package/composer.json": data, "package/src/owned.txt": []byte(payload)} {
		w, err := archive.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Stock curl uploads a library and a dependent package to a source tenant;
// a replica in another tenant pulls them over HTTPS, re-deriving Composer
// metadata from the archives, and stock composer installs the dependency
// graph from the replica. The replica refuses uploads, an archive whose
// composer.json contradicts its path is refused, and a source denial of the
// library makes a fresh install fail.
func TestReplicationPullsComposerPackagesWithStockComposer(t *testing.T) {
	replicationComposerJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsComposerPackagesWithStockComposer(t *testing.T) {
	replicationComposerJourney(t, true)
}

func replicationComposerJourney(t *testing.T, installations bool) {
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
	p, done := newReplicationPairOn(t, "composer-replica", true, installations)
	defer done()
	const repo = "phppkgs"
	p.repositories(repo, "composer")
	private := t.TempDir()
	header := func(token string) string {
		path := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(path, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	upload := func(token, path string, data []byte) string {
		t.Helper()
		base := p.base
		if token == p.replicaAdmin {
			base = p.rbase
		}
		file := filepath.Join(private, "upload.zip")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header(token), "--header", "Content-Type: application/zip", "--upload-file", file, base+"/composer/"+repo+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	library := composerArchive(t, "cratectl/replica-lib", "2.1.0", "", "Owned replicated library.\n")
	app := composerArchive(t, "cratectl/replica-app", "1.4.0", "cratectl/replica-lib", "Owned replicated application.\n")
	for path, data := range map[string][]byte{"dist/cratectl/replica-lib/2.1.0.zip": library, "dist/cratectl/replica-app/1.4.0.zip": app} {
		if code := upload(p.sourceOwner, path, data); code != "201" {
			t.Fatal("source upload", path, code)
		}
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}

	// The replica's metadata is its own derivation and equals the source's.
	ctx := context.Background()
	sourceRows, _, err := p.s.DB.ReplicationEntries(ctx, p.source, repo, "", store.ReplicationPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	replicaRows, _, err := p.rs.DB.ReplicationEntries(ctx, p.replica, repo, "", store.ReplicationPageLimit)
	if err != nil || len(replicaRows) != 2 || len(sourceRows) != 2 {
		t.Fatal("entries", err, len(sourceRows), len(replicaRows))
	}
	for n := range replicaRows {
		if replicaRows[n].Path != sourceRows[n].Path || replicaRows[n].Digest != sourceRows[n].Digest || !bytes.Equal(replicaRows[n].Metadata, sourceRows[n].Metadata) {
			t.Fatal("replica metadata diverged", replicaRows[n].Path, string(replicaRows[n].Metadata), string(sourceRows[n].Metadata))
		}
	}

	// Stock composer installs the graph from the replica.
	home := filepath.Join(private, "composer-home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(p.rbase, "https://")
	auth, err := json.Marshal(map[string]any{"http-basic": map[string]any{host: map[string]string{"username": "token", "password": p.replicaReader}}})
	if err != nil {
		t.Fatal(err)
	}
	installs := 0
	install := func() (string, error) {
		installs++
		dir := filepath.Join(private, "consumer-"+string(rune('a'+installs)))
		project, err := json.Marshal(map[string]any{"name": "cratectl/replica-consumer", "require": map[string]string{"cratectl/replica-app": "^1.4"},
			"repositories": []any{map[string]string{"type": "composer", "url": p.rbase + "/composer/" + repo + "/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "composer.json"), project, 0600) != nil {
			t.Fatal("consumer", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + private, "COMPOSER_HOME=" + home, "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"),
			"COMPOSER_CAFILE=" + p.caFile, "COMPOSER_AUTH=" + string(auth), "COMPOSER_NO_INTERACTION=1", "NO_PROXY=*", "no_proxy=*"}
		err = cmd.Run()
		if err == nil {
			for name, want := range map[string]string{"replica-lib": "Owned replicated library.\n", "replica-app": "Owned replicated application.\n"} {
				got, readErr := os.ReadFile(filepath.Join(dir, "vendor", "cratectl", name, "src", "owned.txt"))
				if readErr != nil || string(got) != want {
					t.Fatal("installed package content", name, readErr, string(got))
				}
			}
		}
		return out.String(), err
	}
	if out, err := install(); err != nil {
		t.Fatal("composer install from the replica", err, out)
	}
	if code := upload(p.replicaAdmin, "dist/cratectl/replica-lib/2.2.0.zip", composerArchive(t, "cratectl/replica-lib", "2.2.0", "", "Rejected.\n")); code != "405" {
		t.Fatal("replica accepted an upload", code)
	}

	// The replica inspects archives itself: a composer.json that names
	// another package than the path is refused.
	mismatch := composerArchive(t, "cratectl/other-lib", "3.0.0", "", "Mismatched.\n")
	object, err := p.rs.Blobs.Put(ctx, p.replica.Tenant, bytes.NewReader(mismatch), "", int64(len(mismatch)))
	if err != nil {
		t.Fatal(err)
	}
	entry := store.ReplicationEntry{Path: "dist/cratectl/replica-lib/3.0.0.zip", Digest: object.Digest, Size: object.Size, MediaType: store.ComposerMedia}
	if failure := p.rs.replicationDerive(ctx, p.replica, store.Repository{Name: repo, Format: "composer"}, &entry, object); failure != "upstream_archive_invalid" {
		t.Fatal("mismatched archive", failure)
	}

	// A source denial of the library withdraws it from the replica.
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "replica-lib") {
			p.deny(repo, path, digest)
		}
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := install(); err == nil {
		t.Fatal("installed a library withdrawn at the source", out)
	}
}
