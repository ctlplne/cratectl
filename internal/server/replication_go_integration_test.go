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
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// goModuleZip builds a module@version ZIP with a root go.mod and one file.
func goModuleZip(t *testing.T, module, version, goMod, file, source string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for path, body := range map[string]string{"go.mod": goMod, file: source} {
		w, err := archive.Create(module + "@" + version + "/" + path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Stock curl uploads a library module and a dependent module to a source
// tenant; a replica in another tenant pulls the three representations of
// each over HTTPS, repeating the hosted archive and info checks, and the
// stock go command resolves and runs a program through the replica as its
// GOPROXY. The replica refuses uploads, refuses a ZIP whose go.mod is not the
// bundle's and a non-canonical info, and a source denial of the library
// makes a fresh resolution fail.
func TestReplicationPullsGoModulesWithStockGo(t *testing.T) { replicationGoJourney(t, false) }

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsGoModulesWithStockGo(t *testing.T) {
	replicationGoJourney(t, true)
}

func replicationGoJourney(t *testing.T, installations bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "go-replica", true, installations)
	defer done()
	const repo = "gomods"
	p.repositories(repo, "go")
	private := t.TempDir()
	header := func(token string) string {
		path := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(path, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	upload := func(token, module, version string, data []byte) string {
		t.Helper()
		file := filepath.Join(private, "upload.zip")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		base := p.base
		if token == p.replicaAdmin {
			base = p.rbase
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header(token), "--header", "X-Cratectl-Module-Time: 2026-12-15T10:00:00Z", "--upload-file", file,
			base+"/go/"+repo+"/"+module+"/@v/"+version+".zip")
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	const lib, app = "example.test/replica/lib", "example.test/replica/app"
	libZip := goModuleZip(t, lib, "v1.0.0", "module "+lib+"\n\ngo 1.21\n", "lib.go", "package lib\n\n// Greeting is replicated.\nconst Greeting = \"Hello from a Go replica\"\n")
	appZip := goModuleZip(t, app, "v1.0.0", "module "+app+"\n\ngo 1.21\n\nrequire "+lib+" v1.0.0\n", "app.go",
		"package app\n\nimport \""+lib+"\"\n\n// Greet greets.\nfunc Greet() string { return lib.Greeting }\n")
	for module, data := range map[string][]byte{lib: libZip, app: appZip} {
		if code := upload(p.sourceOwner, module, "v1.0.0", data); code != "201" {
			t.Fatal("source upload", module, code)
		}
	}
	if got := p.replicate(repo); got["copied"] != 6 {
		t.Fatal("first pass", got)
	}

	// The stock go command resolves and runs a program through the replica.
	host := strings.TrimPrefix(p.rbase, "https://")
	netrc := filepath.Join(private, "netrc")
	hostname, _, _ := strings.Cut(host, ":")
	if err := os.WriteFile(netrc, []byte("machine "+host+" login token password "+p.replicaReader+"\nmachine "+hostname+" login token password "+p.replicaReader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runs := 0
	resolve := func() (string, error) {
		runs++
		dir := filepath.Join(private, "consumer-"+string(rune('a'+runs)))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"go.mod":  "module example.test/consumer\n\ngo 1.21\n\nrequire " + app + " v1.0.0\n",
			"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"" + app + "\"\n)\n\nfunc main() { fmt.Println(app.Greet()) }\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		var out, diagnostics bytes.Buffer
		cmd := exec.Command(goCLI, "run", "-mod=mod", ".")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &diagnostics
		cmd.Env = []string{"PATH=" + filepath.Dir(goCLI) + ":/usr/bin:/bin", "HOME=" + private, "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOTELEMETRY=off",
			"GOPROXY=" + p.rbase + "/go/" + repo, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=off", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + p.caFile,
			"GOMODCACHE=" + filepath.Join(dir, "modcache"), "GOPATH=" + filepath.Join(dir, "gopath"), "GOCACHE=" + filepath.Join(private, "buildcache"), "CGO_ENABLED=0"}
		err := cmd.Run()
		// The module cache is read-only by design; let TempDir remove it.
		_ = filepath.WalkDir(filepath.Join(dir, "modcache"), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr == nil && entry.IsDir() {
				_ = os.Chmod(path, 0700)
			}
			return nil
		})
		if err != nil {
			return out.String() + diagnostics.String(), err
		}
		return out.String(), nil
	}
	if out, err := resolve(); err != nil || strings.TrimSpace(out) != "Hello from a Go replica" {
		t.Fatal("go run through the replica", err, out)
	}
	exportPath := replicaGoExport(t, p, repo, lib, goCLI)
	if code := upload(p.replicaAdmin, lib, "v1.1.0", goModuleZip(t, lib, "v1.1.0", "module "+lib+"\n\ngo 1.21\n", "lib.go", "package lib\n")); code != "405" {
		t.Fatal("replica accepted an upload", code)
	}

	// The replica repeats the hosted checks itself.
	ctx := context.Background()
	var zipEntry, infoEntry store.ReplicationEntry
	entries, _, err := p.s.DB.ReplicationEntries(ctx, p.source, repo, "", store.ReplicationPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Path {
		case lib + "/@v/v1.0.0.zip":
			zipEntry = e
		case lib + "/@v/v1.0.0.info":
			infoEntry = e
		}
	}
	if zipEntry.Path == "" || infoEntry.Path == "" {
		t.Fatal("source entries", len(entries))
	}
	replicaRepo := store.Repository{Name: repo, Format: "go"}
	derive := func(e store.ReplicationEntry, data []byte) string {
		object, err := p.rs.Blobs.Put(ctx, p.replica.Tenant, bytes.NewReader(data), "", int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		return p.rs.replicationDerive(ctx, p.replica, replicaRepo, &e, object)
	}
	if failure := derive(zipEntry, libZip); failure != "" {
		t.Fatal("valid ZIP refused", failure)
	}
	// A bundle whose ZIP digest names an archive with another go.mod.
	other := goModuleZip(t, lib, "v1.0.0", "module "+lib+"\n\ngo 1.22\n", "lib.go", "package lib\n")
	var metadata store.GoModuleMetadata
	if err := json.Unmarshal(zipEntry.Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata.Digests["zip"] = crypt.Digest(other)
	mismatched := zipEntry
	mismatched.Digest, mismatched.Size = metadata.Digests["zip"], int64(len(other))
	if mismatched.Metadata, err = json.Marshal(metadata); err != nil {
		t.Fatal(err)
	}
	if failure := derive(mismatched, other); failure != "upstream_archive_invalid" {
		t.Fatal("a ZIP with another go.mod was accepted", failure)
	}
	if failure := derive(infoEntry, []byte(`{"Version":"v1.0.0","Time":"2026-12-15T10:00:00Z","Origin":{}}`)); failure != "upstream_metadata_invalid" {
		t.Fatal("non-canonical info accepted", failure)
	}

	// A source denial of the library withdraws its bundle from the replica.
	for path, digest := range p.artifacts(repo) {
		if strings.HasPrefix(path, lib+"/") && strings.HasSuffix(path, ".zip") {
			p.deny(repo, path, digest)
		}
	}
	if got := p.replicate(repo); got["withdrawn"] < 1 {
		t.Fatal("denial pass", got)
	}
	if w := goHTTP(t, p.rs, p.replicaAdmin, "GET", exportPath+"/zip?generation=1", nil); w.Code != 404 || !strings.Contains(w.Body.String(), "artifact_deleted") {
		t.Fatal("earlier export after withdrawal", w.Code)
	}
	retired := store.GoExportRequest{Repository: repo, Module: lib, Version: "v1.0.0", Retired: true, LifetimeSeconds: 300}
	if w := lifecycleHTTP(t, p.rs, p.replicaAdmin)("POST", "/api/v1/go/exports/preview", retired, ""); w.Code != 403 && w.Code != 409 {
		t.Fatal("retired snapshot of a source withdrawal", w.Code, w.Body.String())
	}
	if out, err := resolve(); err == nil {
		t.Fatal("resolved a module denied at the source", out)
	}
	for _, kind := range []string{"mod", "info", "zip"} {
		if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/go/"+repo+"/"+lib+"/@v/v1.0.0."+kind, ""); w.Code == 200 {
			t.Fatal("the replica served a representation of a withdrawn version", kind)
		}
	}
	if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/go/"+repo+"/"+lib+"/@v/list", ""); strings.Contains(w.Body.String(), "v1.0.0") {
		t.Fatal("the replica listed a withdrawn version", w.Code, w.Body.String())
	}
}

// A replica's export binds the observed route to all three original files.
// The independent trust anchor is the replica's externally signed journal.
func replicaGoExport(t *testing.T, p *replicationPair, repo, module, goCLI string) string {
	t.Helper()
	ctx := t.Context()
	req := store.GoExportRequest{Repository: repo, Module: module, Version: "v1.0.0", LifetimeSeconds: 600}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	const api = "/api/v1/go/exports"
	if w := goHTTP(t, p.rs, p.replicaReader, "POST", api, body, "Idempotency-Key", "reader-export"); w.Code != 403 {
		t.Fatal("reader export", w.Code)
	}
	w := goHTTP(t, p.rs, p.replicaAdmin, "POST", api, body, "Idempotency-Key", "replica-export")
	var session store.GoExportSession
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil {
		t.Fatal("replica export", w.Code, w.Body.String())
	}
	path := api + "/" + session.ID
	read := func(kind string) []byte {
		t.Helper()
		w := goHTTP(t, p.rs, p.replicaAdmin, "GET", path+"/"+kind+"?generation=1", nil)
		if w.Code != 200 {
			t.Fatal("read export", kind, w.Code)
		}
		return w.Body.Bytes()
	}
	raw := read("manifest")
	origin := p.s.replicationIdentity(p.source.Tenant, repo)
	if !bytes.Contains(raw, []byte(origin)) || bytes.Contains(raw, []byte(p.base)) {
		t.Fatal("missing opaque replication source or disclosed feed URL")
	}
	manifest, err := store.ParseGoExportManifest(raw)
	if err != nil || manifest.Tenant != p.replica.Tenant || crypt.Digest(raw) != session.Manifest.Digest ||
		manifest.Profile != store.GoReplicaExportProfile || len(manifest.ReplicationSources) != 1 || manifest.ReplicationSources[0] != origin {
		t.Fatal("replica export manifest", err)
	}
	page, err := p.rs.DB.JournalEvents(ctx, p.replica, 0, crypt.MaxJournalPageEvents)
	if err != nil || page.More || page.Through < session.CreatedSequence {
		t.Fatal("expected one complete replica journal page", err)
	}
	statement, err := crypt.JournalCheckpointBytes(crypt.JournalAnchor{Tenant: p.replica.Tenant, Sequence: page.Through, Hash: page.ThroughHash})
	if err != nil {
		t.Fatal(err)
	}
	journal, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	d := newDistributionSite(t, p)
	if err := os.Chmod(d.private, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		t.Helper()
		if err := os.WriteFile(d.path(name), b, 0600); err != nil {
			t.Fatal(err)
		}
		return d.path(name)
	}
	checkpoint := write("checkpoint.json", statement)
	signature := d.run(true, d.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", d.path("signer.pem"), "-in", checkpoint)
	args := []string{"go-module-offline", "--repository", repo, "--module", module, "--version", req.Version,
		"--export-id", session.ID, "--manifest-file", write("manifest.json", raw),
		"--journal-file", write("journal.jsonl", append(journal, '\n')), "--journal-tenant", p.replica.Tenant,
		"--journal-event-sequence", strconv.FormatInt(session.CreatedSequence, 10),
		"--journal-through", strconv.FormatInt(page.Through, 10), "--journal-through-hash", page.ThroughHash,
		"--checkpoint-file", checkpoint, "--checkpoint-key-file", d.path("signer.pub"),
		"--checkpoint-signature-file", write("checkpoint.sig", []byte(signature)), "--output-directory", d.path("offline")}
	for _, kind := range []string{"zip", "mod", "info"} {
		args = append(args, "--"+kind+"-file", write("original."+kind, read(kind)))
	}
	// A different, well-formed source identity must not verify against the
	// selected creation event, even when none of the module bytes changed.
	other := p.rs.replicationIdentity(p.replica.Tenant, repo)
	write("manifest.json", bytes.Replace(raw, []byte(origin), []byte(other), 1))
	d.run(false, d.cli, args...)
	if _, err := os.Stat(d.path("offline")); !os.IsNotExist(err) {
		t.Fatal("a detached origin produced offline output")
	}
	write("manifest.json", raw)
	var receipt struct {
		Proxy  string `json:"goproxy"`
		Export struct {
			Sources []string `json:"replication_sources"`
		} `json:"export_snapshot"`
	}
	if json.Unmarshal([]byte(d.run(true, d.cli, args...)), &receipt) != nil || !strings.HasPrefix(receipt.Proxy, "file:") ||
		len(receipt.Export.Sources) != 1 || receipt.Export.Sources[0] != origin {
		t.Fatal("missing offline file proxy or replication source")
	}
	if copied, err := os.ReadFile(d.path("offline/export-manifest.json")); err != nil || !bytes.Equal(copied, raw) {
		t.Fatal("offline export changed replica provenance", err)
	}
	if zip := downloadOfflineGo(t, d, goCLI, receipt.Proxy, module+"@"+req.Version); crypt.Digest(zip) != manifest.Artifacts[0].Digest {
		t.Fatal("offline Go ZIP differs")
	}

	// Simulate an interrupted change of origin. No export may attribute
	// files from two different routes to a single source.
	if err := p.rs.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE cratectl.replication_entries SET origin=jsonb_set(origin,'{0,source}',to_jsonb($3::text))
WHERE repository=$1 AND path=$2`, repo, module+"/@v/"+req.Version+".mod", other)
		if err == nil && tag.RowsAffected() != 1 {
			t.Fatal("expected exactly one replica entry")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := goHTTP(t, p.rs, p.replicaAdmin, "POST", api+"/preview", body); w.Code != 409 {
		t.Fatal("mixed replica routes", w.Code)
	}
	p.replicate(repo)
	if w := goHTTP(t, p.rs, p.replicaAdmin, "POST", api+"/preview", body); w.Code != 200 {
		t.Fatal("reconciled replica routes", w.Code)
	}
	return path
}

// Stock Go consumes only this test's private file proxy. Separate scratch
// paths avoid both a preexisting cache and a background user profile.
func downloadOfflineGo(t *testing.T, d *distributionSite, goCLI, proxy, coordinate string) []byte {
	t.Helper()
	if !strings.HasPrefix(proxy, "file:") {
		t.Fatal("expected a private file proxy")
	}
	cmd := exec.CommandContext(t.Context(), goCLI, "mod", "download", "-json", coordinate)
	cmd.Dir = d.private
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GOPATH=" + d.path("gopath"), "GOCACHE=" + d.path("build"), "GOAUTH=off", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOTELEMETRY=off",
		"GOPROXY=" + proxy, "GOSUMDB=off", "GOVCS=*:off", "GOFLAGS=-modcacherw", "GOMODCACHE=" + d.path("download")}
	var download struct{ Zip string }
	out, err := cmd.CombinedOutput()
	if err != nil || json.Unmarshal(out, &download) != nil {
		t.Fatal("stock Go offline download", err, string(out))
	}
	zip, err := os.ReadFile(download.Zip)
	if err != nil {
		t.Fatal(err)
	}
	return zip
}
