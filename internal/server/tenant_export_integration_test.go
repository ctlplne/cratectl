//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// An administrator leaves with everything that a tenant has: the files, the
// records of its repositories, grants, releases, builds, SBOMs, holds and settings,
// and the whole journal, which names who took it. The export outlasts broken
// connections, goes on after it was killed, takes everything else when one file is
// damaged, and later fetches only what is new. It is checked without a server, and
// any change is found. Stock pip, npm, Go and ORAS use the folder alone. What
// policy withholds or somebody deleted stays behind, its record does not.
// Credentials, and what another tenant has, are nowhere in it. Nobody but an
// administrator can make one.
func TestTenantLeavesWithEverythingItHas(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	root, _ := filepath.Abs("../..")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectl; integration never silently skips")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	// The server can break the first answers, let files wait after a number of
	// them, and counts the files it gives.
	var mu sync.Mutex
	breaks, given, ranged, enough := map[string]int{}, 0, 0, 1<<30
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cut := 0
		for prefix, bytes := range breaks {
			if strings.HasPrefix(r.URL.Path, prefix) {
				cut = bytes
				delete(breaks, prefix)
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/export/objects/") {
			given++
			if r.Header.Get("Range") != "" {
				ranged++
			}
			if given > enough {
				mu.Unlock()
				<-r.Context().Done()
				panic(http.ErrAbortHandler)
			}
		}
		mu.Unlock()
		if cut > 0 {
			answer := httptest.NewRecorder()
			s.ServeHTTP(answer, r)
			w.WriteHeader(answer.Code)
			_, _ = w.Write(answer.Body.Bytes()[:min(cut, answer.Body.Len())])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(origin.Close)
	s.PublicURL, s.PrivateUpstreamNetworks = origin.URL, []string{"127.0.0.1/32"}
	changes := 0
	send := func(want int, token, method, path, body string, header ...string) string {
		t.Helper()
		changes++
		w := mavenHTTP(t, s, token, method, path, body, append(header, "Idempotency-Key", fmt.Sprintf("tenant-export-%d", changes))...)
		if w.Code != want {
			t.Fatal(method, path, w.Code, "want", want, w.Body.String())
		}
		return w.Body.String()
	}

	// What the tenant has.
	upstreamSecret := grantActor(t, d.OwnerDSN, identity.Tenant, "export-source", "reader")
	s.UpstreamCredentials[identity.Tenant+"/source"] = UpstreamCredential{Value: upstreamSecret, AllowedURL: origin.URL + "/r/files/"}
	module := gomodule.Coordinate{Module: "go.cratectl.invalid/Owned/app", Version: "v1.0.0"}
	archive, _ := goPublicationFixture(t, module, "a module to keep")
	mavenRepositories(t, s, identity, store.Repository{Name: "my-go", Format: "go", Mode: "hosted", Access: "tenant"})
	if w := goHTTP(t, s, admin, "PUT", "/go/my-go/"+module.Prefix()+".zip", archive); w.Code != 201 {
		t.Fatal("publish a module", w.Code, w.Body.String())
	}
	for _, format := range []string{"generic", "maven", "npm", "pypi"} {
		mavenRepositories(t, s, identity, store.Repository{Name: "my-" + format, Format: format, Mode: "hosted", Access: "restricted"})
		if _, _, w := publishNativeLifecycleFixture(t, s, admin, "my-"+format, format); w.Code >= 300 {
			t.Fatal("publish", format, w.Code, w.Body.String())
		}
	}
	mavenRepositories(t, s, identity, store.Repository{Name: "my-oci", Format: "oci", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "live", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "gone", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "reviewed", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true},
		store.Repository{Name: "mirror", Format: "generic", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: origin.URL + "/r/files/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "source"}, Cache: store.CacheSettings{FreshSeconds: 60, AllowNoStore: true}}})
	wheel, data := pythonWheel(t, "exported", "1.0", "", "value = 'exported'\n")
	form, kind := uploadForm(t, "content", wheel, data, [2]string{":action", "file_upload"}, [2]string{"name", "exported"}, [2]string{"version", "1.0"})
	if w := mavenHTTP(t, s, admin, "POST", "/pypi/my-pypi/", form, "Content-Type", kind); w.Code >= 300 {
		t.Fatal("upload a wheel", w.Code, w.Body.String())
	}
	image := lifecyclePublish(t, s, admin, "my-oci", "a picture")
	texts := map[string]string{"files/plain.txt": "plain\n", "files/sub/dir/ümlaut name.txt": "a name to keep\n", "reviewed/good.txt": "approved\n", "reviewed/waiting.txt": "nobody has looked\n", "files/bad.txt": "denied\n", "files/old.txt": "deleted\n", "files/twin.txt": "plain\n", "gone/last.txt": "of a removed repository\n"}
	for name, text := range texts {
		repo, path, _ := strings.Cut(name, "/")
		send(201, admin, "PUT", (&urlPath{"/r/" + repo + "/" + path}).escaped(), text)
	}
	galleryDecide(t, s, identity, "reviewed", "good.txt", []byte(texts["reviewed/good.txt"]), "allowed")
	galleryDecide(t, s, identity, "files", "bad.txt", []byte(texts["files/bad.txt"]), "denied")
	discard := func(name string) {
		t.Helper()
		send(200, admin, "PUT", "/api/v1/repositories/files/artifacts/lifecycle", fmt.Sprintf(`{"path":%q,"digest":%q,"action":"delete","expected_revision":0,"reason":"out of date"}`, name, crypt.Digest([]byte(texts["files/"+name]))))
	}
	// The twin has the bytes of a file that stays.
	discard("old.txt")
	discard("twin.txt")
	send(200, admin, "PUT", "/api/v1/repositories/gone/state", `{"action":"remove","expected_revision":0,"reason":"not needed"}`)
	reader := grantActor(t, d.OwnerDSN, identity.Tenant, "export-reader", "reader")
	send(200, admin, "PUT", "/api/v1/repositories/my-npm/grants", `{"actor":"export-reader","read":true,"write":false}`)
	send(200, admin, "PUT", "/api/v1/repositories/my-npm/grants", `{"team":"Exporters","read":true,"write":false}`)
	send(200, admin, "PUT", "/api/v1/repositories/files/labels", `{"labels":{"stage":"keep-me"}}`)
	send(200, admin, "PUT", "/api/v1/repositories/files/artifacts/holds/inquiry", fmt.Sprintf(`{"path":"plain.txt","digest":%q,"action":"hold","expected_revision":0,"reason":"an inquiry"}`, crypt.Digest([]byte(texts["files/plain.txt"]))))
	send(200, admin, "PUT", "/api/v1/release-stages/live", `{"position":1,"required_approvals":0,"targets":{"files":"live"}}`)
	send(201, admin, "POST", "/api/v1/releases", fmt.Sprintf(`{"name":"plain","version":"1.0","artifacts":[{"repository":"files","path":"plain.txt","digest":%q}]}`, crypt.Digest([]byte(texts["files/plain.txt"]))))
	send(201, admin, "PUT", "/api/v1/builds", fmt.Sprintf(`{"name":"plain-build","number":"7","modules":[{"id":"plain","artifacts":[{"name":"plain.txt","repository":"files","path":"plain.txt","sha256":%q}]}]}`, crypt.Digest([]byte(texts["files/plain.txt"]))))
	send(201, admin, "PUT", "/api/v1/repositories/files/sbom?path=plain.txt", `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"plain","documentNamespace":"https://example.test/plain","creationInfo":{"created":"2026-12-25T00:00:00Z","creators":["Tool: words"]},"packages":[]}`)
	// Schedules keep the digest of the credential that asked for them.
	send(200, admin, "PUT", "/api/v1/repositories/files/purge-schedule", `{"interval_seconds":86400,"retired_seconds":7200,"max_targets":50,"reason":"every day","enabled":true,"authorize_future_purges":true}`)
	send(201, admin, "PUT", "/api/v1/maintenance/integrity-schedules/weekly", `{"expected_revision":0,"repository":"files","interval_seconds":604800,"sample_size":13,"enabled":true,"reason":"every week"}`)
	if got := mavenHTTP(t, s, admin, "GET", "/r/mirror/plain.txt", ""); got.Code != 200 {
		t.Fatal("fill the proxy", got.Code, got.Body.String())
	}

	// Another tenant has a file of its own, and one that is the same.
	stranger := grantActor(t, d.OwnerDSN, "export-other", "operator", "admin")
	other, err := s.DB.Authenticate(t.Context(), stranger)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, other, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	const secretWords = "words of the other tenant\n"
	send(201, stranger, "PUT", "/r/files/foreign-name.txt", secretWords)
	send(201, stranger, "PUT", "/r/files/plain.txt", texts["files/plain.txt"])

	// Files leave only within an export, which the journal has, and only by the
	// account that began it.
	object := func(want int, token, digest, export string) {
		t.Helper()
		send(want, token, "GET", "/api/v1/export/objects/"+digest+export, "")
	}
	plain := crypt.Digest([]byte(texts["files/plain.txt"]))
	send(403, reader, "GET", "/api/v1/export/records", "")
	object(403, reader, plain, "?export=1")
	object(400, admin, plain, "")
	object(409, admin, plain, "?export=1")
	begin := func(token string) string {
		t.Helper()
		var header store.TenantExportHeader
		line, _, _ := strings.Cut(send(200, token, "GET", "/api/v1/export/records", ""), "\n")
		if err := json.Unmarshal([]byte(line), &header); err != nil || header.Export < 1 || header.Export > header.Journal.Sequence {
			t.Fatal(line, err)
		}
		return fmt.Sprintf("?export=%d", header.Export)
	}
	if !s.exports.enter(identity.Tenant) {
		t.Fatal("no export runs yet")
	}
	send(503, admin, "GET", "/api/v1/export/records", "")
	begin(stranger)
	s.exports.leave(identity.Tenant)
	mine := begin(admin)
	object(200, admin, plain, mine)
	object(409, grantActor(t, d.OwnerDSN, identity.Tenant, "export-second", "admin"), plain, mine)
	object(409, stranger, plain, mine)
	object(404, stranger, crypt.Digest([]byte(texts["reviewed/good.txt"])), begin(stranger))
	for digest, want := range map[string]int{crypt.Digest([]byte(secretWords)): 404, crypt.Digest([]byte(texts["files/bad.txt"])): 403, crypt.Digest([]byte(texts["reviewed/waiting.txt"])): 403, crypt.Digest([]byte(texts["gone/last.txt"])): 403, strings.Repeat("A", 64): 404} {
		object(want, admin, digest, mine)
	}
	if err := s.DB.Tx(t.Context(), identity, false, func(tx pgx.Tx) error {
		var actor string
		err := tx.QueryRow(t.Context(), `SELECT payload::jsonb->>'actor' FROM cratectl.events WHERE payload::jsonb->>'kind'='tenant.export.started'`).Scan(&actor)
		if err == nil && actor != identity.Actor {
			err = errors.New(actor)
		}
		return err
	}); err != nil {
		t.Error("the journal does not name the export", err)
	}

	private := t.TempDir()
	client := func(name, token string) string {
		config, _ := json.Marshal(map[string]any{"version": 1, "url": origin.URL, "token_file": lifecycleFile(t, private, name+".token", []byte(token+"\n"))})
		return lifecycleFile(t, private, name+".json", config)
	}
	command := func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, private
		return cmd
	}
	run := func(args ...string) (string, error) {
		out, err := command(t.Context(), args...).CombinedOutput()
		return string(out), err
	}
	folder := filepath.Join(private, "export")
	export := func(want bool, config string, more ...string) (receipt struct {
		Objects                int
		Cached_files_left_out  int
		Withheld, Tree_skipped []string
		Counts                 map[string]int
		Journal                crypt.JournalAnchor
		Tenant                 string
	}) {
		t.Helper()
		out, err := run(append([]string{"export", "--config", config, "--output", folder, "--tree"}, more...)...)
		if (err == nil) != want {
			t.Fatal("cratectl export", err, out)
		}
		if raw, err := os.ReadFile(filepath.Join(folder, "export.json")); want && (err != nil || json.Unmarshal(raw, &receipt) != nil || !strings.Contains(out, `"complete":true`)) {
			t.Fatal("export.json", err, string(raw), out)
		}
		return receipt
	}
	administrator := client("administrator", admin)
	export(false, client("reader", reader))
	// The first answers break off, and then the client is killed while files wait.
	mu.Lock()
	breaks["/api/v1/export/records"], breaks["/api/v1/export/objects/"], given, enough = 3000, 3, 0, 5
	mu.Unlock()
	ctx, kill := context.WithCancel(t.Context())
	defer kill()
	killed := command(ctx, "export", "--config", administrator, "--output", folder, "--tree", "--transfers", "1")
	if err := killed.Start(); err != nil {
		t.Fatal(err)
	}
	for waited := 0; ; waited++ {
		mu.Lock()
		waits := given > enough
		mu.Unlock()
		if waits {
			break
		}
		if waited > 1200 {
			t.Fatal("no file waits")
		}
		time.Sleep(50 * time.Millisecond)
	}
	kill()
	_ = killed.Wait()
	mu.Lock()
	if ranged != 1 || len(breaks) != 0 {
		t.Error("the broken file was not continued:", ranged, breaks)
	}
	given, enough = 0, 1<<30
	mu.Unlock()
	if out, err := run("export-verify", "--input", folder); err == nil {
		t.Fatal("an unfinished export was verified", out)
	}
	first := export(true, administrator)
	mu.Lock()
	// Of five answers one was broken and one continued it.
	if given != first.Objects-4 {
		t.Errorf("the export asked for %d files again, of %d", given, first.Objects)
	}
	mu.Unlock()
	withheld := []string{}
	for _, name := range []string{"reviewed/waiting.txt", "files/bad.txt", "files/old.txt", "gone/last.txt"} {
		withheld = append(withheld, crypt.Digest([]byte(texts[name])))
	}
	slices.Sort(withheld)
	if !slices.Equal(first.Withheld, withheld) || len(first.Tree_skipped) != 0 || first.Cached_files_left_out != 1 || first.Tenant != identity.Tenant || first.Counts["repositories"] != 11 || first.Counts["releases"] != 1 {
		t.Fatalf("the receipt %+v, withheld should be %v", first, withheld)
	}
	verify := func(want bool, why string) {
		t.Helper()
		if out, err := run("export-verify", "--input", folder); (err == nil) != want || want && !strings.Contains(out, `"verified":true`) {
			t.Fatal("verify", why, err, out)
		}
	}
	verify(true, "the first export")
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for name, text := range texts {
		path := filepath.Join(folder, "files", filepath.FromSlash(name))
		if raw, err := os.ReadFile(path); (slices.Contains(withheld, crypt.Digest([]byte(text))) || name == "files/twin.txt") != (err != nil) || err == nil && string(raw) != text {
			t.Error("the file at its own path", name, err, string(raw))
		}
	}
	records := read("records.jsonl")
	for _, want := range []string{"keep-me", `"@exporters"`, "plain-build", "SPDXRef-DOCUMENT", "an inquiry", `"kind": "release_stages"`, `"kind": "purge_schedules"`, `"kind": "integrity_schedules"`, "waiting.txt", "bad.txt"} {
		if !strings.Contains(records, want) && !strings.Contains(records, fmt.Sprintf("%x", want)) {
			t.Error("the records lack", want)
		}
	}
	// Nothing that opens a door, and nothing of anybody else.
	if err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		for what, text := range map[string]string{"the administrator's credential": admin, "its digest": crypt.Digest([]byte(admin)), "a reader's credential": reader, "the source's credential": upstreamSecret,
			"the other tenant's words": strings.TrimSpace(secretWords), "the other tenant's file": "foreign-name", "the other tenant": "export-other"} {
			if bytes.Contains(raw, []byte(text)) || strings.Contains(path, text) {
				t.Error("the export holds", what, "in", path)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Stock clients use the folder without any server.
	stock := func(tool string, arguments ...string) string {
		t.Helper()
		program, err := exec.LookPath(tool)
		for _, place := range []string{".cache/bin", ".cache/go/bin", ".cache/cratectl-clients-venv/bin"} {
			if own := filepath.Join(root, place, tool); err != nil {
				if _, missing := os.Stat(own); missing == nil {
					program, err = own, nil
				}
			}
		}
		if err != nil {
			t.Fatal("stock", tool, "is required; integration never silently skips", err)
		}
		cmd := exec.CommandContext(t.Context(), program, arguments...)
		cmd.Env, cmd.Dir = []string{"PATH=" + filepath.Dir(program) + ":/usr/bin:/bin", "HOME=" + private, "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "NPM_CONFIG_USERCONFIG=/dev/null",
			"GOPROXY=file://" + filepath.Join(folder, "files/my-go"), "GOSUMDB=off", "GOFLAGS=-modcacherw", "GOTOOLCHAIN=local", "GOMODCACHE=" + filepath.Join(private, "go")}, private
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Error(tool, "from the folder", err, string(out))
		}
		return string(out)
	}
	stock("pip", "install", "--no-index", "--no-deps", "--target", filepath.Join(private, "python"), "--find-links", filepath.Join(folder, "files/my-pypi"), "exported")
	stock("npm", "install", "--prefix", filepath.Join(private, "node"), "--offline", "--ignore-scripts", "--no-audit", "--no-fund", filepath.Join(folder, "files/my-npm/lifecycle-pkg/-/lifecycle-pkg-1.0.0.tgz"))
	stock("go", "mod", "download", module.Module+"@"+module.Version)
	if raw, err := os.ReadFile(filepath.Join(private, "go/go.cratectl.invalid/!owned/app@v1.0.0/assets/owned.txt")); err != nil || string(raw) != "a module to keep" {
		t.Error("the module from the folder", err, string(raw))
	}
	if out := stock("oras", "manifest", "fetch", "--oci-layout", filepath.Join(folder, "files/my-oci/app")+":latest"); crypt.Digest([]byte(out)) != image {
		t.Error("the image from the folder", out)
	}

	// Later the folder is brought up to date. Only the new file is fetched.
	texts["files/new.txt"] = "published later\n"
	send(201, admin, "PUT", "/r/files/new.txt", texts["files/new.txt"])
	mu.Lock()
	given = 0
	mu.Unlock()
	second := export(true, administrator)
	mu.Lock()
	if given != 1 || second.Objects != first.Objects+1 || second.Journal.Sequence <= first.Journal.Sequence || read("files/files/new.txt") != texts["files/new.txt"] {
		t.Errorf("the second export asked for %d files: %+v", given, second)
	}
	mu.Unlock()
	verify(true, "the second export")
	if third := export(true, administrator, "--with-caches"); third.Cached_files_left_out != 0 || third.Objects != second.Objects || read("files/mirror/plain.txt") != texts["files/plain.txt"] {
		t.Errorf("with the files of the proxy %+v", third)
	}
	verify(true, "with caches")

	// A damaged file does not keep the rest from leaving. The earlier export stays
	// complete until a later one is, here without the file, which was deleted.
	for _, name := range []string{"damaged.txt", "zz-after.txt"} {
		texts["files/"+name] = "bytes of " + name + "\n"
		send(201, admin, "PUT", "/r/files/"+name, texts["files/"+name])
	}
	stored, err := s.Blobs.Open(identity.Tenant, crypt.Digest([]byte(texts["files/damaged.txt"])))
	if err != nil {
		t.Fatal(err)
	}
	_ = stored.Close()
	if err := os.WriteFile(stored.Name(), []byte(strings.ToUpper(texts["files/damaged.txt"])), 0o600); err != nil {
		t.Fatal(err)
	}
	after := crypt.Digest([]byte(texts["files/zz-after.txt"]))
	export(false, administrator)
	verify(true, "the earlier export after one that failed")
	if read("objects/sha256/"+after[:2]+"/"+after) != texts["files/zz-after.txt"] {
		t.Error("a damaged file kept another from leaving")
	}
	discard("damaged.txt")
	if last := export(true, administrator); len(last.Withheld) != len(withheld)+1 {
		t.Errorf("without the damaged file %+v", last)
	}
	verify(true, "without the damaged file")

	// Every change is found.
	for name, change := range map[string]func(string) string{
		"objects/sha256/" + crypt.Digest([]byte(texts["files/new.txt"]))[:2] + "/" + crypt.Digest([]byte(texts["files/new.txt"])): func(t string) string { return strings.ToUpper(t) },
		"records.jsonl":               func(t string) string { return strings.Replace(t, "keep-me", "drop-me", 1) },
		"journal.jsonl":               func(t string) string { return strings.Replace(t, "keep-me", "drop-me", 1) },
		"files/my-oci/app/index.json": func(t string) string { return strings.Replace(t, "latest", "newest", 1) },
		"export.json":                 func(t string) string { return strings.Replace(t, `"objects": `, `"objects": 1`, 1) },
	} {
		before := read(name)
		if changed := change(before); changed == before {
			t.Fatal("nothing to change in", name)
		} else if err := os.WriteFile(filepath.Join(folder, filepath.FromSlash(name)), []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		verify(false, name)
		if err := os.WriteFile(filepath.Join(folder, filepath.FromSlash(name)), []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.SplitAfter(read("records.jsonl"), "\n")
	if err := os.WriteFile(filepath.Join(folder, "records.jsonl"), []byte(strings.Join(slices.Delete(lines, 3, 4), "")), 0o600); err != nil {
		t.Fatal(err)
	}
	verify(false, "a missing record")
}

type urlPath struct{ path string }

func (p urlPath) escaped() string {
	return strings.ReplaceAll(strings.ReplaceAll(p.path, " ", "%20"), "ü", "%C3%BC")
}
