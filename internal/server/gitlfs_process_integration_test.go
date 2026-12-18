//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Git invokes shell helpers with the helper text in argv. Supply the
// isolated test credential only over the helper's standard output.
func gitLFSFixtureHelper(t *testing.T, config, token string) string {
	t.Helper()
	if err := os.WriteFile(config+".credential", []byte("username=lfs\npassword="+token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return "[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && cat \\\"$GIT_CONFIG_GLOBAL.credential\\\"; }; f\"\n"
}

// stockGitLFSSmudge starts from an empty local object cache and feeds a real
// pointer to the stock filter. Keep the reader credential out of argv.
func stockGitLFSSmudge(t *testing.T, endpoint, token string, want []byte) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "gitconfig")
	body := gitLFSFixtureHelper(t, config, token)
	if err := os.WriteFile(config, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, git, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin", "HOME=" + dir,
			"TMPDIR=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + config, "GIT_TERMINAL_PROMPT=0", "NO_PROXY=*"}
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal("stock Git LFS filter", err)
		}
		return out
	}
	run("", "init", "--quiet")
	pointer := "version https://git-lfs.github.com/spec/v1\noid sha256:" + crypt.Digest(want) + "\nsize " + strconv.Itoa(len(want)) + "\n"
	if got := run(pointer, "-c", "lfs.url="+endpoint, "lfs", "smudge", "--", "assets.bin"); !bytes.Equal(got, want) {
		t.Fatal("stock filter did not materialize the exact object", len(got))
	}
}

// Stock git with the stock git-lfs client pushes tracked files to an
// ordinary bare remote while their bytes go to cratectl through the batch
// API and basic transfers; a reader clones and pulls them back. Reader
// uploads, tampered, mismatched and revoked transfer grants, unsupported hash
// algorithms, oversized batches, denial after an action was issued, delete
// and restore, review and another tenant's equal object all fail closed.
func TestGitLFSWithStockGitLFSAcrossPolicyLifecycleAndTenants(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "assets", "assets-review"
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader := provision("lfs-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	endpoint := server.URL + "/lfs/" + repo

	// Stock clients run with an isolated configuration: filters from git-lfs,
	// and a credential helper that answers with one actor's token.
	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": owner, "reader": reader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) string {
		t.Helper()
		out, err := run(actor, dir, args...)
		if err != nil {
			t.Fatal("git", args, err, out)
		}
		return out
	}
	t.Logf("stock %s; %s", strings.TrimSpace(must("writer", private, "--version")), strings.TrimSpace(must("writer", private, "lfs", "version")))

	remote := filepath.Join(private, "remote.git")
	must("writer", private, "init", "--bare", "--quiet", remote)
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+endpoint+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	content := func(label string, size int) []byte {
		return bytes.Repeat([]byte(label+"\n"), size/(len(label)+1)+1)[:size]
	}
	model, texture, model2 := content("model v1", 300<<10), content("texture", 70<<10), content("model v2", 310<<10)
	write := func(dir, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(work, "model.bin", model)
	write(work, "texture.bin", texture)
	write(work, "README.md", []byte("assets\n"))
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin", "README.md")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	if pointer := must("writer", work, "show", "HEAD:model.bin"); !strings.Contains(pointer, "oid sha256:"+crypt.Digest(model)) {
		t.Fatal("model.bin was not committed as an LFS pointer", pointer)
	}
	must("writer", work, "remote", "add", "origin", remote)
	pushed := must("writer", work, "push", "--quiet", "origin", "main")
	t.Logf("first push: %s", pushed)
	held := func(name string, data []byte) bool {
		t.Helper()
		// The publication view: unreviewed bytes are held but not yet consumable.
		a, err := s.DB.ArtifactForPublication(ctx, admin, name, store.GitLFSObjectPath(crypt.Digest(data)))
		return err == nil && a.Size == int64(len(data)) && a.Digest == crypt.Digest(data)
	}
	if !held(repo, model) || !held(repo, texture) {
		t.Fatal("pushed objects were not committed")
	}
	must("writer", work, "push", "--quiet", "origin", "main")

	// A reader clones the ordinary remote and stock git-lfs downloads the bytes.
	clone := filepath.Join(private, "clone")
	must("reader", private, "clone", "--quiet", remote, clone)
	same := func(dir, name string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s in %s: %d bytes, want %d", name, dir, len(got), len(want))
		}
	}
	same(clone, "model.bin", model)
	same(clone, "texture.bin", texture)
	write(work, "model.bin", model2)
	must("writer", work, "commit", "--quiet", "-am", "model v2")
	must("writer", work, "push", "--quiet", "origin", "main")
	must("reader", clone, "pull", "--quiet", "--ff-only")
	same(clone, "model.bin", model2)
	if out := must("reader", clone, "lfs", "fsck"); !strings.Contains(out, "Git LFS fsck OK") {
		t.Fatal("fsck", out)
	}

	// A reader's push uploads nothing.
	must("reader", clone, "lfs", "install", "--local")
	intruder := content("reader upload", 20<<10)
	write(clone, "intruder.bin", intruder)
	must("reader", clone, "add", "intruder.bin")
	must("reader", clone, "commit", "--quiet", "-m", "reader object")
	if out, err := run("reader", clone, "push", "origin", "main"); err == nil || held(repo, intruder) {
		t.Fatal("reader upload accepted", err, out)
	}

	// Batch protocol failures, through the same handler.
	batch := func(token, name, operation string, objects any, extra map[string]any) (*httptest.ResponseRecorder, []gitLFSResult) {
		t.Helper()
		request := map[string]any{"operation": operation, "transfers": []string{"basic"}, "objects": objects}
		for key, value := range extra {
			request[key] = value
		}
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		w := nugetHTTP(t, s, token, http.MethodPost, "/lfs/"+name+"/objects/batch", raw, gitLFSMedia, "Accept", gitLFSMedia)
		var response struct {
			Transfer string         `json:"transfer"`
			Objects  []gitLFSResult `json:"objects"`
		}
		if w.Code == 200 && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Transfer != "basic" ||
			w.Header().Get("Content-Type") != gitLFSMedia) {
			t.Fatal("batch response", w.Body.String())
		}
		return w, response.Objects
	}
	one := func(data []byte) []map[string]any {
		return []map[string]any{{"oid": crypt.Digest(data), "size": len(data)}}
	}
	single := func(token, name, operation string, data []byte) gitLFSResult {
		t.Helper()
		w, objects := batch(token, name, operation, one(data), nil)
		if w.Code != 200 || len(objects) != 1 || objects[0].OID != crypt.Digest(data) {
			t.Fatal(operation, "batch", w.Code, w.Body.String())
		}
		return objects[0]
	}
	if w, _ := batch(reader, repo, "upload", one(intruder), nil); w.Code != 403 || !strings.Contains(w.Body.String(), `"message"`) {
		t.Fatal("reader upload batch", w.Code, w.Body.String())
	}
	if w, _ := batch(reader, repo, "download", one(model), map[string]any{"hash_algo": "sha512"}); w.Code != 409 {
		t.Fatal("sha512 batch", w.Code)
	}
	many := make([]map[string]any, gitLFSBatchObjects+1)
	for n := range many {
		many[n] = map[string]any{"oid": strings.Repeat("0", 63) + strconv.Itoa(n%10), "size": 1}
	}
	if w, _ := batch(reader, repo, "download", many, nil); w.Code != 413 {
		t.Fatal("oversized batch", w.Code)
	}
	if w, objects := batch(reader, repo, "download", []map[string]any{{"oid": strings.ToUpper(crypt.Digest(model)), "size": len(model)}}, nil); w.Code != 200 ||
		objects[0].Error == nil || objects[0].Error.Code != 422 {
		t.Fatal("uppercase object ID", w.Body.String())
	}
	if got := single(reader, repo, "download", intruder); got.Error == nil || got.Error.Code != 404 || got.Actions != nil {
		t.Fatal("missing object", got)
	}
	if got := single(owner, repo, "upload", model); got.Actions != nil || got.Error != nil {
		t.Fatal("held object offered for upload again", got)
	}
	grantPath := func(href string) string {
		t.Helper()
		u, err := url.Parse(href)
		if err != nil || !strings.HasPrefix(href, server.URL+"/lfs/_grant/g1.") {
			t.Fatal("grant", href)
		}
		return u.Path
	}
	redeem := func(method, href string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, grantPath(href), bytes.NewReader(body)))
		return w
	}
	download := single(reader, repo, "download", model2)
	if !download.Authenticated || strings.Contains(download.Actions["download"].Href, reader) {
		t.Fatal("download action", download)
	}
	if w := redeem(http.MethodGet, download.Actions["download"].Href, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), model2) {
		t.Fatal("download grant", w.Code)
	}
	if w := redeem(http.MethodPut, download.Actions["download"].Href, model2); w.Code != 404 {
		t.Fatal("download grant used to upload", w.Code)
	}
	if w := redeem(http.MethodGet, strings.Replace(download.Actions["download"].Href, "/g1.", "/g1.A", 1), nil); w.Code != 404 {
		t.Fatal("tampered grant", w.Code)
	}
	// A grant is sealed to its operation: a writer's download grant cannot be
	// redeemed as an upload by changing the operation in its URL.
	writerDownload := single(owner, repo, "download", model2).Actions["download"].Href
	if w := redeem(http.MethodPut, strings.TrimSuffix(writerDownload, "/download")+"/upload", model2); w.Code != 404 {
		t.Fatal("download grant redeemed as an upload", w.Code)
	}
	fresh := content("fresh object", 9<<10)
	upload := single(owner, repo, "upload", fresh)
	if upload.Actions["upload"].Href == "" || upload.Actions["verify"].Href == "" {
		t.Fatal("upload actions", upload)
	}
	if w := redeem(http.MethodPut, upload.Actions["upload"].Href, content("other bytes!", len(fresh))); w.Code != 422 || held(repo, fresh) {
		t.Fatal("bytes that do not hash to the object ID", w.Code, w.Body.String())
	}
	if w := redeem(http.MethodPut, upload.Actions["upload"].Href, fresh[:len(fresh)-1]); w.Code != 422 || held(repo, fresh) {
		t.Fatal("short upload", w.Code, w.Body.String())
	}
	verifyBody, _ := json.Marshal(map[string]any{"oid": crypt.Digest(fresh), "size": len(fresh)})
	if w := redeem(http.MethodPost, upload.Actions["verify"].Href, verifyBody); w.Code != 404 {
		t.Fatal("verify before upload", w.Code)
	}
	if w := redeem(http.MethodPut, upload.Actions["upload"].Href, fresh); w.Code != 200 || !held(repo, fresh) {
		t.Fatal("upload grant", w.Code, w.Body.String())
	}
	if w := redeem(http.MethodPost, upload.Actions["verify"].Href, verifyBody); w.Code != 200 {
		t.Fatal("verify", w.Code, w.Body.String())
	}
	revoked := provision("lfs-reader-revoked", "reader")
	early := single(revoked, repo, "download", model)
	if err := store.Revoke(ctx, database.OwnerDSN, revoked); err != nil {
		t.Fatal(err)
	}
	if w := redeem(http.MethodGet, early.Actions["download"].Href, nil); w.Code != 401 {
		t.Fatal("revoked credential's grant redeemed", w.Code)
	}

	// Policy: denial withdraws an issued action; delete and restore.
	decide := func(name string, data []byte, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, store.GitLFSObjectPath(crypt.Digest(data)), crypt.Digest(data), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	issued := single(reader, repo, "download", model2)
	decide(repo, model2, "denied")
	if w := redeem(http.MethodGet, issued.Actions["download"].Href, nil); w.Code != 403 {
		t.Fatal("action issued before denial still redeemed", w.Code)
	}
	if got := single(reader, repo, "download", model2); got.Error == nil || got.Error.Code != 403 || got.Actions != nil {
		t.Fatal("denied object offered", got)
	}
	denied := filepath.Join(private, "denied")
	if out, err := run("reader", private, "clone", "--quiet", remote, denied); err == nil {
		t.Fatal("clone smudged a denied object", out)
	}
	decide(repo, model2, "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(data []byte, action string) {
		t.Helper()
		path := store.GitLFSObjectPath(crypt.Digest(data))
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(data),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Git LFS lifecycle proof"}, "git-lfs-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle(texture, "delete")
	if got := single(reader, repo, "download", texture); got.Error == nil || got.Error.Code != 410 {
		t.Fatal("deleted object offered", got)
	}
	if got := single(owner, repo, "upload", texture); got.Error == nil || got.Error.Code != 410 || got.Actions != nil {
		t.Fatal("deleted object offered for upload again", got)
	}
	lifecycle(texture, "restore")
	restored := filepath.Join(private, "restored")
	must("reader", private, "clone", "--quiet", remote, restored)
	same(restored, "texture.bin", texture)
	same(restored, "model.bin", model2)

	// Review: an unreviewed object is not offered until it is allowed.
	must("writer", work, "push", "--quiet", "origin", "main")
	if out, err := run("writer", work, "-c", "lfs.url="+server.URL+"/lfs/"+reviewRepo, "lfs", "push", "--all", "origin"); err != nil {
		t.Fatal("push to the review repository", err, out)
	}
	if !held(reviewRepo, model) {
		t.Fatal("review repository object")
	}
	if got := single(reader, reviewRepo, "download", model); got.Error == nil || got.Error.Code != 403 {
		t.Fatal("unreviewed object offered", got)
	}
	decide(reviewRepo, model, "allowed")
	if got := single(reader, reviewRepo, "download", model); got.Error != nil || got.Actions["download"].Href == "" {
		t.Fatal("approved object", got)
	}

	// Another tenant's equal repository and object ID are its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "lfs-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"})
	if got := single(other, repo, "download", model); got.Error == nil || got.Error.Code != 404 {
		t.Fatal("another tenant saw this tenant's object", got)
	}
}

// Stock git-lfs locks a file in a hosted repository: another writer's push
// that changes it is refused until the owner unlocks it; the other writer
// cannot release it, even with force; a reader lists locks but cannot take
// one; an administrator force-releases another writer's lock.
func TestGitLFSLocksWithStockGitLFS(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo = "locked-assets"
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	second, reader := provision("lfs-second", "writer"), provision("lfs-lock-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	endpoint := server.URL + "/lfs/" + repo

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"admin": owner, "second": second, "reader": reader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"" + endpoint + "\"]\n\tlocksverify = true\n" + gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) string {
		t.Helper()
		out, err := run(actor, dir, args...)
		if err != nil {
			t.Fatal("git", actor, args, err, out)
		}
		return out
	}
	remote := filepath.Join(private, "remote.git")
	must("admin", private, "init", "--bare", "--quiet", remote)
	work := filepath.Join(private, "work")
	must("admin", private, "init", "--quiet", work)
	must("admin", work, "lfs", "install", "--local")
	must("admin", work, "lfs", "track", "*.bin")
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat(body, 4096)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+endpoint+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	write(work, "model.bin", "model v1\n")
	write(work, "texture.bin", "texture v1\n")
	must("admin", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("admin", work, "commit", "--quiet", "-m", "assets")
	must("admin", work, "remote", "add", "origin", remote)
	must("admin", work, "push", "--quiet", "origin", "main")

	// The administrator locks model.bin; locking it again is refused.
	if out := must("admin", work, "lfs", "lock", "model.bin"); !strings.Contains(out, "Locked model.bin") {
		t.Fatal("git lfs lock", out)
	}
	if out, err := run("admin", work, "lfs", "lock", "model.bin"); err == nil {
		t.Fatal("locked an already locked file", out)
	}
	// A reader lists the lock but cannot take one.
	clone := filepath.Join(private, "reader-clone")
	must("reader", private, "clone", "--quiet", remote, clone)
	if out := must("reader", clone, "lfs", "locks"); !strings.Contains(out, "model.bin") {
		t.Fatal("git lfs locks as a reader", out)
	}
	if out, err := run("reader", clone, "lfs", "lock", "texture.bin"); err == nil {
		t.Fatal("a reader took a lock", out)
	}

	// The second writer's push changing the locked file is refused.
	other := filepath.Join(private, "second-clone")
	must("second", private, "clone", "--quiet", remote, other)
	write(other, "model.bin", "model v2 from the second writer\n")
	must("second", other, "commit", "--quiet", "-am", "change the locked model")
	if out, err := run("second", other, "push", "origin", "main"); err == nil || !strings.Contains(out, "model.bin") {
		t.Fatal("a push changing another writer's locked file was not refused", err, out)
	}
	// The second writer cannot release it, even with force.
	for _, args := range [][]string{{"lfs", "unlock", "model.bin"}, {"lfs", "unlock", "--force", "model.bin"}} {
		if out, err := run("second", other, args...); err == nil {
			t.Fatal("the second writer released another writer's lock", args, out)
		}
	}
	// The owner unlocks; the second writer's push then succeeds.
	if out := must("admin", work, "lfs", "unlock", "model.bin"); !strings.Contains(out, "Unlocked model.bin") {
		t.Fatal("git lfs unlock", out)
	}
	must("second", other, "push", "--quiet", "origin", "main")
	if out := must("reader", clone, "lfs", "locks"); strings.Contains(out, "model.bin") {
		t.Fatal("a released lock was still listed", out)
	}

	// An administrator force-releases another writer's lock.
	if out := must("second", other, "lfs", "lock", "texture.bin"); !strings.Contains(out, "Locked texture.bin") {
		t.Fatal("second writer's lock", out)
	}
	if out, err := run("admin", work, "lfs", "unlock", "texture.bin"); err == nil {
		t.Fatal("the administrator released another writer's lock without force", out)
	}
	if out := must("admin", work, "lfs", "unlock", "--force", "texture.bin"); !strings.Contains(out, "Unlocked texture.bin") {
		t.Fatal("administrator force unlock", out)
	}
	if locks, _, err := s.DB.GitLFSLocks(ctx, admin, repo, "", "", "", 10); err != nil || len(locks) != 0 {
		t.Fatal("locks after release", locks, err)
	}
}
