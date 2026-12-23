//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hfhub"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// hfBytes is deterministic binary content with NUL bytes, so the client
// uploads it through LFS.
func hfBytes(seed byte, n int) []byte {
	out := make([]byte, n)
	x := uint32(seed) + 1
	for i := range out {
		x = x*1664525 + 1013904223
		out[i] = byte(x >> 24)
	}
	out[0] = 0
	return out
}

// Stock huggingface_hub (the hf CLI and the library as transformers uses
// it) creates model and dataset repositories, uploads revisions with inline
// and LFS files and a deletion, and downloads exact files at the branch and
// at a commit. Readers and anonymous callers cannot write; stale parents,
// missing or tampered LFS objects and invalid trees never commit. Denying or
// deleting a revision's bytes moves the branch back; review and another
// tenant's equal repository apply to the client.
func TestHuggingFaceWithStockClientAcrossRevisionsPolicyAndTenants(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	python := filepath.Join(filepath.Dir(hfCLI), "python3")
	if _, err := os.Stat(python); err != nil {
		t.Fatal("the python3 beside hf is required to run huggingface_hub", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "models", "models-review"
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
	reader := provision("hf-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()

	private := t.TempDir()
	write := func(path string, body []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, body, 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// Each command has its own HF_HOME, the endpoint of the repository under
	// test and the caller's token; Xet is disabled so uploads use HTTP LFS.
	runs := 0
	command := func(name, token string, program string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + server.URL + "/huggingface/" + name, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "HF_DEBUG=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		if token != "" {
			cmd.Env = append(cmd.Env, "HF_TOKEN="+token)
		}
		err := cmd.Run()
		return out.String(), err
	}
	hf := func(name, token string, args ...string) (string, error) { return command(name, token, hfCLI, args...) }
	py := func(name, token, script string, args ...string) (string, error) {
		return command(name, token, python, append([]string{"-I", "-c", script}, args...)...)
	}
	if out, err := hf(repo, reader, "version"); err != nil {
		t.Fatal("hf version", err, out)
	} else {
		t.Log("stock", strings.Join(strings.Fields(out), " "))
	}
	call := func(method, path, token string, body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	base := "/huggingface/" + repo + "/"
	head := func(name, kind, id, token string) string {
		t.Helper()
		var info struct{ SHA string }
		w := call("GET", "/huggingface/"+name+"/api/"+kind+"s/"+id, token, nil, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &info) != nil {
			return "HTTP " + strconv.Itoa(w.Code)
		}
		return info.SHA
	}

	// Revision 1: inline text files, an LFS weights file and a nested file.
	v1 := map[string][]byte{"config.json": []byte(`{"layers": 2, "hidden": 8}` + "\n"), "README.md": []byte("# demo/tiny\n"),
		"weights/model.safetensors": hfBytes(1, 300<<10), "tokenizer/vocab.txt": []byte("hello\nregistry\n")}
	for p, b := range v1 {
		write(filepath.Join(private, "v1", p), b)
	}
	if out, err := hf(repo, owner, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	if out, err := hf(repo, owner, "repos", "create", "demo/tiny", "--repo-type", "model"); err == nil || !strings.Contains(out, "409") && !strings.Contains(strings.ToLower(out), "already") {
		t.Fatal("a second create succeeded", err, out)
	}
	if out, err := hf(repo, owner, "repos", "create", "demo/tiny", "--repo-type", "model", "--exist-ok"); err != nil {
		t.Fatal("create with exist-ok", err, out)
	}
	if out, err := hf(repo, owner, "upload", "demo/tiny", filepath.Join(private, "v1"), ".", "--commit-message", "first weights"); err != nil {
		t.Fatal("upload v1", err, out)
	}
	commit1 := head(repo, "model", "demo/tiny", reader)
	if !hfhub.CommitID.MatchString(commit1) {
		t.Fatal("revision after the first upload", commit1)
	}
	prefix, _ := store.HFPrefix("model", "demo/tiny")
	for p, b := range v1 {
		a, err := s.DB.ArtifactForPublication(ctx, admin, repo, store.HFObjectPath(prefix, crypt.Digest(b)))
		if err != nil || a.Size != int64(len(b)) {
			t.Fatal("stored object differs from the client's file", p, err)
		}
	}
	stored, err := s.DB.ArtifactForPublication(ctx, admin, repo, store.HFCommitPath(prefix, commit1))
	if err != nil {
		t.Fatal(err)
	}
	if c, _, err := store.ValidateHFCommitArtifact(prefix, stored); err != nil || len(c.Files) != 4 || c.Summary != "first weights" || c.Author != "operator" {
		t.Fatal("stored commit", c, err)
	}

	// Revision 2 changes the config and weights, adds a file and deletes the
	// README through the CLI's --delete.
	v2 := map[string][]byte{"config.json": []byte(`{"layers": 4, "hidden": 8}` + "\n"), "weights/model.safetensors": hfBytes(2, 320<<10),
		"tokenizer/vocab.txt": v1["tokenizer/vocab.txt"], "weights/extra.bin": hfBytes(3, 70<<10)}
	for p, b := range v2 {
		write(filepath.Join(private, "v2", p), b)
	}
	if out, err := hf(repo, owner, "upload", "demo/tiny", filepath.Join(private, "v2"), ".", "--delete", "README.md", "--commit-message", "second weights"); err != nil {
		t.Fatal("upload v2", err, out)
	}
	commit2 := head(repo, "model", "demo/tiny", reader)
	if !hfhub.CommitID.MatchString(commit2) || commit2 == commit1 {
		t.Fatal("revision after the second upload", commit2)
	}
	downloads := 0
	download := func(name, token string, args ...string) (string, string, error) {
		t.Helper()
		downloads++
		dir := filepath.Join(private, "downloads", strconv.Itoa(downloads))
		out, err := hf(name, token, append([]string{"download"}, append(args, "--local-dir", dir)...)...)
		return out, dir, err
	}
	exact := func(dir string, want map[string][]byte) bool {
		t.Helper()
		var got []string
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.Contains(p, string(filepath.Separator)+".cache"+string(filepath.Separator)) {
				rel, _ := filepath.Rel(dir, p)
				got = append(got, filepath.ToSlash(rel))
			}
			return nil
		})
		if len(got) != len(want) {
			t.Log("downloaded", got)
			return false
		}
		for p, b := range want {
			if data, err := os.ReadFile(filepath.Join(dir, p)); err != nil || !bytes.Equal(data, b) {
				t.Log("differs", p, err)
				return false
			}
		}
		return true
	}
	if out, dir, err := download(repo, reader, "demo/tiny"); err != nil || !exact(dir, v2) {
		t.Fatal("download main", err, out)
	}
	// A reader credential revoked through tenant credential administration
	// stops the stock hf client's next download at once.
	revocable, revoke := issuedReader(t, s, owner, "hf-revoked")
	if out, dir, err := download(repo, revocable, "demo/tiny"); err != nil || !exact(dir, v2) {
		t.Fatal("download with an issued reader credential", err, out)
	}
	revoke()
	if out, _, err := download(repo, revocable, "demo/tiny"); err == nil {
		t.Fatal("stock hf downloaded with a revoked credential", out)
	}
	if out, dir, err := download(repo, reader, "demo/tiny", "--revision", commit1); err != nil || !exact(dir, v1) {
		t.Fatal("download the first commit", err, out)
	}
	if out, dir, err := download(repo, reader, "demo/tiny", "config.json"); err != nil || !bytes.Equal(read(filepath.Join(dir, "config.json")), v2["config.json"]) {
		t.Fatal("download one file", err, out)
	}

	// The library, as transformers uses it: metadata, listings and cached
	// downloads by branch and by commit.
	library := `
import sys, json
from huggingface_hub import HfApi, hf_hub_download, snapshot_download
repo, commit1 = sys.argv[1], sys.argv[2]
api = HfApi()
info = api.model_info(repo)
files = sorted(api.list_repo_files(repo))
tree = sorted((f.path, f.size, f.lfs is not None) for f in api.list_repo_tree(repo, recursive=True) if hasattr(f, "size"))
cfg = open(hf_hub_download(repo, "config.json"), "rb").read().decode()
old = open(hf_hub_download(repo, "README.md", revision=commit1), "rb").read().decode()
snap = snapshot_download(repo, revision=commit1)
print(json.dumps({"sha": info.sha, "files": files, "tree": tree, "config": cfg, "old": old, "snapshot_readme": open(snap + "/README.md").read()}))
`
	out, err := py(repo, reader, library, "demo/tiny", commit1)
	var lib struct {
		SHA, Config, Old string
		SnapshotReadme   string `json:"snapshot_readme"`
		Files            []string
		Tree             [][]any
	}
	if err != nil || json.Unmarshal([]byte(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:]), &lib) != nil {
		t.Fatal("huggingface_hub library", err, out)
	}
	if lib.SHA != commit2 || strings.Join(lib.Files, ",") != "config.json,tokenizer/vocab.txt,weights/extra.bin,weights/model.safetensors" ||
		lib.Config != string(v2["config.json"]) || lib.Old != string(v1["README.md"]) || len(lib.Tree) != 4 || lib.Tree[3][2] != true || lib.Tree[0][2] != false {
		t.Fatal("library reads", out)
	}
	if lib.SnapshotReadme != string(v1["README.md"]) {
		t.Fatal("snapshot of the first commit", out)
	}

	// Datasets use the datasets/ prefix throughout.
	data := map[string][]byte{"train/part-0.jsonl": []byte(`{"text":"hello"}` + "\n"), "train/part-1.parquet": hfBytes(4, 40<<10)}
	for p, b := range data {
		write(filepath.Join(private, "dataset", p), b)
	}
	if out, err := hf(repo, owner, "repos", "create", "demo/corpus", "--repo-type", "dataset"); err != nil {
		t.Fatal("create dataset", err, out)
	}
	if out, err := hf(repo, owner, "upload", "demo/corpus", filepath.Join(private, "dataset"), ".", "--repo-type", "dataset"); err != nil {
		t.Fatal("upload dataset", err, out)
	}
	if out, dir, err := download(repo, reader, "demo/corpus", "--repo-type", "dataset"); err != nil || !exact(dir, data) {
		t.Fatal("download dataset", err, out)
	}
	if head(repo, "model", "demo/corpus", reader) != "HTTP 404" {
		t.Fatal("a dataset resolved as a model")
	}

	// Search: hf models ls and datasets ls filter by a case-insensitive ID
	// substring and by author, list only consumable repositories of the type,
	// and page with Link headers the library follows.
	for _, id := range []string{"labs/tiny-chat", "labs/encoder"} {
		if out, err := hf(repo, owner, "repos", "create", id, "--repo-type", "model"); err != nil {
			t.Fatal("create", id, err, out)
		}
	}
	ids := func(out string) string {
		var found []string
		for line := range strings.Lines(out) {
			if line = strings.TrimSpace(line); hfhub.ValidRepoID(line) {
				found = append(found, line)
			}
		}
		return strings.Join(found, ",")
	}
	for label, c := range map[string]struct {
		args []string
		want string
	}{
		"search":           {[]string{"models", "ls", "--search", "TINY", "-q"}, "demo/tiny,labs/tiny-chat"},
		"author":           {[]string{"models", "ls", "--author", "labs", "-q"}, "labs/encoder,labs/tiny-chat"},
		"search and limit": {[]string{"models", "ls", "--search", "tiny", "--limit", "1", "-q"}, "demo/tiny"},
		"datasets":         {[]string{"datasets", "ls", "--search", "o", "-q"}, "demo/corpus"},
	} {
		if out, err := hf(repo, reader, c.args...); err != nil || ids(out) != c.want {
			t.Fatal(label, ids(out), err, out)
		}
	}
	// No repository here has a card with that tag; a Hub filter cratectl does
	// not implement is refused rather than ignored.
	if out, err := hf(repo, reader, "models", "ls", "--filter", "text-classification", "-q"); err != nil || ids(out) != "" {
		t.Fatal("a card filter", err, out)
	}
	if out, err := hf(repo, reader, "models", "ls", "--sort", "likes", "-q"); err == nil {
		t.Fatal("an unsupported filter was ignored", out)
	}
	paged := `
import json, os, sys
from huggingface_hub import HfApi
from huggingface_hub.utils import build_hf_headers
from huggingface_hub.utils._pagination import paginate
api = HfApi()
models = [m.id + "@" + (m.sha or "") for m in api.list_models(search="tiny")]
pages = [m["id"] for m in paginate(os.environ["HF_ENDPOINT"] + "/api/models", params={"limit": 1}, headers=build_hf_headers())]
newest = [m.id for m in api.list_models(sort="last_modified", limit=2)]
print(json.dumps({"models": models, "pages": pages, "newest": newest}))
`
	out, err = py(repo, reader, paged)
	var listed struct{ Models, Pages, Newest []string }
	if err != nil || json.Unmarshal([]byte(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:]), &listed) != nil {
		t.Fatal("library listing", err, out)
	}
	if strings.Join(listed.Models, ",") != "demo/tiny@"+commit2+","+"labs/tiny-chat@"+head(repo, "model", "labs/tiny-chat", reader) ||
		strings.Join(listed.Pages, ",") != "demo/tiny,labs/encoder,labs/tiny-chat" || strings.Join(listed.Newest, ",") != "labs/encoder,labs/tiny-chat" {
		t.Fatal("library listing", out)
	}
	if w := call("GET", base+"api/models?limit=1", reader, nil, ""); w.Code != 200 || !strings.Contains(w.Header().Get("Link"), `cursor=1`) {
		t.Fatal("listing page", w.Code, w.Header())
	}

	// Authorization: anonymous callers are refused and readers cannot write.
	if w := call("GET", base+"api/models/demo/tiny", "", nil, ""); w.Code != 401 {
		t.Fatal("anonymous read", w.Code)
	}
	if out, err := hf(repo, reader, "upload", "demo/tiny", filepath.Join(private, "v1"), "."); err == nil {
		t.Fatal("a reader uploaded", out)
	}
	if out, err := hf(repo, reader, "repos", "create", "demo/other", "--repo-type", "model"); err == nil {
		t.Fatal("a reader created a repository", out)
	}
	if head(repo, "model", "demo/tiny", reader) != commit2 || head(repo, "model", "demo/other", owner) != "HTTP 404" {
		t.Fatal("a refused write changed the repository")
	}

	// A commit naming a parent that is no longer the branch head is refused,
	// as are LFS files never uploaded, tampered uploads and invalid trees.
	stale := `
import sys
from huggingface_hub import HfApi, CommitOperationAdd
try:
    HfApi().create_commit(sys.argv[1], [CommitOperationAdd("late.txt", b"late\n")], commit_message="late", parent_commit=sys.argv[2])
except Exception as e:
    print("refused", getattr(getattr(e, "response", None), "status_code", None))
else:
    print("committed")
`
	if out, err := py(repo, owner, stale, "demo/tiny", commit1); err != nil || !strings.Contains(out, "refused 412") {
		t.Fatal("a stale parent commit", err, out)
	}
	commit := func(lines ...string) *httptest.ResponseRecorder {
		return call("POST", base+"api/models/demo/tiny/commit/main", owner, []byte(strings.Join(lines, "\n")+"\n"), "application/x-ndjson")
	}
	header := `{"key":"header","value":{"summary":"direct"}}`
	missing := crypt.Digest([]byte("never uploaded"))
	for label, w := range map[string]*httptest.ResponseRecorder{
		"missing LFS object": commit(header, `{"key":"lfsFile","value":{"path":"ghost.bin","algo":"sha256","oid":"`+missing+`","size":14}}`),
		"file and directory": commit(header, `{"key":"file","value":{"path":"config.json/x","content":"eA==","encoding":"base64"}}`),
		"unsupported copy":   commit(header, `{"key":"copyFile","value":{"path":"copy.json","srcPath":"config.json"}}`),
		"escaping path":      commit(header, `{"key":"file","value":{"path":"../x","content":"eA==","encoding":"base64"}}`),
		"missing header":     commit(`{"key":"file","value":{"path":"x","content":"eA==","encoding":"base64"}}`),
	} {
		if w.Code != 422 && w.Code != 405 {
			t.Error(label, w.Code, w.Body.String())
		}
	}
	if w := commit(header, `{"key":"deletedFile","value":{"path":"README.md"}}`); w.Code != 404 || w.Header().Get("X-Error-Code") != "EntryNotFound" {
		t.Fatal("deleting an absent file", w.Code, w.Body.String())
	}
	claimed := hfBytes(9, 4096)
	batch := call("POST", base+"demo/tiny.git/info/lfs/objects/batch", owner,
		[]byte(`{"operation":"upload","transfers":["basic"],"hash_algo":"sha256","objects":[{"oid":"`+crypt.Digest(claimed)+`","size":4096}]}`), "application/json")
	var actions struct {
		Objects []struct {
			Actions map[string]struct{ Href string }
		}
	}
	if batch.Code != 200 || json.Unmarshal(batch.Body.Bytes(), &actions) != nil || len(actions.Objects) != 1 || actions.Objects[0].Actions["upload"].Href == "" {
		t.Fatal("batch", batch.Code, batch.Body.String())
	}
	if w := call("PUT", strings.TrimPrefix(actions.Objects[0].Actions["upload"].Href, server.URL), "", hfBytes(8, 4096), ""); w.Code != 422 {
		t.Fatal("tampered LFS upload", w.Code, w.Body.String())
	}
	if _, err := s.DB.HFObject(ctx, admin, repo, "model", "demo/tiny", crypt.Digest(claimed)); err == nil {
		t.Fatal("a tampered upload was stored")
	}
	if w := call("POST", base+"demo/tiny.git/info/lfs/objects/batch", reader, []byte(`{"operation":"upload","objects":[{"oid":"`+missing+`","size":1}]}`), "application/json"); w.Code != 403 {
		t.Fatal("reader batch upload", w.Code)
	}
	// A grant sealed for a reader carries no write authority when redeemed.
	readerIdentity, err := s.DB.Authenticate(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	honest := hfBytes(10, 512)
	readerGrant, err := s.hfGrant(readerIdentity, store.Repository{Name: repo}, hfTarget{kind: "model", plural: "models", id: "demo/tiny"},
		hfLFSObject{OID: crypt.Digest(honest), Size: int64(len(honest))}, "upload")
	if err != nil {
		t.Fatal(err)
	}
	if w := call("PUT", strings.TrimPrefix(readerGrant, server.URL), "", honest, ""); w.Code != 403 {
		t.Fatal("a reader's upload grant", w.Code, w.Body.String())
	}
	if _, err := s.DB.HFObject(ctx, admin, repo, "model", "demo/tiny", crypt.Digest(honest)); err == nil {
		t.Fatal("a reader's grant stored an object")
	}
	if head(repo, "model", "demo/tiny", reader) != commit2 {
		t.Fatal("a refused commit moved the branch")
	}

	// Policy: denying a revision's bytes withdraws it and the branch falls
	// back to the previous complete revision; allowing restores it.
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	weights2 := crypt.Digest(v2["weights/model.safetensors"])
	decide(repo, store.HFObjectPath(prefix, weights2), weights2, "denied")
	if got := head(repo, "model", "demo/tiny", reader); got != commit1 {
		t.Fatal("branch after denying the new weights", got)
	}
	if out, dir, err := download(repo, reader, "demo/tiny"); err != nil || !exact(dir, v1) {
		t.Fatal("download after denial", err, out)
	}
	if out, _, err := download(repo, reader, "demo/tiny", "--revision", commit2); err == nil {
		t.Fatal("a withdrawn revision downloaded", out)
	}
	if w := call("GET", base+"demo/tiny/resolve/"+commit2+"/config.json", reader, nil, ""); w.Code != 404 || w.Header().Get("X-Error-Code") != "RevisionNotFound" {
		t.Fatal("a withdrawn revision resolved", w.Code, w.Header())
	}
	listing := func(name, token, query string) string {
		t.Helper()
		var entries []struct{ ID, SHA string }
		w := call("GET", "/huggingface/"+name+"/api/models?"+query, token, nil, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &entries) != nil {
			return "HTTP " + strconv.Itoa(w.Code)
		}
		var out []string
		for _, e := range entries {
			out = append(out, e.ID+"@"+e.SHA)
		}
		return strings.Join(out, ",")
	}
	if got := listing(repo, reader, "search=demo/tiny"); got != "demo/tiny@"+commit1 {
		t.Fatal("listing after denial", got)
	}
	decide(repo, store.HFObjectPath(prefix, weights2), weights2, "allowed")
	if got := head(repo, "model", "demo/tiny", reader); got != commit2 {
		t.Fatal("branch after allowing the weights", got)
	}
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(path, digest, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Hugging Face lifecycle proof"}, "hf-"+action+"-"+path); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	commitPath := store.HFCommitPath(prefix, commit2)
	stored2, err := s.DB.ArtifactForPublication(ctx, admin, repo, commitPath)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle(commitPath, stored2.Digest, "delete")
	if got := head(repo, "model", "demo/tiny", reader); got != commit1 {
		t.Fatal("branch after deleting the second commit", got)
	}
	lifecycle(commitPath, stored2.Digest, "restore")
	if out, dir, err := download(repo, reader, "demo/tiny"); err != nil || !exact(dir, v2) {
		t.Fatal("download after restore", err, out)
	}

	// Review: nothing is served until the commits and objects are allowed.
	if out, err := hf(reviewRepo, owner, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("create in the review repository", err, out)
	}
	if out, err := hf(reviewRepo, owner, "upload", "demo/tiny", filepath.Join(private, "v1"), "."); err != nil {
		t.Fatal("upload to the review repository", err, out)
	}
	if out, _, err := download(reviewRepo, reader, "demo/tiny"); err == nil {
		t.Fatal("an unreviewed revision downloaded", out)
	}
	// Unreviewed revisions are not listed either: their trees are not served.
	if got := head(reviewRepo, "model", "demo/tiny", reader); got != "HTTP 404" {
		t.Fatal("an unreviewed revision was listed", got)
	}
	if got := listing(reviewRepo, reader, ""); got != "" {
		t.Fatal("an unreviewed repository was searchable", got)
	}
	artifacts, err := s.DB.Artifacts(ctx, admin, reviewRepo, "hf/", true)
	if err != nil || len(artifacts) != 6 {
		t.Fatal("review artifacts", len(artifacts), err)
	}
	slices.SortFunc(artifacts, func(a, b store.Artifact) int { return strings.Compare(a.Path, b.Path) })
	for _, a := range artifacts {
		decide(reviewRepo, a.Path, a.Digest, "allowed")
	}
	if out, dir, err := download(reviewRepo, reader, "demo/tiny"); err != nil || !exact(dir, v1) {
		t.Fatal("download after review", err, out)
	}
	if got := listing(reviewRepo, reader, ""); !strings.HasPrefix(got, "demo/tiny@") {
		t.Fatal("a reviewed repository was not searchable", got)
	}

	// Retention keeps each branch's newest commit (ADR 0155): an older
	// commit is no longer a revision stock hf can download until it is
	// restored, while the branch keeps serving its newest commit.
	const retainedRepo = "hub-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	if out, err := hf(retainedRepo, owner, "repos", "create", "demo/kept", "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	if out, err := hf(retainedRepo, owner, "upload", "demo/kept", filepath.Join(private, "v1"), ".", "--commit-message", "first kept weights"); err != nil {
		t.Fatal("upload v1", err, out)
	}
	kept1 := head(retainedRepo, "model", "demo/kept", reader)
	if out, err := hf(retainedRepo, owner, "upload", "demo/kept", filepath.Join(private, "v2"), ".", "--delete", "README.md", "--commit-message", "second kept weights"); err != nil {
		t.Fatal("upload v2", err, out)
	}
	kept2 := head(retainedRepo, "model", "demo/kept", reader)
	keptPrefix, _ := store.HFPrefix("model", "demo/kept")
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	if progress["retired"] != int64(2) || items[store.HFCommitPath(keptPrefix, kept2)].Status != "newest" || items[store.HFCommitPath(keptPrefix, kept1)].Status != "eligible" {
		t.Fatal("commit retention", progress, items)
	}
	if got := head(retainedRepo, "model", "demo/kept", reader); got != kept2 {
		t.Fatal("branch after retention", got)
	}
	if out, dir, err := download(retainedRepo, reader, "demo/kept"); err != nil || !exact(dir, v2) {
		t.Fatal("download of the newest commit after retention", err, out)
	}
	if out, _, err := download(retainedRepo, reader, "demo/kept", "--revision", kept1); err == nil {
		t.Fatal("stock hf downloaded a retired commit", out)
	}
	restoreRetired(t, s, owner, retainedRepo, items[store.HFCommitPath(keptPrefix, kept1)])
	if out, dir, err := download(retainedRepo, reader, "demo/kept", "--revision", kept1); err != nil || !exact(dir, v1) {
		t.Fatal("download of a restored commit", err, out)
	}

	// Another tenant's equal repository is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "hf-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	if got := head(repo, "model", "demo/tiny", other); got != "HTTP 404" {
		t.Fatal("another tenant read this tenant's repository", got)
	}
	if out, _, err := download(repo, other, "demo/tiny"); err == nil {
		t.Fatal("another tenant downloaded this tenant's repository", out)
	}
	if got := listing(repo, other, ""); got != "" {
		t.Fatal("another tenant listed this tenant's repositories", got)
	}
}

// Stock hf creates a tag and a branch in a hosted repository and works with
// them: an upload to the branch leaves main unchanged; downloads by branch,
// tag and main serve each revision's files; the tag stays on its commit as
// main moves on; hf repos tag list and list_repo_refs name each ref's commit.
// A name already used by a branch or tag conflicts, a reader cannot create
// refs, an upload to a missing branch is refused, and denying the branch's
// newest commit moves the branch back to where it started.
func TestHuggingFaceBranchesAndTagsWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	python := filepath.Join(filepath.Dir(hfCLI), "python3")
	if _, err := os.Stat(python); err != nil {
		t.Fatal("the python3 beside hf is required to run huggingface_hub", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, id = "models-refs", "demo/refs"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "hf-refs-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	private := t.TempDir()
	runs := 0
	command := func(token string, program string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + server.URL + "/huggingface/" + repo, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	hf := func(token string, args ...string) (string, error) { return command(token, hfCLI, args...) }
	upload := func(revision string, files map[string][]byte, message string) {
		t.Helper()
		dir := filepath.Join(private, "upload", strconv.Itoa(runs))
		for p, b := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0700); err != nil || os.WriteFile(filepath.Join(dir, p), b, 0600) != nil {
				t.Fatal(err)
			}
		}
		args := []string{"upload", id, dir, ".", "--commit-message", message}
		if revision != "" {
			args = append(args, "--revision", revision)
		}
		if out, err := hf(owner, args...); err != nil {
			t.Fatal("upload", revision, err, out)
		}
	}
	// The head of a revision, as huggingface_hub reports it.
	head := func(revision string) string {
		t.Helper()
		out, err := command(reader, python, "-I", "-c", `import sys
from huggingface_hub import HfApi
print(HfApi().model_info(sys.argv[1], revision=sys.argv[2]).sha)`, id, revision)
		if err != nil {
			t.Fatal("model_info", revision, err, out)
		}
		return strings.TrimSpace(out)
	}
	config := func(revision string) string {
		t.Helper()
		dir := filepath.Join(private, "download", strconv.Itoa(runs))
		args := []string{"download", id, "--local-dir", dir}
		if revision != "" {
			args = append(args, "--revision", revision)
		}
		if out, err := hf(reader, args...); err != nil {
			t.Fatal("download", revision, err, out)
		}
		data, err := os.ReadFile(filepath.Join(dir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		if weights, err := os.ReadFile(filepath.Join(dir, "weights.bin")); err != nil || !bytes.Equal(weights, hfBytes(7, 200<<10)) {
			t.Fatal("weights at", revision, err)
		}
		return strings.TrimSpace(string(data))
	}

	if out, err := hf(owner, "repos", "create", id, "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	upload("", map[string][]byte{"config.json": []byte(`{"v": 1}`), "weights.bin": hfBytes(7, 200<<10)}, "first")
	main1 := head("main")
	if out, err := hf(owner, "repos", "tag", "create", id, "v1", "--message", "first release"); err != nil {
		t.Fatal("tag create", err, out)
	}
	if out, err := hf(owner, "repos", "branch", "create", id, "dev"); err != nil {
		t.Fatal("branch create", err, out)
	}
	devStart := head("dev")
	upload("dev", map[string][]byte{"config.json": []byte(`{"v": 2}`)}, "dev work")
	upload("", map[string][]byte{"config.json": []byte(`{"v": 3}`)}, "main moves")
	if got := config("dev"); got != `{"v": 2}` {
		t.Fatal("dev serves", got)
	}
	if got := config("v1"); got != `{"v": 1}` {
		t.Fatal("the tag serves", got)
	}
	if got := config(""); got != `{"v": 3}` {
		t.Fatal("main serves", got)
	}
	if head("v1") != main1 || head("main") == main1 || devStart == main1 {
		t.Fatal("revision heads", main1, head("v1"), head("main"), devStart)
	}
	if out, err := hf(reader, "repos", "tag", "list", id); err != nil || !strings.Contains(out, "v1") {
		t.Fatal("hf repos tag list", err, out)
	}
	refs, err := command(reader, python, "-I", "-c", `import json, sys
from huggingface_hub import HfApi
r = HfApi().list_repo_refs(sys.argv[1])
print(json.dumps({"branches": {b.name: b.target_commit for b in r.branches}, "tags": {t.name: t.target_commit for t in r.tags}, "converts": len(r.converts)}))`, id)
	var listed struct {
		Branches map[string]string `json:"branches"`
		Tags     map[string]string `json:"tags"`
		Converts int               `json:"converts"`
	}
	if err != nil || json.Unmarshal([]byte(strings.TrimSpace(refs)), &listed) != nil || len(listed.Branches) != 2 || listed.Branches["main"] != head("main") ||
		listed.Branches["dev"] != head("dev") || len(listed.Tags) != 1 || listed.Tags["v1"] != main1 || listed.Converts != 0 {
		t.Fatal("list_repo_refs", err, refs)
	}
	for _, c := range []struct {
		token string
		args  []string
	}{
		{owner, []string{"repos", "branch", "create", id, "dev"}},
		{owner, []string{"repos", "branch", "create", id, "v1"}},
		{owner, []string{"repos", "tag", "create", id, "dev"}},
		{owner, []string{"repos", "tag", "create", id, "v1"}},
		{reader, []string{"repos", "branch", "create", id, "other"}},
		{reader, []string{"repos", "tag", "create", id, "v2"}},
		{owner, []string{"repos", "branch", "create", id, "x", "--revision", "missing"}},
	} {
		if out, err := hf(c.token, c.args...); err == nil {
			t.Fatal("refs change accepted", c.args, out)
		}
	}
	// huggingface_hub commits only to an existing branch; hf upload creates
	// a missing one first.
	if out, err := command(owner, python, "-I", "-c", `import sys
from huggingface_hub import HfApi
HfApi().upload_file(path_or_fileobj=b"x", path_in_repo="x.txt", repo_id=sys.argv[1], revision="missing")`, id); err == nil ||
		!strings.Contains(out, "RevisionNotFound") && !strings.Contains(out, "Revision Not Found") {
		t.Fatal("a commit to a missing branch was accepted", err, out)
	}
	upload("feature", map[string][]byte{"config.json": []byte(`{"v": 4}`)}, "feature work")
	if got := config("feature"); got != `{"v": 4}` {
		t.Fatal("hf upload to a new branch serves", got)
	}
	// Denying the branch's newest commit moves it back to its start.
	prefix, _ := store.HFPrefix("model", id)
	newest := head("dev")
	commit, err := s.DB.ArtifactForPublication(ctx, admin, repo, store.HFCommitPath(prefix, newest))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, commit.Path, commit.Digest, "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if head("dev") != devStart || config("dev") != `{"v": 1}` {
		t.Fatal("a denied commit still heads its branch")
	}
}

// Stock hf lists models and datasets by their cards' metadata: --filter
// matches tags derived from README front matter (tags, library, pipeline
// tag, license, languages, task categories), several filters all apply, and
// --pipeline-tag matches the card's pipeline tag. list_models and model_info
// return tags, pipeline_tag and cardData. Cards come from each repository's consumable
// main revision, so denying a README withdraws its card.
func TestHuggingFaceListingsFilterByCardMetadataWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	python := filepath.Join(filepath.Dir(hfCLI), "python3")
	if _, err := os.Stat(python); err != nil {
		t.Fatal("the python3 beside hf is required to run huggingface_hub", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo = "models-cards"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "hf-cards-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	private := t.TempDir()
	runs := 0
	command := func(token string, program string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + server.URL + "/huggingface/" + repo, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	hf := func(token string, args ...string) (string, error) { return command(token, hfCLI, args...) }
	cards := map[string]string{
		"model:demo/clf":      "---\ntags:\n- demo\nlibrary_name: transformers\npipeline_tag: text-classification\nlicense: mit\nlanguage: en\n---\n# clf\n",
		"model:demo/gen":      "---\ntags: [demo]\nlibrary_name: pytorch\npipeline_tag: text-generation\nlicense: apache-2.0\n---\n# gen\n",
		"model:demo/plain":    "# plain\n",
		"dataset:demo/corpus": "---\ntask_categories:\n- text-classification\nlanguage: en\n---\n# corpus\n",
	}
	for key, readme := range cards {
		kind, id, _ := strings.Cut(key, ":")
		dir := filepath.Join(private, "cards", strings.ReplaceAll(id, "/", "_"))
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0600) != nil {
			t.Fatal(err)
		}
		if out, err := hf(owner, "repos", "create", id, "--repo-type", kind); err != nil {
			t.Fatal("create", id, err, out)
		}
		if out, err := hf(owner, "upload", id, dir, ".", "--repo-type", kind); err != nil {
			t.Fatal("upload", id, err, out)
		}
	}
	ids := func(out string) string {
		var found []string
		for line := range strings.Lines(out) {
			if line = strings.TrimSpace(line); hfhub.ValidRepoID(line) {
				found = append(found, line)
			}
		}
		slices.Sort(found)
		return strings.Join(found, ",")
	}
	for label, c := range map[string]struct {
		args []string
		want string
	}{
		"tag":             {[]string{"models", "ls", "--filter", "demo", "-q"}, "demo/clf,demo/gen"},
		"tag and library": {[]string{"models", "ls", "--filter", "demo", "--filter", "transformers", "-q"}, "demo/clf"},
		"license":         {[]string{"models", "ls", "--filter", "license:apache-2.0", "-q"}, "demo/gen"},
		"language":        {[]string{"models", "ls", "--filter", "en", "-q"}, "demo/clf"},
		"pipeline tag":    {[]string{"models", "ls", "--pipeline-tag", "text-classification", "-q"}, "demo/clf"},
		"no match":        {[]string{"models", "ls", "--filter", "missing", "-q"}, ""},
		"not gated":       {[]string{"models", "ls", "--no-gated", "--filter", "demo", "-q"}, "demo/clf,demo/gen"},
		"gated":           {[]string{"models", "ls", "--gated", "-q"}, ""},
		"dataset task":    {[]string{"datasets", "ls", "--filter", "task_categories:text-classification", "-q"}, "demo/corpus"},
	} {
		if out, err := hf(reader, c.args...); err != nil || ids(out) != c.want {
			t.Fatal(label, ids(out), err, out)
		}
	}
	info, err := command(reader, python, "-I", "-c", `import json
from huggingface_hub import HfApi
api = HfApi()
tagged = {m.id: [m.tags, m.pipeline_tag] for m in api.list_models(filter="demo", expand=["tags", "pipeline_tag"])}
cards = {m.id: m.card_data.license for m in api.list_models(filter="transformers", cardData=True)}
model = api.model_info("demo/clf")
print(json.dumps({"tagged": tagged, "cards": cards, "info": [model.card_data.license, model.pipeline_tag, model.library_name, "license:mit" in model.tags]}))`)
	var listed struct {
		Tagged map[string][2]any `json:"tagged"`
		Cards  map[string]string `json:"cards"`
		Info   []any             `json:"info"`
	}
	if err != nil || json.Unmarshal([]byte(strings.TrimSpace(info)), &listed) != nil || len(listed.Tagged) != 2 ||
		listed.Tagged["demo/gen"][1] != "text-generation" || listed.Cards["demo/clf"] != "mit" || len(listed.Cards) != 1 ||
		len(listed.Info) != 4 || listed.Info[0] != "mit" || listed.Info[1] != "text-classification" || listed.Info[2] != "transformers" || listed.Info[3] != true {
		t.Fatal("list_models and model_info with card data", err, info)
	}
	// Downloads by stock hf are counted, and order a listing.
	for n, id := range []string{"demo/gen", "demo/gen", "demo/clf"} {
		if out, err := hf(reader, "download", id, "--local-dir", filepath.Join(t.TempDir(), strconv.Itoa(n))); err != nil {
			t.Fatal("download", id, err, out)
		}
	}
	if err := s.FlushDownloads(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := hf(reader, "models", "ls", "--sort", "downloads", "--filter", "demo", "-q"); err != nil || strings.Join(strings.Fields(out), ",") != "demo/gen,demo/clf" {
		t.Fatal("models by downloads", err, out)
	}
	counted, err := command(reader, python, "-I", "-c", `import json
from huggingface_hub import HfApi
print(json.dumps({m.id: m.downloads for m in HfApi().list_models(filter="demo", expand=["downloads"])}))`)
	var counts map[string]int
	if err != nil || json.Unmarshal([]byte(strings.TrimSpace(counted)), &counts) != nil || counts["demo/gen"] != 2 || counts["demo/clf"] != 1 {
		t.Fatal("download counts", err, counted)
	}
	// Denying the README withdraws the revision that carries it, and so its card.
	prefix, _ := store.HFPrefix("model", "demo/clf")
	readme := []byte(cards["model:demo/clf"])
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, store.HFObjectPath(prefix, crypt.Digest(readme)), crypt.Digest(readme), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := hf(reader, "models", "ls", "--filter", "transformers", "-q"); err != nil || ids(out) != "" {
		t.Fatal("a denied card is still listed", ids(out), err, out)
	}
}
