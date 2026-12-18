//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A release of Hugging Face revisions: stock hf uploads a model revision to
// a hosted build repository, and a release names it by branch, which
// resolves to its commit; the release records the commit and every object
// it names. Before promotion the stage has no such model. After it, stock
// hf downloads exactly that revision's files from the stage's branch. A
// second revision, released by its commit, moves the stage's branch, and the
// first stays downloadable by its commit. A release cannot name an object,
// an unknown revision or two revisions of one repository, and a rollback
// makes the first release current again without moving the branch.
func TestReleasesPromoteHuggingFaceRevisionsWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	const builds, prod = "hf-builds", "hf-prod"
	f, done := newReleaseFixture(t, "hf-releases", store.HuggingFaceFormat, builds, prod)
	defer done()
	private := t.TempDir()
	runs := 0
	hf := func(repo, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + f.p.base + "/huggingface/" + repo, "HF_TOKEN=" + token, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1",
			"DO_NOT_TRACK=1", "HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(repo, token string, args ...string) string {
		t.Helper()
		out, err := hf(repo, token, args...)
		if err != nil {
			t.Fatal("hf", args, err, out)
		}
		return out
	}
	t.Log("stock", strings.Join(strings.Fields(must(builds, f.reader, "version")), " "))
	head := func(repo string) string {
		t.Helper()
		var info struct{ SHA string }
		code, out := f.call(f.reader, "GET", "/huggingface/"+repo+"/api/models/acme/tiny/revision/main", "")
		if code != 200 || json.Unmarshal([]byte(out), &info) != nil {
			return "HTTP " + strconv.Itoa(code)
		}
		return info.SHA
	}
	downloads := 0
	download := func(repo string, args ...string) (map[string][]byte, string, error) {
		t.Helper()
		downloads++
		dir := filepath.Join(private, "downloads", strconv.Itoa(downloads))
		out, err := hf(repo, f.reader, append([]string{"download", "acme/tiny", "--local-dir", dir}, args...)...)
		got := map[string][]byte{}
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.Contains(p, string(filepath.Separator)+".cache"+string(filepath.Separator)) {
				rel, _ := filepath.Rel(dir, p)
				got[filepath.ToSlash(rel)], _ = os.ReadFile(p)
			}
			return nil
		})
		return got, out, err
	}
	revisions := []map[string][]byte{
		{"config.json": []byte(`{"layers": 2}` + "\n"), "README.md": []byte("# acme/tiny\n"), "weights/model.safetensors": hfBytes(21, 200<<10)},
		{"config.json": []byte(`{"layers": 3}` + "\n"), "README.md": []byte("# acme/tiny\n"), "weights/model.safetensors": hfBytes(22, 200<<10)},
	}
	upload := func(n int) string {
		t.Helper()
		dir := filepath.Join(private, "revisions", strconv.Itoa(n))
		for p, b := range revisions[n] {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0700); err != nil || os.WriteFile(filepath.Join(dir, p), b, 0600) != nil {
				t.Fatal("write", p, err)
			}
		}
		must(builds, f.builder, "upload", "acme/tiny", dir, ".", "--commit-message", "revision "+strconv.Itoa(n+1))
		return head(builds)
	}
	must(builds, f.builder, "repos", "create", "acme/tiny", "--repo-type", "model")
	first := upload(0)
	const prefix = "hf/models/acme/tiny/"
	created := f.release("model", "1.0.0", prefix+"revision/main")
	var paths, want []string
	for _, a := range created.Manifest {
		paths = append(paths, a.Path)
	}
	want = append(want, store.HFCommitPath(prefix, first))
	for _, b := range revisions[0] {
		want = append(want, store.HFObjectPath(prefix, crypt.Digest(b)))
	}
	slices.Sort(paths)
	slices.Sort(want)
	if !slices.Equal(paths, want) {
		t.Fatal("the release did not record the revision's commit and objects", paths, want)
	}
	if got, out, err := download(prod); err == nil {
		t.Fatal("the stage served the model before promotion", slices.Collect(maps.Keys(got)), out)
	}
	f.promote("model", "1.0.0")
	if h := head(prod); h != first {
		t.Fatal("the stage's branch after promotion", h, first)
	}
	if got, out, err := download(prod); err != nil || !maps.EqualFunc(got, revisions[0], bytes.Equal) {
		t.Fatal("hf download from the stage", err, out, slices.Collect(maps.Keys(got)))
	}

	second := upload(1)
	refuse := func(code int, text, version string, entries ...string) {
		t.Helper()
		artifacts := []map[string]string{}
		for _, p := range entries {
			artifacts = append(artifacts, map[string]string{"repository": builds, "path": p})
		}
		body, _ := json.Marshal(map[string]any{"name": "model", "version": version, "artifacts": artifacts})
		if got, out := f.call(f.builder, "POST", "/api/v1/releases", string(body)); got != code || !strings.Contains(out, text) {
			t.Fatal("release", entries, got, out)
		}
	}
	refuse(409, "is not a revision", "9.0.1", store.HFObjectPath(prefix, crypt.Digest(revisions[1]["config.json"])))
	refuse(404, "", "9.0.2", prefix+"revision/missing")
	refuse(409, "two revisions", "9.0.3", prefix+"revision/main", store.HFCommitPath(prefix, first))
	f.release("model", "2.0.0", store.HFCommitPath(prefix, second))
	f.promote("model", "2.0.0")
	if h := head(prod); h != second {
		t.Fatal("the stage's branch after the second promotion", h, second)
	}
	if got, out, err := download(prod); err != nil || !maps.EqualFunc(got, revisions[1], bytes.Equal) {
		t.Fatal("hf download of the second revision from the stage", err, out)
	}
	if got, out, err := download(prod, "--revision", first); err != nil || !maps.EqualFunc(got, revisions[0], bytes.Equal) {
		t.Fatal("hf download of the first revision by commit from the stage", err, out)
	}

	if code, out := f.call(f.builder, "POST", "/api/v1/releases/model/stages/prod/rollback", `{"version": "1.0.0"}`); code != 200 {
		t.Fatal("rollback", code, out)
	}
	var status store.ReleaseStatus
	if code, out := f.call(f.reader, "GET", "/api/v1/releases/model/stages/prod", ""); code != 200 || json.Unmarshal([]byte(out), &status) != nil ||
		status.Version != "1.0.0" || status.State != "verified" {
		t.Fatal("the stage's current release after rollback", code, out)
	}
	if h := head(prod); h != second {
		t.Fatal("a rollback moved the stage's branch", h)
	}
	t.Logf("released %s and %s of acme/tiny, then rolled the stage back to 1.0.0", first, second)
}
