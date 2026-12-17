// SPDX-License-Identifier: BUSL-1.1
package bower

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

// Stock git accepts the generated objects: fsck finds nothing wrong and a
// clone checks out the package's files.
func TestBuildProducesObjectsStockGitAccepts(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required", err)
	}
	raw := tarball(t, map[string]string{"greet-1.0.0/bower.json": `{"name":"greet","main":"greet.js"}`, "greet-1.0.0/greet.js": "module.exports = 'hi'\n", "greet-1.0.0/lib/a.js": "1\n", "greet-1.0.0/lib.js": "2\n"})
	objects, commit, err := Build(raw, "greet", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	again, commit2, _ := Build(raw, "greet", "1.0.0")
	if commit2 != commit || len(again) != len(objects) {
		t.Fatal("the build is not deterministic")
	}
	repo := filepath.Join(t.TempDir(), "greet.git")
	run := func(dir string, args ...string) string {
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("git", args, err, string(out))
		}
		return string(out)
	}
	run(filepath.Dir(repo), "init", "-q", "--bare", repo)
	for _, o := range objects {
		if err := CheckObject(o.ID, o.Bytes); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(repo, "objects", o.ID[:2])
		os.MkdirAll(dir, 0755)
		os.WriteFile(filepath.Join(dir, o.ID[2:]), o.Bytes, 0444)
	}
	os.MkdirAll(filepath.Join(repo, "refs", "tags"), 0755)
	os.WriteFile(filepath.Join(repo, "refs", "tags", "v1.0.0"), []byte(commit+"\n"), 0644)
	run(repo, "fsck", "--strict", "--no-dangling")
	clone := filepath.Join(t.TempDir(), "clone")
	run(filepath.Dir(clone), "clone", "-q", "--branch", "v1.0.0", repo, clone)
	if got, _ := os.ReadFile(filepath.Join(clone, "lib", "a.js")); string(got) != "1\n" {
		t.Fatal("clone content", string(got))
	}
	if !strings.Contains(run(clone, "log", "--format=%s"), "greet 1.0.0") {
		t.Fatal("commit message")
	}
	if _, _, err := Build(tarball(t, map[string]string{"bower.json": `{"name":"other"}`}), "greet", "1.0.0"); err == nil {
		t.Fatal("a package naming another name was accepted")
	}
	if _, _, err := Build(tarball(t, map[string]string{"bower.json": `{"name":"greet"}`, "../escape.js": "x"}), "greet", "1.0.0"); err == nil {
		t.Fatal("an escaping path was accepted")
	}
	if CheckObject(objects[0].ID, objects[1].Bytes) == nil && objects[0].ID != objects[1].ID {
		t.Fatal("an object was accepted under another ID")
	}
	for path, ok := range map[string]bool{"greet/1.0.0.tar.gz": true, "greet/1.0.tar.gz": false, "greet/../1.0.0.tar.gz": false} {
		if _, _, got := ParsePackagePath(path); got != ok {
			t.Fatal(path, got)
		}
	}
}
