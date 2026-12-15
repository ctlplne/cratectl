//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// An administrator archives a hosted repository. Stock pip still installs
// from it and curl still reads it, while stock twine uploads, curl uploads,
// deletion and property changes are refused; holds stay possible. Only
// administrators archive, proxies cannot be archived, resume does not
// unarchive, and unarchiving restores uploads.
func TestArchivedRepositoryServesButRefusesChangesWithStockClients(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	tool := func(name string) string {
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		local := filepath.Join(venv, name)
		if _, err := os.Stat(local); err != nil {
			t.Fatal("stock "+name+" is required; integration never silently skips", err)
		}
		return local
	}
	twine, curl := tool("twine"), tool("curl")
	venv = filepath.Dir(twine)
	pip, python := filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	p, done := newReplicationPair(t, "archive-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "frozen", Format: "pypi", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	env := []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	run := func(program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	wheel := func(version, text string) string {
		name, raw := pythonWheel(t, "archived_words", version, "", "salutation = '"+text+"'\n")
		file := filepath.Join(private, name)
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	upload := func(file string) (string, error) {
		return run(twine, "upload", "--repository-url", p.base+"/pypi/frozen/", "-u", "token", "-p", p.sourceOwner, file)
	}
	if out, err := upload(wheel("1.0", "Hello from the archive")); err != nil {
		t.Fatal("twine upload", err, out)
	}
	mavenPut(t, p.s, p.sourceOwner, "files", "notes/1.0/notes.txt", "kept notes\n")
	reader := provisionReader(t, p, "archive-reader")
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	state := func(token, repo, action string, revision int64) int {
		return lifecycleHTTP(t, p.s, token)("PUT", "/api/v1/repositories/"+repo+"/state", store.RepositoryStateRequest{Action: action, ExpectedRevision: revision, Reason: "frozen release line"}, repo+"-"+action+"-"+token[:6]).Code
	}
	if code := state(reader, "frozen", "archive", 0); code != 403 {
		t.Fatal("a reader archived a repository", code)
	}
	if code := state(p.sourceOwner, "frozen", "archive", 0); code != 200 {
		t.Fatal("archive", code)
	}
	if code := state(p.sourceOwner, "files", "archive", 0); code != 200 {
		t.Fatal("archive files", code)
	}
	if w := api("POST", "/api/v1/repositories", store.Repository{Name: "everything", Format: "generic", Mode: "group", Settings: store.RepositorySettings{Members: []string{"files"}}}, "archive-group"); w.Code != 201 {
		t.Fatal("group", w.Code, w.Body.String())
	}
	if code := state(p.sourceOwner, "everything", "archive", 0); code != 409 {
		t.Fatal("a group was archived", code)
	}
	if code := state(p.sourceOwner, "frozen", "resume", 1); code != 409 {
		t.Fatal("resume unarchived a repository", code)
	}

	// Reads keep working.
	index, _ := url.Parse(p.base + "/pypi/frozen/simple/")
	index.User = url.UserPassword("token", reader)
	target := filepath.Join(private, "site")
	if out, err := run(pip, "install", "--no-cache-dir", "--target", target, "--index-url", index.String(), "archived-words==1.0"); err != nil {
		t.Fatal("pip install from an archived repository", err, out)
	}
	check := exec.Command(python, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from archived_words import salutation; print(salutation, end='')", target)
	if said, err := check.Output(); err != nil || string(said) != "Hello from the archive" {
		t.Fatal("import", err, string(said))
	}
	header := filepath.Join(private, "writer.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	curlCode := func(args ...string) string {
		out, _ := run(curl, append([]string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@" + header}, args...)...)
		return out
	}
	if code := curlCode(p.base + "/r/files/notes/1.0/notes.txt"); code != "200" {
		t.Fatal("curl read from an archived repository", code)
	}

	// Changes are refused.
	if out, err := upload(wheel("1.1", "Changed")); err == nil || !strings.Contains(out, "409") {
		t.Fatal("twine uploaded to an archived repository", err, out)
	}
	note := filepath.Join(private, "new.txt")
	if err := os.WriteFile(note, []byte("new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := curlCode("--upload-file", note, p.base+"/r/files/notes/2.0/notes.txt"); code != "409" {
		t.Fatal("curl uploaded to an archived repository", code)
	}
	digest := crypt.Digest([]byte("kept notes\n"))
	if w := api("PUT", "/api/v1/repositories/files/artifacts/lifecycle", store.ArtifactStateRequest{Path: "notes/1.0/notes.txt", Digest: digest, Action: "delete", Reason: "cleanup"}, "archived-delete"); w.Code != 409 {
		t.Fatal("deletion in an archived repository", w.Code, w.Body.String())
	}
	if w := api("PUT", "/api/v1/repositories/files/properties", map[string]any{"path": "notes/1.0/notes.txt", "properties": map[string]string{"build": "1"}}, "archived-properties"); w.Code != 409 {
		t.Fatal("properties in an archived repository", w.Code, w.Body.String())
	}
	if w := api("PUT", "/api/v1/repositories/files/artifacts/lifecycle", store.ArtifactStateRequest{Path: "notes/1.0/notes.txt", Digest: digest, Action: "hold", Reason: "audit"}, "archived-hold"); w.Code != 200 {
		t.Fatal("a hold on an archived repository", w.Code, w.Body.String())
	}

	// Unarchiving restores changes.
	if code := state(p.sourceOwner, "files", "unarchive", 1); code != 200 {
		t.Fatal("unarchive", code)
	}
	if code := curlCode("--upload-file", note, p.base+"/r/files/notes/2.0/notes.txt"); code != "201" && code != "200" {
		t.Fatal("curl upload after unarchive", code)
	}
	if code := state(p.sourceOwner, "frozen", "unarchive", 1); code != 200 {
		t.Fatal("unarchive frozen", code)
	}
	if out, err := upload(wheel("1.1", "Changed")); err != nil {
		t.Fatal("twine upload after unarchive", err, out)
	}
}
