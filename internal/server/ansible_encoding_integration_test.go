//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
)

// Releases of ansible-core before the pinned one send a collection as a
// base64 part, 76 characters a line. The artifact must be stored as its own
// bytes, and a part that is not what its header says must not be stored.
func TestAnsiblePublicationAcceptsABase64Part(t *testing.T) {
	cli, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "ansible-encoding-other")
	defer done()
	const repo = "encoded"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	dir := t.TempDir()
	for name, body := range map[string]string{"galaxy.yml": "namespace: demo\nname: words\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: encoding proof\ndependencies: {}\n",
		"README.md": "# demo.words\n", "meta/runtime.yml": "requires_ansible: '>=2.15.0'\n"} {
		file := filepath.Join(dir, "source", name)
		if os.MkdirAll(filepath.Dir(file), 0700) != nil || os.WriteFile(file, []byte(body), 0600) != nil {
			t.Fatal("collection source", name)
		}
	}
	cmd := exec.Command(cli, "collection", "build", "--output-path", dir)
	cmd.Dir, cmd.Env = filepath.Join(dir, "source"), []string{"PATH=" + filepath.Dir(cli) + ":/usr/bin:/bin", "HOME=" + dir, "LC_ALL=C.UTF-8"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("build", err, string(out))
	}
	file := galaxy.FileName("demo", "words", "1.0.0")
	archive := mustRead(t, filepath.Join(dir, file))
	encoded := base64.StdEncoding.EncodeToString(archive)
	var lines strings.Builder
	for ; len(encoded) > 76; encoded = encoded[76:] {
		lines.WriteString(encoded[:76] + "\n")
	}
	lines.WriteString(encoded)
	upload := func(encoding, content string) int {
		t.Helper()
		body := "--part\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n" + crypt.Digest(archive) +
			"\r\n--part\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: " + encoding + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + file + "\"\r\n\r\n" +
			content + "\r\n--part--\r\n"
		return galleryRequest(p.s, p.sourceOwner, "POST", "/ansible/"+repo+"/v3/artifacts/collections/", []byte(body), "Content-Type", "multipart/form-data; boundary=part").Code
	}
	for encoding, content := range map[string]string{"base64": "not base64!", "x-gzip": string(archive), "quoted-printable-ish": string(archive)} {
		if code := upload(encoding, content); code != 400 {
			t.Fatal("a wrongly encoded part was accepted", encoding, code)
		}
	}
	if code := upload("base64", string(archive)); code != 400 {
		t.Fatal("raw bytes labelled base64 were accepted", code)
	}
	if code := upload("Base64", lines.String()); code < 200 || code > 299 {
		t.Fatal("a base64 part was refused", code)
	}
	w := galleryRequest(p.s, p.sourceOwner, "GET", "/ansible/"+repo+"/download/"+file, nil)
	if w.Code != 200 || crypt.Digest(w.Body.Bytes()) != crypt.Digest(archive) {
		t.Fatal("stored artifact differs from the built one", w.Code)
	}
}
