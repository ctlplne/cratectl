// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const exportHeaderLine = `{"kind":"export","version":1,"tenant":"team","export":1,"schema_version":23,"journal":{"tenant":"team","sequence":0,"hash":""},"taken_at":"2026-12-25T12:00:00Z","kinds":["artifacts","repositories"],"left_out":{}}` + "\n"

// An export takes a new folder, or one that an export has made. It never writes
// among other files, and two of them never share a folder.
func TestAnExportTakesOnlyItsOwnFolder(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "new", "export")
	unlock, err := openExportFolder(folder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openExportFolder(folder); err == nil {
		t.Fatal("two exports share a folder")
	}
	unlock()
	if unlock, err = openExportFolder(folder); err != nil {
		t.Fatal("an unfinished export cannot go on", err)
	}
	unlock()
	for name, text := range map[string]string{"notes.txt": "mine", exportUnfinished: "my own list", exportReceiptFile: `{"version":1}`} {
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := openExportFolder(other); err == nil {
			t.Error("took a folder with somebody's", name)
		}
	}
}

// A server that falls silent does not hold an export forever, and one that breaks
// off costs only what had not arrived. A leftover that the machine has damaged is
// received again. A file that comes with other bytes is refused.
func TestAnExportOutlastsSilenceBreaksAndDamage(t *testing.T) {
	content := strings.Repeat("0123456789", 5000)
	digest, asked, answer := crypt.Digest([]byte(content)), []string{}, content
	silent := make(chan struct{})
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("Range"))
		if len(asked) == 1 {
			_, _ = io.WriteString(w, content[:40000])
			w.(http.Flusher).Flush()
			select {
			case <-silent:
			case <-r.Context().Done():
			}
			return
		}
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(answer))
	}))
	defer source.Close()
	defer close(silent)
	e := &exporter{source: agentClient{client: source.Client(), base: source.URL}, folder: t.TempDir(), transfers: 1, silence: 300 * time.Millisecond, progress: io.Discard}
	path := exportObjectPath(e.folder, digest)
	get := func() error {
		t.Helper()
		_, err := e.object(t.Context(), digest, int64(len(content)))
		if raw, _ := os.ReadFile(path); (err == nil) != (string(raw) == content) {
			t.Fatal("the file after", asked, len(raw), err)
		}
		return err
	}
	if err := get(); err != nil || fmt.Sprint(asked) != "[ bytes=40000-]" {
		t.Fatal(err, asked)
	}
	for _, leftover := range []string{content[:777], content, strings.Repeat("x", 777), content + "more"} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+exportPartial, []byte(leftover), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := get(); err != nil {
			t.Fatal(len(leftover), err)
		}
	}
	if fmt.Sprint(asked[2:]) != "[bytes=777- bytes=49999- bytes=777-  bytes=49999-]" {
		t.Fatal(asked[2:])
	}
	answer = strings.Repeat("9876543210", 5000)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := get(); err == nil {
		t.Fatal("took other bytes")
	}
	if _, err := os.Stat(path + exportPartial); err == nil {
		t.Fatal("kept other bytes")
	}
}

// The records are read only whole, and only in the form that is described.
func TestExportRecordsAreReadWhole(t *testing.T) {
	file := `{"kind":"artifacts","available":true,"record":{"repository":"r","path":"p","digest":"` + strings.Repeat("a", 64) + `","size":3}}` + "\n"
	repository := `{"kind":"repositories","record":{"name":"r","mode":"proxy","format":"generic"}}` + "\n"
	end := `{"kind":"end","counts":{"artifacts":1,"repositories":1}}` + "\n"
	records, err := readExportRecords(strings.NewReader(exportHeaderLine + file + repository + end))
	if err != nil || len(records.files) != 1 || !records.files[0].cached || !records.files[0].available || records.formats["r"] != "generic" {
		t.Fatal(records, err)
	}
	for what, text := range map[string]string{
		"nothing": "", "only the header": exportHeaderLine, "no last line": exportHeaderLine + file + repository, "half of the last line": exportHeaderLine + file + repository + end[:20],
		"a missing file": exportHeaderLine + repository + end, "a second file": exportHeaderLine + file + file + repository + end, "no header": file + repository + end, "more after the end": exportHeaderLine + file + repository + end + file,
		"another version": strings.Replace(exportHeaderLine, `"version":1`, `"version":2`, 1) + file + repository + end, "an unknown kind": exportHeaderLine + strings.Replace(file, "artifacts", "others", 1) + repository + end,
		"a file without its digest": exportHeaderLine + strings.Replace(file, "aaaa", "AAAA", 1) + repository + end,
	} {
		if _, err := readExportRecords(strings.NewReader(text)); err == nil {
			t.Error("read", what)
		}
	}
}

func FuzzExportRecords(f *testing.F) {
	f.Add([]byte(exportHeaderLine + `{"kind":"end","counts":{"artifacts":0,"repositories":0}}` + "\n"))
	f.Add([]byte(exportHeaderLine + `{"kind":"tags","record":{}}` + "\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		records, err := readExportRecords(bytes.NewReader(raw))
		if err != nil {
			return
		}
		have := map[string]bool{}
		for _, file := range records.files {
			have[file.Digest] = true
		}
		for name, file := range exportTreeFiles(records, have, true) {
			if file.text == nil && !validExportDigest(file.digest) {
				t.Fatal(name)
			}
		}
	})
}

// Names in the records cannot lead out of the folder.
func TestAnExportedTreeStaysInItsFolder(t *testing.T) {
	outside := t.TempDir()
	e := &exporter{folder: filepath.Join(outside, "export"), receipt: exportReceipt{Tree: true}, have: map[string]bool{}}
	content := []byte("bytes")
	digest := crypt.Digest(content)
	if err := os.MkdirAll(filepath.Dir(exportObjectPath(e.folder, digest)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exportObjectPath(e.folder, digest), content, 0o600); err != nil {
		t.Fatal(err)
	}
	e.have[digest] = true
	records := exportRecords{formats: map[string]string{"r": "generic", "..": "oci"}}
	for _, path := range []string{"../../../escaped", "a/../../../escaped", "/escaped", "a//b", "a/./b", "inside", "inside/below"} {
		records.files = append(records.files, exportedFile{Repository: "r", Path: path, Digest: digest, Size: 5, available: true})
	}
	records.files = append(records.files, exportedFile{Repository: "..", Path: "../../image/manifests/sha256:" + digest, Digest: digest, Size: 5, available: true})
	if err := e.tree(records); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 1 || len(e.receipt.TreeSkipped) != 9 {
		t.Fatal(entries, e.receipt.TreeSkipped)
	}
	if err := os.Rename(e.path(exportTree+exportNew), e.path(exportTree)); err != nil {
		t.Fatal(err)
	}
	files := func() map[string]treeFile { return exportTreeFiles(records, e.have, true) }
	if err := verifyExportTree(e.folder, files(), e.receipt.TreeSkipped); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func() error{
		"another file": func() error { return os.WriteFile(e.path("files/r/other"), nil, 0o600) },
		"a link":       func() error { return os.Symlink("inside", e.path("files/r/other")) },
		// A copy of the folder has files of its own in place of the links.
		"other bytes": func() error {
			return errors.Join(os.Remove(e.path("files/r/inside")), os.WriteFile(e.path("files/r/inside"), []byte("other"), 0o600))
		},
		"a missing one": func() error { return os.Rename(e.path("files/r/inside"), filepath.Join(outside, "inside")) },
	} {
		if err := change(); err != nil {
			t.Fatal(what, err)
		}
		if err := verifyExportTree(e.folder, files(), e.receipt.TreeSkipped); err == nil {
			t.Error("the tree has", what)
		}
		_ = os.Remove(e.path("files/r/other"))
		_ = os.Remove(e.path("files/r/inside"))
		if err := os.Link(exportObjectPath(e.folder, digest), e.path("files/r/inside")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnExportWaitsItsTurn(t *testing.T) {
	asked := 0
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked++; asked == 1 {
			w.WriteHeader(503)
			_, _ = io.WriteString(w, `{"error":{"code":"export_running"}}`)
			return
		}
		w.WriteHeader(403)
		_, _ = io.WriteString(w, `{"error":{"code":"policy_denied"}}`)
	}))
	defer source.Close()
	e := &exporter{source: agentClient{client: source.Client(), base: source.URL}, folder: t.TempDir(), silence: time.Minute}
	if _, err := e.records(context.Background()); err == nil || !strings.Contains(err.Error(), "policy_denied") || asked != 2 {
		t.Fatal(asked, err)
	}
}
