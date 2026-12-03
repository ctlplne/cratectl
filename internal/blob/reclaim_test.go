// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func stagedObservation(t *testing.T, path, name string) StagedFile {
	t.Helper()
	info, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	return StagedFile{Name: name, FileIdentity: fileIdentity(info), Size: info.Size(), ModifiedNS: info.ModTime().UnixNano()}
}

func TestReclaimStagedRemovesOnlyTheObservedFile(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	staged := filepath.Join(root, "tenant-a", "staged")
	if e = os.MkdirAll(staged, 0700); e != nil {
		t.Fatal(e)
	}
	id, e := s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	write := func(name, body string) (string, StagedFile) {
		path := filepath.Join(staged, name)
		if e := os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		old := time.Now().Add(-48 * time.Hour)
		if e := os.Chtimes(path, old, old); e != nil {
			t.Fatal(e)
		}
		return path, stagedObservation(t, path, name)
	}
	name := func() string { return repairBackupName(t) }

	path, observed := write(name(), "partial")
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "removed" {
		t.Fatal(result, e)
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("observed file was not removed", e)
	}
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "absent" {
		t.Fatal("second removal was not reported absent", result, e)
	}

	path, observed = write(name(), "partial")
	if e = os.WriteFile(path, []byte("rewrite"), 0600); e != nil {
		t.Fatal(e)
	}
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "changed" {
		t.Fatal("rewritten file was not reported changed", result, e)
	}
	if _, e = os.Lstat(path); e != nil {
		t.Fatal("changed file was removed", e)
	}

	path, observed = write(name(), "replaced")
	// Create the replacement while the observed inode still exists so the
	// filesystem cannot reuse its number.
	if e = os.WriteFile(path+".next", []byte("replaced"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path+".next", path); e != nil {
		t.Fatal(e)
	}
	old := time.Unix(0, observed.ModifiedNS)
	if e = os.Chtimes(path, old, old); e != nil {
		t.Fatal(e)
	}
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "changed" {
		t.Fatal("replaced inode with equal size and time was not reported changed", result, e)
	}

	for _, bad := range []StagedFile{{Name: "../" + name(), FileIdentity: observed.FileIdentity}, {Name: "upload-short", FileIdentity: observed.FileIdentity}, {Name: name(), FileIdentity: "short"}, {Name: name(), FileIdentity: observed.FileIdentity, Size: -1}} {
		if _, e := s.ReclaimStaged(ctx, "tenant-a", id, bad); !errors.Is(e, ErrUnsupported) {
			t.Fatal("invalid observation admitted", bad, e)
		}
	}
	_, observed = write(name(), "other root")
	if _, e := s.ReclaimStaged(ctx, "tenant-a", "0000000000000000000000000000000000000000000000000000000000000000", observed); !errors.Is(e, ErrStorageChanged) {
		t.Fatal("different storage root admitted", e)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.ReclaimStaged(cancelled, "tenant-a", id, observed); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled reclamation proceeded", e)
	}
}

// A legacy upload file is removed from uploads/ only, and only with an upload
// identifier name; a staging file with the same observation is untouched.
func TestReclaimStagedRemovesLegacyUploadFilesOnlyUnderUploads(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{"staged", "uploads"} {
		if e = os.MkdirAll(filepath.Join(root, "tenant-a", dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	id, e := s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	const upload = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	legacy := filepath.Join(root, "tenant-a", "uploads", upload)
	if e = os.WriteFile(legacy, []byte("legacy prefix"), 0600); e != nil {
		t.Fatal(e)
	}
	observed := stagedObservation(t, legacy, upload)
	observed.Area = "uploads"
	for _, invalid := range []StagedFile{
		{Area: "", Name: upload, FileIdentity: observed.FileIdentity, Size: observed.Size, ModifiedNS: observed.ModifiedNS},
		{Area: "uploads", Name: "upload-" + upload, FileIdentity: observed.FileIdentity, Size: observed.Size, ModifiedNS: observed.ModifiedNS},
		{Area: "sha256", Name: upload, FileIdentity: observed.FileIdentity, Size: observed.Size, ModifiedNS: observed.ModifiedNS},
		{Area: "uploads", Name: "../staged/" + upload, FileIdentity: observed.FileIdentity, Size: observed.Size, ModifiedNS: observed.ModifiedNS},
	} {
		if result, e := s.ReclaimStaged(ctx, "tenant-a", id, invalid); !errors.Is(e, ErrUnsupported) {
			t.Fatal("invalid legacy observation accepted", invalid, result, e)
		}
	}
	if _, e = os.Lstat(legacy); e != nil {
		t.Fatal("rejected request touched the file", e)
	}
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "removed" {
		t.Fatal(result, e)
	}
	if _, e = os.Lstat(legacy); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("legacy file was not removed", e)
	}
}
