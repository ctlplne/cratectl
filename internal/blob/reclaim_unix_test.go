//go:build darwin || linux

// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReclaimStagedNeverRemovesALink(t *testing.T) {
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
	target := filepath.Join(root, "outside")
	if e = os.WriteFile(target, []byte("outside"), 0600); e != nil {
		t.Fatal(e)
	}
	link := repairBackupName(t)
	if e = os.Symlink(target, filepath.Join(staged, link)); e != nil {
		t.Fatal(e)
	}
	observed := stagedObservation(t, filepath.Join(staged, link), link)
	if result, e := s.ReclaimStaged(ctx, "tenant-a", id, observed); e != nil || result != "changed" {
		t.Fatal("symlink was treated as a staging file", result, e)
	}
	if _, e = os.Lstat(filepath.Join(staged, link)); e != nil {
		t.Fatal("link was removed", e)
	}
	if body, e := os.ReadFile(target); e != nil || string(body) != "outside" {
		t.Fatal("link target changed", e)
	}
}
