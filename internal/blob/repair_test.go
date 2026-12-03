// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func TestRepairExactBytesRetainsCorruptionAndLeavesHealthyInode(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("independently retained exact artifact bytes")
	digest := crypt.Digest(data)
	object, e := s.Put(ctx, "tenant-a", bytes.NewReader(data), digest, int64(len(data)))
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "tenant-a", "sha256", digest[:2], digest)
	corrupt := bytes.Repeat([]byte("X"), len(data))
	if e = os.WriteFile(path, corrupt, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Put(ctx, "tenant-a", bytes.NewReader(data), digest, object.Size); !errors.Is(e, ErrIntegrity) {
		t.Fatal("ordinary publication overwrote corrupt bytes", e)
	}
	rootID, e := s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	source, e := s.StageRepair(ctx, "tenant-a", rootID, digest, object.Size, bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	prepared, e := s.PrepareRepair(ctx, "tenant-a", source, 1<<20, 0)
	if e != nil {
		t.Fatal(e)
	}
	if !prepared.RetainsPrevious() {
		t.Fatal("corrupt target did not require a recorded backup name")
	}
	staged := filepath.Join(root, "tenant-a", "staged")
	occupied := repairBackupName(t)
	if e = os.WriteFile(filepath.Join(staged, occupied), []byte("unrelated"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, backup := range []string{"", source.Name, "upload-short", "../" + repairBackupName(t), occupied} {
		result, e := prepared.Install(ctx, backup)
		if e == nil || result.Installed || result.RetainedPrevious {
			t.Fatal("unrecorded or occupied backup name admitted", backup, result, e)
		}
		if body, e := os.ReadFile(path); e != nil || !bytes.Equal(body, corrupt) {
			t.Fatal("refused backup name changed the target", backup, e)
		}
	}
	if body, e := os.ReadFile(filepath.Join(staged, occupied)); e != nil || string(body) != "unrelated" {
		t.Fatal("existing staging name was replaced", e)
	}
	backup := repairBackupName(t)
	result, e := prepared.Install(ctx, backup)
	prepared.Close()
	if e != nil || result.Before != "corrupt" || !result.Installed || !result.RetainedPrevious {
		t.Fatal(result, e)
	}
	verified, e := s.OpenVerified(ctx, "tenant-a", digest, object.Size)
	if e != nil {
		t.Fatal(e)
	}
	verified.Close()
	retained, e := os.ReadFile(filepath.Join(staged, backup))
	if e != nil || !bytes.Equal(retained, corrupt) {
		t.Fatal("original corrupt inode was not retained under the recorded name", e)
	}
	entries, e := os.ReadDir(staged)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if name := entry.Name(); name != source.Name && name != backup && name != occupied {
			t.Fatal("installation left an unrecorded staging file", name)
		}
	}
	before, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	prepared, e = s.PrepareRepair(ctx, "tenant-a", source, 1<<20, 0)
	if e != nil {
		t.Fatal(e)
	}
	if prepared.RetainsPrevious() {
		t.Fatal("healthy target asked for a backup name")
	}
	result, e = prepared.Install(ctx, "")
	prepared.Close()
	if e != nil || result.Installed || result.Before != "verified" {
		t.Fatal(result, e)
	}
	after, e := os.Stat(path)
	if e != nil || !os.SameFile(before, after) {
		t.Fatal("healthy target was replaced", e)
	}
}

func TestRepairMissingAndSourceValidationFailClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 100)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("missing bytes")
	digest := crypt.Digest(data)
	size := int64(len(data))
	id, e := s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	for _, body := range [][]byte{[]byte("short"), []byte("wrong bytes!!"), append(data, 'x')} {
		id, e = s.InventoryRoot("tenant-a")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.StageRepair(ctx, "tenant-a", id, digest, size, bytes.NewReader(body)); e == nil {
			t.Fatal("invalid source accepted")
		}
	}
	id, e = s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	source, e := s.StageRepair(ctx, "tenant-a", id, digest, size, bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	prepared, e := s.PrepareRepair(ctx, "tenant-a", source, 100, 0)
	if e != nil {
		t.Fatal(e)
	}
	if prepared.RetainsPrevious() {
		t.Fatal("missing target asked for a backup name")
	}
	result, e := prepared.Install(ctx, "")
	prepared.Close()
	if e != nil || result.Before != "missing" || !result.Installed {
		t.Fatal(result, e)
	}
	if _, e = s.PrepareRepair(ctx, "tenant-b", source, 100, 0); e == nil {
		t.Fatal("source crossed tenant")
	}
	sourcePath := filepath.Join(root, "tenant-a", "staged", source.Name)
	if e = os.WriteFile(sourcePath, []byte(strings.Repeat("z", len(data))), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PrepareRepair(ctx, "tenant-a", source, 100, 0); !errors.Is(e, ErrIntegrity) {
		t.Fatal("damaged staged source accepted", e)
	}
}

func TestRepairRejectsChangedTargetAndSourceAfterPrepare(t *testing.T) {
	for _, which := range []string{"source", "target"} {
		t.Run(which, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			s, _ := New(root, 100)
			data := []byte("expected")
			digest := crypt.Digest(data)
			_, e := s.Put(ctx, "tenant-a", bytes.NewReader(data), digest, int64(len(data)))
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(root, "tenant-a", "sha256", digest[:2], digest)
			if e = os.WriteFile(path, []byte("corrupt!"), 0600); e != nil {
				t.Fatal(e)
			}
			id, _ := s.InventoryRoot("tenant-a")
			source, e := s.StageRepair(ctx, "tenant-a", id, digest, int64(len(data)), bytes.NewReader(data))
			if e != nil {
				t.Fatal(e)
			}
			prepared, e := s.PrepareRepair(ctx, "tenant-a", source, 100, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer prepared.Close()
			change := path
			if which == "source" {
				change = filepath.Join(root, "tenant-a", "staged", source.Name)
			}
			if e = os.WriteFile(change, []byte("changed!"), 0600); e != nil {
				t.Fatal(e)
			}
			if _, e = prepared.Install(ctx, repairBackupName(t)); !errors.Is(e, ErrStorageChanged) {
				t.Fatal("changed file admitted", e)
			}
		})
	}
}

func repairBackupName(t *testing.T) string {
	t.Helper()
	token, e := crypt.Token()
	if e != nil {
		t.Fatal(e)
	}
	return "upload-" + token
}
