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
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func quarantine(t *testing.T) string {
	t.Helper()
	token, e := crypt.Token()
	if e != nil {
		t.Fatal(e)
	}
	return "reclaim-" + token
}

func casObservation(t *testing.T, path, digest string) CASFile {
	t.Helper()
	info, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	return CASFile{Digest: digest, FileIdentity: fileIdentity(info), Size: info.Size(), ModifiedNS: info.ModTime().UnixNano()}
}

func TestDuplicatePutReplacesTheObjectInode(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	first, e := s.Put(ctx, "tenant-a", strings.NewReader("same bytes"), "", -1)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "tenant-a", "sha256", first.Digest[:2], first.Digest)
	before, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	held, e := s.Open("tenant-a", first.Digest)
	if e != nil {
		t.Fatal(e)
	}
	defer held.Close()
	second, e := s.Put(ctx, "tenant-a", strings.NewReader("same bytes"), first.Digest, int64(len("same bytes")))
	if e != nil || second != first {
		t.Fatal(second, e)
	}
	after, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	if os.SameFile(before, after) {
		t.Fatal("duplicate Put kept the observed inode, so reclamation could remove bytes its reference still needs")
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "same bytes" {
		t.Fatal(string(got), e)
	}
	var buffer bytes.Buffer
	if _, e = buffer.ReadFrom(held); e != nil || buffer.String() != "same bytes" {
		t.Fatal("an open reader lost the replaced inode", buffer.String(), e)
	}
	entries, e := os.ReadDir(filepath.Join(root, "tenant-a", "staged"))
	if e != nil || len(entries) != 0 {
		t.Fatal("duplicate Put left a staging name", entries, e)
	}
}

func TestReclaimCASRemovesOnlyTheObservedInode(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, e := New(root, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	put := func(body string) (string, CASFile) {
		o, e := s.Put(ctx, "tenant-a", strings.NewReader(body), "", -1)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(root, "tenant-a", "sha256", o.Digest[:2], o.Digest)
		old := time.Now().Add(-48 * time.Hour)
		if e = os.Chtimes(path, old, old); e != nil {
			t.Fatal(e)
		}
		return path, casObservation(t, path, o.Digest)
	}
	path, observed := put("unreferenced")
	id, e := s.InventoryRoot("tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	staged := filepath.Join(root, "tenant-a", "staged")
	q := quarantine(t)
	if result, e := s.ReclaimCAS(ctx, "tenant-a", id, observed, q); e != nil || result != "removed" {
		t.Fatal(result, e)
	}
	for _, gone := range []string{path, filepath.Join(staged, q)} {
		if _, e = os.Lstat(gone); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("reclaimed object or quarantine remains", gone, e)
		}
	}
	if result, e := s.ReclaimCAS(ctx, "tenant-a", id, observed, q); e != nil || result != "absent" {
		t.Fatal("repeated reclamation was not absent", result, e)
	}

	// A duplicate Put after the inventory replaces the inode first.
	path, observed = put("published again")
	if _, e = s.Put(ctx, "tenant-a", strings.NewReader("published again"), observed.Digest, -1); e != nil {
		t.Fatal(e)
	}
	if result, e := s.ReclaimCAS(ctx, "tenant-a", id, observed, quarantine(t)); e != nil || result != "changed" {
		t.Fatal("replaced object was not reported changed", result, e)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "published again" {
		t.Fatal("replaced object was removed", e)
	}

	// A Put that replaced the object after the identity check but before the
	// rename leaves a different inode in quarantine: restore it.
	path, observed = put("raced")
	q = quarantine(t)
	if e = os.Rename(path, filepath.Join(staged, q)); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(staged, q+".next"), []byte("raced"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(staged, q+".next"), filepath.Join(staged, q)); e != nil {
		t.Fatal(e)
	}
	if result, e := s.ReclaimCAS(ctx, "tenant-a", id, observed, q); e != nil || result != "changed" {
		t.Fatal("quarantined replacement was not restored", result, e)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "raced" {
		t.Fatal("quarantined replacement was not restored to its name", e)
	}
	if _, e = os.Lstat(filepath.Join(staged, q)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("restored quarantine remains", e)
	}

	// A crash after the rename resumes from the quarantine name.
	path, observed = put("interrupted")
	q = quarantine(t)
	if e = os.Rename(path, filepath.Join(staged, q)); e != nil {
		t.Fatal(e)
	}
	if result, e := s.ReclaimCAS(ctx, "tenant-a", id, observed, q); e != nil || result != "removed" {
		t.Fatal("interrupted reclamation did not finish", result, e)
	}
	if _, e = os.Lstat(filepath.Join(staged, q)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("interrupted quarantine remains", e)
	}

	_, observed = put("rejected")
	for _, bad := range []struct {
		want CASFile
		q    string
	}{{CASFile{Digest: "../x", FileIdentity: observed.FileIdentity}, quarantine(t)}, {observed, "upload-" + strings.Repeat("a", 43)}, {CASFile{Digest: observed.Digest, FileIdentity: "short"}, quarantine(t)}} {
		if _, e := s.ReclaimCAS(ctx, "tenant-a", id, bad.want, bad.q); !errors.Is(e, ErrUnsupported) {
			t.Fatal("invalid reclamation admitted", bad, e)
		}
	}
	if _, e := s.ReclaimCAS(ctx, "tenant-a", strings.Repeat("0", 64), observed, quarantine(t)); !errors.Is(e, ErrStorageChanged) {
		t.Fatal("different storage root admitted", e)
	}
}

func TestReadsSurviveConcurrentDuplicatePuts(t *testing.T) {
	ctx := context.Background()
	s, e := New(t.TempDir(), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	body := strings.Repeat("hot object ", 512)
	o, e := s.Put(ctx, "tenant-a", strings.NewReader(body), "", -1)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	errs := make(chan error, 64)
	go func() {
		defer close(done)
		for n := 0; n < 200; n++ {
			if _, e := s.Put(ctx, "tenant-a", strings.NewReader(body), o.Digest, int64(len(body))); e != nil {
				errs <- e
				return
			}
		}
	}()
	for reading := true; reading; {
		select {
		case <-done:
			reading = false
		default:
			f, e := s.OpenVerified(ctx, "tenant-a", o.Digest, o.Size)
			if e != nil {
				t.Fatal("download failed while a duplicate Put replaced the object", e)
			}
			f.Close()
		}
	}
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}
