// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOpenVerifiedSkipsOnlyUnchangedFiles(t *testing.T) {
	s, err := New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const content = "hello verified world"
	o, err := s.Put(ctx, "tenant-a", strings.NewReader(content), "", int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	read := func() error {
		f, err := s.OpenVerified(ctx, "tenant-a", o.Digest, o.Size)
		if err != nil {
			return err
		}
		defer f.Close()
		got, _ := io.ReadAll(f)
		if string(got) != content {
			t.Fatal("verified read returned other bytes", string(got))
		}
		return nil
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		// Without a change time every read is fully checked.
		s.verified.now = func() time.Time { return time.Now().Add(time.Minute) }
		if read() != nil || read() != nil || read() != nil || s.verified.hashes.Load() != 3 {
			t.Fatal("a read skipped its full check without a change time", s.verified.hashes.Load())
		}
		return
	}
	// A file changed within the racy window is checked on every read.
	if read() != nil || read() != nil || s.verified.hashes.Load() != 2 {
		t.Fatal("a just-written file was remembered", s.verified.hashes.Load())
	}
	// Once its change time is old enough, an unchanged file is hashed once.
	s.verified.now = func() time.Time { return time.Now().Add(time.Minute) }
	if read() != nil || read() != nil || read() != nil || s.verified.hashes.Load() != 3 {
		t.Fatal("an unchanged file was hashed again", s.verified.hashes.Load())
	}
	// Corruption in place that keeps the size and modification time still
	// moves the change time, so the next read is fully checked and refused.
	path := filepath.Join(s.root, "tenant-a", "sha256", o.Digest[:2], o.Digest)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.ToUpper(content)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := read(); !errors.Is(err, ErrIntegrity) || s.verified.hashes.Load() != 4 {
		t.Fatal("a corrupted file was served from a remembered verification", err, s.verified.hashes.Load())
	}
	if err := read(); !errors.Is(err, ErrIntegrity) {
		t.Fatal("a refused file was remembered", err)
	}
	// A sweep that finds silent corruption makes the next read check again.
	clean, err := s.Put(ctx, "tenant-a", strings.NewReader("second object"), "", 13)
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.OpenVerified(ctx, "tenant-a", clean.Digest, clean.Size)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	key := "tenant-a/" + clean.Digest
	before, changed, _ := verifiedIdentity(mustOpen(t, s, clean.Digest))
	s.verified.remember(key, before, changed.Add(-time.Hour))
	if !s.verified.known(key, before) {
		t.Fatal("setup: the clean object is not remembered")
	}
	if status, _ := s.CheckStored(ctx, "tenant-a", clean.Digest, clean.Size+1, 1<<20, 0); status != "corrupt" {
		t.Fatal("setup: a size mismatch was not reported corrupt", status)
	}
	if s.verified.known(key, before) {
		t.Fatal("a sweep's corruption finding left the verification remembered")
	}
}

// OpenVerifiedHashed reports a read as unhashed only when the verified-read
// cache vouched for the unchanged file (ADR 0199). A just-written file, the
// first full check and a changed file each report that they were hashed.
func TestOpenVerifiedHashedReportsOnlyAVouchedRead(t *testing.T) {
	s, err := New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const content = "hashed or vouched"
	o, err := s.Put(ctx, "tenant-a", strings.NewReader(content), "", int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	hashed := func() bool {
		t.Helper()
		f, h, err := s.OpenVerifiedHashed(ctx, "tenant-a", o.Digest, o.Size)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		return h
	}
	if !hashed() {
		t.Fatal("a just-written file's read reported no hashing")
	}
	s.verified.now = func() time.Time { return time.Now().Add(time.Minute) }
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		// Without a change time every read is hashed.
		if !hashed() || !hashed() {
			t.Fatal("a read without a change time reported no hashing")
		}
		return
	}
	if !hashed() {
		t.Fatal("the first full check reported no hashing")
	}
	if hashed() {
		t.Fatal("a read the cache vouched for reported hashing")
	}
	path := filepath.Join(s.root, "tenant-a", "sha256", o.Digest[:2], o.Digest)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if !hashed() {
		t.Fatal("a changed file's read reported no hashing")
	}
}

func mustOpen(t *testing.T, s *Local, digest string) *os.File {
	t.Helper()
	f, err := s.Open("tenant-a", digest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestVerifiedReadsExpireStayBoundedAndSkipRacyFiles(t *testing.T) {
	v := newVerifiedReads(2, time.Minute)
	now := time.Now()
	v.now = func() time.Time { return now }
	old := now.Add(-time.Hour)
	v.remember("a", "1", old)
	v.remember("b", "1", old)
	v.remember("c", "1", old)
	if v.known("a", "1") || !v.known("b", "1") || !v.known("c", "1") {
		t.Fatal("the bound did not evict the least recently used entry")
	}
	if v.known("b", "2") || v.known("b", "1") {
		t.Fatal("a changed identity was accepted or kept")
	}
	now = now.Add(2 * time.Minute)
	if v.known("c", "1") {
		t.Fatal("an expired verification was accepted")
	}
	v.remember("d", "1", now.Add(-time.Second))
	if v.known("d", "1") {
		t.Fatal("a file changed within the racy window was remembered")
	}
	v.remember("e", "1", old)
	v.forget("e")
	if v.known("e", "1") {
		t.Fatal("a forgotten verification was accepted")
	}
	// Remembering sweeps expired entries from the least recently used end,
	// so the cache does not fill its bound with them.
	sweep := newVerifiedReads(1000, time.Minute)
	sweep.now = func() time.Time { return now }
	for _, key := range []string{"p", "q", "r"} {
		sweep.remember(key, "1", old)
	}
	now = now.Add(2 * time.Minute)
	sweep.remember("s", "1", old)
	if len(sweep.entries) != 1 || sweep.order.Len() != 1 || !sweep.known("s", "1") {
		t.Fatalf("expired entries kept: %d", len(sweep.entries))
	}

	var none *verifiedReads
	none.remember("x", "1", old)
	if none.known("x", "1") {
		t.Fatal("a nil cache remembered")
	}
}
