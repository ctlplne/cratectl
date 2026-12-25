// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// smallDisk reports a disk of size bytes on which the files below root take their
// own length, and nothing else takes anything.
func smallDisk(size int64) func(string) (int64, int64, error) {
	return func(root string) (int64, int64, error) {
		used := int64(0)
		err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if info, e := d.Info(); e == nil {
					used += info.Size()
				}
			}
			return nil
		})
		return size - used, size, err
	}
}

func stagedFiles(t *testing.T, root string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "acme", "staged"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A store leaves its reserve free: an object that declares its size is refused
// before a byte is written, one that does not while it grows. Nothing is left of
// either, what was stored stays readable, and the store takes objects again once
// there is room. The context of a fill remembers why.
func TestStorageKeepsItsReserve(t *testing.T) {
	const megabyte = 1 << 20
	root := t.TempDir()
	s, err := New(root, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	s.SetReserve(20 * megabyte)
	s.keep.space = smallDisk(60 * megabyte)
	put := func(ctx context.Context, size int, length int64) (Object, error) {
		return s.Put(ctx, "acme", bytes.NewReader(bytes.Repeat([]byte{byte(size)}, size*megabyte)), "", length)
	}
	first, err := put(t.Context(), 30, 30*megabyte)
	if err != nil {
		t.Fatal("an object with room", err)
	}
	unread := &countingReader{}
	if _, err := s.Put(t.Context(), "acme", unread, "", 11*megabyte); !errors.Is(err, ErrStorageFull) || unread.n != 0 {
		t.Fatal("an object that needs the reserve", err, "read", unread.n)
	}
	watched := WatchRoom(t.Context())
	if RanOut(watched) || RanOut(t.Context()) {
		t.Fatal("nothing has been refused yet")
	}
	if _, err := put(watched, 40, -1); !errors.Is(err, ErrStorageFull) || !RanOut(watched) {
		t.Fatal("an object of unknown size", err, RanOut(watched))
	}
	if left := stagedFiles(t, root); len(left) != 0 {
		t.Fatal("a refused object left", left)
	}
	if f, err := s.OpenVerified(t.Context(), "acme", first.Digest, first.Size); err != nil {
		t.Fatal("read beside a full disk", err)
	} else {
		f.Close()
	}
	if free, total, err := s.Space(); err != nil || free != 30*megabyte || total != 60*megabyte {
		t.Fatal("space", free, total, err)
	}
	if _, err := put(t.Context(), 9, 9*megabyte); err != nil {
		t.Fatal("a smaller object still has room", err)
	}
	if err := os.Remove(filepath.Join(root, "acme", "sha256", first.Digest[:2], first.Digest)); err != nil {
		t.Fatal(err)
	}
	if _, err := put(t.Context(), 11, -1); err != nil {
		t.Fatal("after space was freed", err)
	}
	// Without a reserve only the disk itself refuses.
	s.SetReserve(0)
	s.keep.space = smallDisk(0)
	if _, err := put(t.Context(), 1, -1); err != nil {
		t.Fatal("no reserve", err)
	}
}

type countingReader struct{ n int }

func (r *countingReader) Read(p []byte) (int, error) { r.n += len(p); return len(p), nil }

// The operating system's own answer that a disk or a quota is used up means the
// same, wherever in a write it comes.
func TestAFullDiskIsRecognized(t *testing.T) {
	for _, err := range []error{syscall.ENOSPC, syscall.EDQUOT, &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}, fmt.Errorf("sync: %w", syscall.EDQUOT)} {
		watched := WatchRoom(t.Context())
		if got := full(watched, err); !IsFull(err) || !errors.Is(got, ErrStorageFull) || !RanOut(watched) || strings.Contains(got.Error(), "%!") {
			t.Error(err, got, RanOut(watched))
		}
	}
	watched := WatchRoom(t.Context())
	for _, err := range []error{nil, syscall.EIO, io.ErrUnexpectedEOF, ErrDigest} {
		if got := full(watched, err); got != err || IsFull(err) || RanOut(watched) {
			t.Error("another failure", err, got)
		}
	}
}

// Beside a bucket the local files are copies. A store that runs out of room
// removes the oldest ones that the bucket confirms, so a small disk serves more
// than it holds, also to many at once. A copy that the bucket lacks stays, and
// without the bucket nothing is removed.
func TestASmallDiskServesMoreThanItHolds(t *testing.T) {
	const block = 256 << 10
	var mu sync.Mutex
	bucket, down := map[string][]byte{}, false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		if r.Method == http.MethodPut && !down {
			bucket[r.URL.Path] = body
		}
		held, ok := bucket[r.URL.Path]
		unavailable := down
		mu.Unlock()
		switch {
		case unavailable:
			w.WriteHeader(500)
		case !ok:
			w.WriteHeader(404)
		case r.Method != http.MethodPut:
			w.Header().Set("Content-Length", fmt.Sprint(len(held)))
			if r.Method == http.MethodGet {
				_, _ = w.Write(held)
			}
		}
	}))
	defer server.Close()
	remote, err := NewS3(S3Config{Endpoint: server.URL, Bucket: "copies", Region: "us-east-1", AccessKey: "test", SecretKey: "test"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	s, err := New(root, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	s.SetRemote(remote, nil)
	s.SetReserve(8 * block)
	s.keep.space = smallDisk(20 * block)
	objects := []Object{}
	for n := range 12 {
		o, err := s.Put(t.Context(), []string{"acme", "other"}[n%2], bytes.NewReader(bytes.Repeat([]byte{byte(n)}, 2*block)), "", 2*block)
		if err != nil {
			t.Fatal("publication", n, err)
		}
		objects = append(objects, o)
		if free, _, _ := s.Space(); free < 8*block {
			t.Fatal("the reserve was used", n, free)
		}
	}
	var wait sync.WaitGroup
	for reader := range 3 {
		wait.Go(func() {
			for n := range objects {
				at := (n*7 + reader*11) % len(objects)
				f, err := s.OpenVerified(t.Context(), []string{"acme", "other"}[at%2], objects[at].Digest, objects[at].Size)
				if err != nil {
					t.Error("reading", at, err)
					return
				}
				b, err := io.ReadAll(f)
				f.Close()
				if err != nil || !bytes.Equal(b, bytes.Repeat([]byte{byte(at)}, 2*block)) {
					t.Error("other bytes", at, len(b), err)
				}
			}
		})
	}
	wait.Wait()
	// The bucket lost everything but one: only that copy can go.
	kept := 0
	mu.Lock()
	clear(bucket)
	mu.Unlock()
	count := func() (n int) {
		_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, _ error) error {
			if d != nil && d.Type().IsRegular() {
				n++
			}
			return nil
		})
		return n
	}
	kept = count()
	time.Sleep(settling)
	s.keep.rest = s.keep.rest.Add(-rests)
	if _, err := s.Put(t.Context(), "acme", bytes.NewReader(make([]byte, 20*block)), "", 20*block); !errors.Is(err, ErrStorageFull) || count() != kept {
		t.Fatal("copies that the bucket lacks were removed", err, count(), "of", kept)
	}
	mu.Lock()
	down = true
	mu.Unlock()
	s.keep.rest = s.keep.rest.Add(-rests)
	if _, err := s.Put(t.Context(), "acme", bytes.NewReader(make([]byte, 20*block)), "", 20*block); !errors.Is(err, ErrStorageFull) || count() != kept {
		t.Fatal("copies were removed without the bucket", err, count(), "of", kept)
	}
}
