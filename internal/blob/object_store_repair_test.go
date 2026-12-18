// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// fakeBucket is an object store holding bodies by path; it checks nothing.
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodHead:
		body, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	case http.MethodGet:
		body, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(body)
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[r.URL.Path] = body
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestBucketStateAndRepair(t *testing.T) {
	bucket := &fakeBucket{objects: map[string][]byte{}}
	server := httptest.NewServer(bucket)
	defer server.Close()
	remote, err := NewS3(S3Config{Endpoint: server.URL, Bucket: "cratectl-unit", Region: "us-east-1", AccessKey: "a", SecretKey: "s"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	put := func(content string) Object {
		t.Helper()
		o, err := s.Put(ctx, "tenant-a", strings.NewReader(content), "", int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	// Stored before the object store existed.
	before := put("stored before the bucket")
	if _, err := s.BucketState(ctx, "tenant-a", before.Digest, before.Size); err != ErrNoObjectStore {
		t.Fatal("audited without an object store", err)
	}
	s.SetRemote(remote, nil)
	path := func(o Object) string { return "/cratectl-unit/" + remote.Key("tenant-a", o.Digest) }
	if state, err := s.BucketState(ctx, "tenant-a", before.Digest, before.Size); err != nil || state != BucketMissing {
		t.Fatal("state", state, err)
	}
	if state, err := s.RepairBucket(ctx, "tenant-a", before.Digest, before.Size); err != nil || state != "repaired" || string(bucket.objects[path(before)]) != "stored before the bucket" {
		t.Fatal("repair", state, err)
	}
	if state, err := s.RepairBucket(ctx, "tenant-a", before.Digest, before.Size); err != nil || state != BucketPresent {
		t.Fatal("repeated repair", state, err)
	}
	// Another size is mismatched and repaired.
	bucket.objects[path(before)] = []byte("short")
	if state, _ := s.BucketState(ctx, "tenant-a", before.Digest, before.Size); state != BucketMismatched {
		t.Fatal("mismatched", state)
	}
	if state, err := s.RepairBucket(ctx, "tenant-a", before.Digest, before.Size); err != nil || state != "repaired" {
		t.Fatal("mismatched repair", state, err)
	}
	// A corrupt local copy is never uploaded; a missing one is reported.
	corrupt := put("bytes that will rot locally")
	delete(bucket.objects, path(corrupt))
	f, err := s.Open("tenant-a", corrupt.Digest)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.WriteFile(f.Name(), []byte("bytes that will rot LOCALLY"), 0600)
	if state, err := s.RepairBucket(ctx, "tenant-a", corrupt.Digest, corrupt.Size); err != nil || state != "local_copy_corrupt" || bucket.objects[path(corrupt)] != nil {
		t.Fatal("corrupt local copy", state, err)
	}
	os.Remove(f.Name())
	if state, err := s.RepairBucket(ctx, "tenant-a", corrupt.Digest, corrupt.Size); err != nil || state != "no_local_copy" {
		t.Fatal("no local copy", state, err)
	}
	// A sealed copy is present at the envelope size under any key ID.
	s.SetRemote(remote, &crypt.Keyring{Current: "current-key", Keys: map[string][]byte{"current-key": bytes.Repeat([]byte{1}, 32)}})
	sealed := put("sealed bytes")
	bucket.objects[path(sealed)] = make([]byte, crypt.EnvelopeSize(sealed.Size, "k1"))
	if state, _ := s.BucketState(ctx, "tenant-a", sealed.Digest, sealed.Size); state != BucketPresent {
		t.Fatal("a copy sealed under an older key", state)
	}
	bucket.objects[path(sealed)] = make([]byte, sealed.Size)
	if state, _ := s.BucketState(ctx, "tenant-a", sealed.Digest, sealed.Size); state != BucketMismatched {
		t.Fatal("a plaintext copy where a sealed one belongs", state)
	}
	if state, err := s.RepairBucket(ctx, "tenant-a", sealed.Digest, sealed.Size); err != nil || state != "repaired" ||
		int64(len(bucket.objects[path(sealed)])) != crypt.EnvelopeSize(sealed.Size, "current-key") {
		t.Fatal("sealed repair", state, err)
	}
}

// Integrity checks read an object's bucket copy once the local tier no
// longer holds it (ADR 0190): intact, changed, missing and sealed copies.
func TestCheckStoredVerifiesBucketCopies(t *testing.T) {
	bucket := &fakeBucket{objects: map[string][]byte{}}
	server := httptest.NewServer(bucket)
	defer server.Close()
	remote, err := NewS3(S3Config{Endpoint: server.URL, Bucket: "cratectl-unit", Region: "us-east-1", AccessKey: "a", SecretKey: "s"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	evict := func(o Object) {
		t.Helper()
		f, err := s.Open("tenant-a", o.Digest)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		os.Remove(f.Name())
	}
	check := func(o Object) string {
		t.Helper()
		status, err := s.CheckStored(ctx, "tenant-a", o.Digest, o.Size, 1<<20, 0)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	s.SetRemote(remote, nil)
	o, err := s.Put(ctx, "tenant-a", strings.NewReader("tiered bytes"), "", 12)
	if err != nil {
		t.Fatal(err)
	}
	key := "/cratectl-unit/" + remote.Key("tenant-a", o.Digest)
	evict(o)
	if status := check(o); status != "verified" {
		t.Fatal("an intact bucket copy", status)
	}
	bucket.objects[key] = []byte("TIERED bytes")
	if status := check(o); status != "corrupt" {
		t.Fatal("a changed bucket copy", status)
	}
	bucket.objects[key] = []byte("tiered bytes, longer")
	if status := check(o); status != "corrupt" {
		t.Fatal("a longer bucket copy", status)
	}
	delete(bucket.objects, key)
	if status := check(o); status != "missing" {
		t.Fatal("a missing bucket copy", status)
	}
	s.SetRemote(nil, nil)
	if status := check(o); status != "missing" {
		t.Fatal("without an object store", status)
	}
	// A sealed copy is opened with the keyring before it is hashed.
	s.SetRemote(remote, &crypt.Keyring{Current: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{7}, 32)}})
	sealed, err := s.Put(ctx, "tenant-a", strings.NewReader("sealed tiered bytes"), "", 19)
	if err != nil {
		t.Fatal(err)
	}
	sealedKey := "/cratectl-unit/" + remote.Key("tenant-a", sealed.Digest)
	if bytes.Contains(bucket.objects[sealedKey], []byte("sealed tiered")) {
		t.Fatal("the bucket copy is not sealed")
	}
	evict(sealed)
	if status := check(sealed); status != "verified" {
		t.Fatal("an intact sealed copy", status)
	}
	bucket.objects[sealedKey][len(bucket.objects[sealedKey])-3] ^= 1
	if status := check(sealed); status != "corrupt" {
		t.Fatal("a tampered sealed copy", status)
	}
}
