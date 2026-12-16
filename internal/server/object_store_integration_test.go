//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// objectStoreGateway starts stock Versity Gateway (an S3-compatible server)
// on an ephemeral loopback port over a private directory and returns its
// endpoint and a stop function.
func objectStoreGateway(t *testing.T, access, secret string, extra ...string) (string, func()) {
	t.Helper()
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(root, ".cache/cratectl-versitygw-1.12.0/versitygw")
	if _, err := os.Stat(binary); err != nil {
		t.Fatal("stock versitygw 1.12.0 is required at", binary, err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	data := t.TempDir()
	args := append([]string{"--access", access, "--secret", secret, "--port", address, "posix"}, extra...)
	cmd := exec.Command(binary, append(args, data)...)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		cmd.Process.Kill()
		cmd.Wait()
	}
	for attempt := 0; attempt < 100; attempt++ {
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			return "http://" + address, stop
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	t.Fatal("versitygw did not listen", logs.String())
	return "", nil
}

// s3curl runs stock curl with AWS SigV4 against the gateway.
func s3curl(t *testing.T, access, secret string, args ...string) (string, string) {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	var out bytes.Buffer
	cmd := exec.Command(curl, append([]string{"--silent", "--noproxy", "*", "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", access + ":" + secret,
		"--output", "-", "--write-out", "\n%{http_code}"}, args...)...)
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil {
		t.Fatal("curl", err)
	}
	text := out.String()
	n := strings.LastIndexByte(text, '\n')
	return text[n+1:], text[:n]
}

// With an S3-compatible object store, a publication is durable only once
// the bucket confirms it: stock curl publishes and downloads through
// cratectl while stock Versity Gateway holds the bytes; a lost local copy is
// restored from the bucket and verified, a tampered bucket copy is refused,
// a large object goes up in parts, and with the store down nothing is
// published.
func TestObjectStoreHoldsEveryPublication(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer func() { stop() }()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-objects"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-objects", Region: "us-east-1", Prefix: "site-a/", AccessKey: access, SecretKey: secret, PartBytes: 5 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "object-store-other")
	defer done()
	// S3 multipart parts are at least 5 MiB, above the harness's 1 MiB
	// object limit, so this server stores objects of up to 64 MiB.
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	blobs.SetRemote(remote, nil)
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	curl, _ := exec.LookPath("curl")
	private := t.TempDir()
	header := filepath.Join(private, "auth")
	os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600)
	client := func(method, target, file string) (string, []byte) {
		t.Helper()
		var out bytes.Buffer
		args := []string{"--silent", "--noproxy", "*", "--header", "@" + header, "--request", method, "--output", "-", "--write-out", "\n%{http_code}"}
		if file != "" {
			args = append(args, "--upload-file", file)
		}
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		raw := out.Bytes()
		n := bytes.LastIndexByte(raw, '\n')
		return string(raw[n+1:]), raw[:n]
	}
	small := []byte("artifact bytes held by the object store\n")
	large := bytes.Repeat([]byte("0123456789abcdef"), (12<<20)/16+7)
	for name, body := range map[string][]byte{"small.txt": small, "large.bin": large} {
		os.WriteFile(filepath.Join(private, name), body, 0600)
		if code, out := client("PUT", "/r/files/"+name, filepath.Join(private, name)); code != "201" {
			t.Fatal("publish", name, code, string(out))
		}
	}
	key := func(body []byte) string {
		return "/cratectl-objects/" + remote.Key(p.source.Tenant, crypt.Digest(body))
	}
	for _, body := range [][]byte{small, large} {
		code, stored := s3curl(t, access, secret, endpoint+key(body))
		if code != "200" || crypt.Digest([]byte(stored)) != crypt.Digest(body) {
			t.Fatal("the bucket does not hold the published bytes", code, len(stored))
		}
	}
	// A lost local copy is restored from the bucket and verified.
	lose := func(body []byte) {
		t.Helper()
		f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(body))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if err := os.Remove(f.Name()); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string][]byte{"small.txt": small, "large.bin": large} {
		lose(body)
		if code, out := client("GET", "/r/files/"+name, ""); code != "200" || !bytes.Equal(out, body) {
			t.Fatal("download after losing the local copy", name, code, len(out))
		}
		if f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(body)); err != nil {
			t.Fatal("the local copy was not restored", name, err)
		} else {
			f.Close()
		}
	}
	// A tampered bucket copy is refused rather than served.
	tampered := filepath.Join(private, "tampered")
	os.WriteFile(tampered, []byte("tampered bytes of a different length\n!!"), 0600)
	if code, body := s3curl(t, access, secret, "--upload-file", tampered, endpoint+key(small)); code != "200" {
		t.Fatal("tamper", code, body)
	}
	lose(small)
	if code, out := client("GET", "/r/files/small.txt", ""); code == "200" || bytes.Contains(out, []byte("tampered")) {
		t.Fatal("served a tampered object store copy", code, string(out))
	}
	// With the store down, a publication fails and nothing is published.
	stop()
	stop = func() {}
	os.WriteFile(filepath.Join(private, "late.txt"), []byte("published while the store is down\n"), 0600)
	if code, _ := client("PUT", "/r/files/late.txt", filepath.Join(private, "late.txt")); code == "201" {
		t.Fatal("published while the object store was down")
	}
	if code, _ := client("GET", "/r/files/late.txt", ""); code != "404" {
		t.Fatal("a reference was published without a durable object", code)
	}
}

// With encryption configured, every bucket copy is envelope-encrypted: the
// bucket never holds plaintext, lost local copies are restored by
// decrypting, a rotated keyring still opens older objects while sealing new
// ones under the new key, and a wrong key or tampered ciphertext is refused
// rather than served.
func TestObjectStoreEncryptsBucketCopies(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-sealed"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-sealed", Region: "us-east-1", AccessKey: access, SecretKey: secret, PartBytes: 5 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	p, done := newReplicationPair(t, "sealed-other")
	defer done()
	root := t.TempDir()
	useKeys := func(current string, keys map[string][]byte) {
		t.Helper()
		blobs, err := blob.New(root, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		blobs.SetRemote(remote, &crypt.Keyring{Current: current, Keys: keys})
		p.s.Blobs = blobs
	}
	useKeys("k1", map[string][]byte{"k1": k1})
	small := []byte("sealed artifact bytes that must never reach the bucket in the clear\n")
	large := bytes.Repeat([]byte("0123456789abcdef"), (7<<20)/16+3)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenPut(t, p.s, p.sourceOwner, "files", "small.txt", string(small))
	mavenPut(t, p.s, p.sourceOwner, "files", "large.bin", string(large))
	key := func(body []byte) string {
		return endpoint + "/cratectl-sealed/" + remote.Key(p.source.Tenant, crypt.Digest(body))
	}
	for _, body := range [][]byte{small, large} {
		code, stored := s3curl(t, access, secret, key(body))
		if code != "200" || int64(len(stored)) != crypt.EnvelopeSize(int64(len(body)), "k1") || strings.Contains(stored, string(body[:32])) {
			t.Fatal("the bucket copy is not sealed", code, len(stored))
		}
	}
	lose := func(body []byte) {
		t.Helper()
		f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(body))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		os.Remove(f.Name())
	}
	get := func(name string) (int, []byte) {
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/files/"+name, "")
		return w.Code, w.Body.Bytes()
	}
	for name, body := range map[string][]byte{"small.txt": small, "large.bin": large} {
		lose(body)
		if code, out := get(name); code != 200 || !bytes.Equal(out, body) {
			t.Fatal("restore by decrypting", name, code)
		}
	}
	// Rotation: k2 seals new objects; k1 still opens older ones.
	useKeys("k2", map[string][]byte{"k1": k1, "k2": k2})
	fresh := []byte("sealed under the rotated key\n")
	mavenPut(t, p.s, p.sourceOwner, "files", "fresh.txt", string(fresh))
	if code, stored := s3curl(t, access, secret, key(fresh)); code != "200" || !strings.Contains(stored[:16], "k2") {
		t.Fatal("new objects are not sealed under the current key", code)
	}
	lose(small)
	if code, out := get("small.txt"); code != 200 || !bytes.Equal(out, small) {
		t.Fatal("a rotated keyring did not open an older object", code)
	}
	// Without the right key, nothing is served.
	useKeys("k3", map[string][]byte{"k3": bytes.Repeat([]byte{0x33}, 32)})
	lose(small)
	if code, out := get("small.txt"); code == 200 || bytes.Contains(out, small[:16]) {
		t.Fatal("served an object without its key", code)
	}
	// Tampered ciphertext is refused.
	useKeys("k1", map[string][]byte{"k1": k1})
	code, stored := s3curl(t, access, secret, key(large))
	if code != "200" {
		t.Fatal("read sealed copy", code)
	}
	damaged := []byte(stored)
	damaged[len(damaged)/2] ^= 0xff
	tampered := filepath.Join(t.TempDir(), "tampered")
	os.WriteFile(tampered, damaged, 0600)
	if code, body := s3curl(t, access, secret, "--upload-file", tampered, key(large)); code != "200" {
		t.Fatal("tamper", code, body)
	}
	lose(large)
	if code, _ := get("large.bin"); code == 200 {
		t.Fatal("served an object from tampered ciphertext")
	}
}

// With bucket versioning and Object Lock, every stored object carries
// COMPLIANCE retention the store enforces against deletion, and a current
// bucket copy that fails verification is recovered from an earlier version
// that verifies.
func TestObjectStoreVersionsAndLocksObjects(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	versions := t.TempDir()
	endpoint, stop := objectStoreGateway(t, access, secret, "--versioning-dir", versions)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-plain"); code != "200" {
		t.Fatal("create plain bucket", code, body)
	}
	plain, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-plain", Region: "us-east-1", AccessKey: access, SecretKey: secret,
		Retention: &blob.S3Retention{Mode: "COMPLIANCE", Days: 1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.CheckBucket(context.Background()); err == nil {
		t.Fatal("a bucket without Object Lock passed the retention check")
	}
	if code, body := s3curl(t, access, secret, "--request", "PUT", "--header", "x-amz-bucket-object-lock-enabled: true", endpoint+"/cratectl-locked"); code != "200" {
		t.Fatal("create locked bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-locked", Region: "us-east-1", AccessKey: access, SecretKey: secret,
		Retention: &blob.S3Retention{Mode: "COMPLIANCE", Days: 1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.CheckBucket(context.Background()); err != nil {
		t.Fatal("bucket check", err)
	}
	p, done := newReplicationPair(t, "locked-other")
	defer done()
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	blobs.SetRemote(remote, nil)
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	body := []byte("bytes kept by versioning and Object Lock\n")
	mavenPut(t, p.s, p.sourceOwner, "files", "kept.txt", string(body))
	key := endpoint + "/cratectl-locked/" + remote.Key(p.source.Tenant, crypt.Digest(body))
	listed, err := remote.Versions(context.Background(), remote.Key(p.source.Tenant, crypt.Digest(body)))
	if err != nil || len(listed) != 1 {
		t.Fatal("versions", listed, err)
	}
	if code, retention := s3curl(t, access, secret, key+"?retention&versionId="+listed[0]); code != "200" || !strings.Contains(retention, "<Mode>COMPLIANCE</Mode>") {
		t.Fatal("retention", code, retention)
	}
	if code, _ := s3curl(t, access, secret, "--request", "DELETE", key+"?versionId="+listed[0]); code != "403" {
		t.Fatal("the store let a retained version be deleted", code)
	}
	// Overwrite the bucket copy, then lose the local copy: the newest
	// version fails verification and the retained earlier one is used.
	tampered := filepath.Join(t.TempDir(), "tampered")
	os.WriteFile(tampered, []byte("replacement bytes written over the bucket copy\n"), 0600)
	if code, out := s3curl(t, access, secret, "--upload-file", tampered, key); code != "200" {
		t.Fatal("overwrite", code, out)
	}
	f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(body))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.Remove(f.Name())
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/files/kept.txt", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatal("recovery from an earlier version", w.Code, w.Body.String())
	}
}

// Tiering moves local copies older than a cutoff to the object-store-only
// tier after the bucket confirms it holds them; stock curl still downloads them, restoring the local copy,
// and without an object store tiering is refused.
func TestObjectStoreTiersLocalCopies(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-tiers"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-tiers", Region: "us-east-1", AccessKey: access, SecretKey: secret, StorageClass: "STANDARD_IA"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "tiers-other")
	defer done()
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	if w := api("POST", "/api/v1/maintenance/tiering", map[string]any{"older_than_days": 1, "limit": 10, "dry_run": true}, ""); w.Code != 409 || !strings.Contains(w.Body.String(), "object_store_required") {
		t.Fatal("tiering without an object store", w.Code, w.Body.String())
	}
	p.s.Blobs.SetRemote(remote, nil)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	cold, hot := []byte("rarely read bytes that leave the local tier\n"), []byte("recently stored bytes\n")
	mavenPut(t, p.s, p.sourceOwner, "files", "cold.txt", string(cold))
	mavenPut(t, p.s, p.sourceOwner, "files", "hot.txt", string(hot))
	// Versity's POSIX backend accepts the storage-class header but stores
	// every object as STANDARD, so only the bucket copy is checked here.
	if code, headers := s3curl(t, access, secret, "--head", endpoint+"/cratectl-tiers/"+remote.Key(p.source.Tenant, crypt.Digest(cold))); code != "200" {
		t.Fatal("the bucket lacks the cold object", code, headers)
	}
	f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(cold))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	old := time.Now().Add(-72 * time.Hour)
	os.Chtimes(f.Name(), old, old)
	w := api("POST", "/api/v1/maintenance/tiering", map[string]any{"older_than_days": 2, "limit": 10, "dry_run": true}, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), crypt.Digest(cold)) || strings.Contains(w.Body.String(), crypt.Digest(hot)) || !strings.Contains(w.Body.String(), `"count":1`) {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	if w := api("POST", "/api/v1/maintenance/tiering", map[string]any{"older_than_days": 2, "limit": 10, "dry_run": false}, ""); w.Code != 400 {
		t.Fatal("applied without an idempotency key", w.Code)
	}
	if w := api("POST", "/api/v1/maintenance/tiering", map[string]any{"older_than_days": 2, "limit": 10, "dry_run": false}, "tier-apply"); w.Code != 200 || !strings.Contains(w.Body.String(), `"evicted":1`) {
		t.Fatal("apply", w.Code, w.Body.String())
	}
	if _, err := os.Stat(f.Name()); !os.IsNotExist(err) {
		t.Fatal("the cold local copy remains", err)
	}
	if hotFile, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(hot)); err != nil {
		t.Fatal("the hot local copy was evicted", err)
	} else {
		hotFile.Close()
	}
	curl, _ := exec.LookPath("curl")
	header := filepath.Join(t.TempDir(), "auth")
	os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600)
	var out bytes.Buffer
	cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, p.base+"/r/files/cold.txt")
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil || !bytes.Equal(out.Bytes(), cold) {
		t.Fatal("stock curl after tiering", err, out.String())
	}
	if _, err := os.Stat(f.Name()); err != nil {
		t.Fatal("reading did not restore the local copy", err)
	}
}
