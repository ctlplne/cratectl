//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// objectStoreGateway starts stock Versity Gateway (an S3-compatible server)
// on an ephemeral loopback port over a private directory and returns its
// endpoint and a stop function.
func objectStoreGateway(t *testing.T, access, secret string, extra ...string) (string, func()) {
	t.Helper()
	return objectStoreGatewayAt(t, "127.0.0.1:0", access, secret, extra...)
}

func objectStoreGatewayAt(t *testing.T, bind, access, secret string, extra ...string) (string, func()) {
	t.Helper()
	return startObjectStoreGateway(t, t.TempDir(), bind, access, secret, extra...)
}

// objectStoreServer names the S3-compatible server that the journeys start:
// Versity Gateway, or SeaweedFS while a test asks for it.
var objectStoreServer = "versitygw"

// A restart against the same private data directory keeps the real bucket.
func startObjectStoreGateway(t *testing.T, data, bind, access, secret string, extra ...string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", bind)
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	if objectStoreServer == "seaweedfs" {
		return startSeaweedFS(t, data, address, access, secret)
	}
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(root, ".cache/cratectl-versitygw-1.12.0/versitygw")
	if _, err := os.Stat(binary); err != nil {
		t.Fatal("stock versitygw 1.12.0 is required at", binary, err)
	}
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
	// Without the right key, nothing is served. The answer says that the key is
	// missing, and an integrity check does not take the object for damaged.
	checked := func() string {
		t.Helper()
		status, err := p.s.Blobs.CheckStored(t.Context(), p.source.Tenant, crypt.Digest(small), int64(len(small)), 64<<20, 0)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	useKeys("k3", map[string][]byte{"k3": bytes.Repeat([]byte{0x33}, 32)})
	lose(small)
	if code, out := get("small.txt"); code != 503 || !bytes.Contains(out, []byte(`"encryption_key_missing"`)) || checked() != "io_error" {
		t.Fatal("an object without its key", code, string(out), checked())
	}
	useKeys("k1", map[string][]byte{"k1": bytes.Repeat([]byte{0x33}, 32)})
	if code, out := get("small.txt"); code != 503 || !bytes.Contains(out, []byte(`"integrity_failure"`)) || checked() != "corrupt" {
		t.Fatal("an object with another key under the same name", code, string(out), checked())
	}
	useKeys("k3", map[string][]byte{"k3": bytes.Repeat([]byte{0x33}, 32), "k1": k1})
	if status := checked(); status != "verified" {
		t.Fatal("once the key is back", status)
	}
	if code, out := get("small.txt"); code != 200 || !bytes.Equal(out, small) {
		t.Fatal("once the key is back", code)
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

// localKMSImage is stock local-kms 3.11.7 (MIT), an AWS KMS-compatible
// service, pinned by its multi-architecture index digest.
const localKMSImage = "docker.io/nsmithuk/local-kms@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60"

// localKMS starts stock local-kms in a container published only on an
// ephemeral loopback port. It returns the endpoint and a function that runs
// stock AWS CLI 1.46.3 against it, answering stdout or, on failure, stderr.
func localKMS(t *testing.T) (string, func(args ...string) (string, error)) {
	t.Helper()
	root, _ := filepath.Abs("../..")
	aws := filepath.Join(root, ".cache/cratectl-awscli-1.46.3/bin/aws")
	if _, err := os.Stat(aws); err != nil {
		t.Fatal("stock AWS CLI 1.46.3 is required at", aws, err)
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run local-kms; integration never silently skips", err)
	}
	run := func(args ...string) string {
		t.Helper()
		var stderr bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatal("docker", args[:min(len(args), 2)], err, stderr.String())
		}
		return string(out)
	}
	if strings.TrimSpace(run("images", "-q", localKMSImage)) == "" {
		run("pull", localKMSImage)
	}
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	name := "cratectl-kms-" + strings.ToLower(token[:10])
	run("run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::8080",
		"--env", "KMS_REGION=us-east-1", "--env", "KMS_ACCOUNT_ID=111122223333", localKMSImage)
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", name).Run() })
	address := strings.TrimSpace(strings.SplitN(run("port", name, "8080/tcp"), "\n", 2)[0])
	if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" {
		t.Fatal("local-kms must be published on loopback only", address)
	}
	endpoint, home := "http://"+address, t.TempDir()
	cli := func(args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(aws, append([]string{"--endpoint-url", endpoint, "--region", "us-east-1", "--output", "text"}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "AWS_ACCESS_KEY_ID=cratectl-kms-access",
			"AWS_SECRET_ACCESS_KEY=cratectl-kms-secret", "AWS_EC2_METADATA_DISABLED=true"}
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return stderr.String(), err
		}
		return strings.TrimSpace(stdout.String()), nil
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if _, err := cli("kms", "list-keys"); err == nil {
			return endpoint, cli
		}
		if time.Now().After(deadline) {
			t.Fatal("local-kms did not answer", run("logs", name))
		}
	}
}

// Customer-managed keys held by a key management service (ADR 0185). The
// customer wraps cratectl's keys with stock AWS CLI 1.46.3 against stock
// local-kms 3.11.7, an AWS KMS-compatible service, and real cratectld
// processes unwrap them at startup: a key migrated from a plaintext key file
// still opens the bucket copy sealed under it, and a key generated inside
// the service seals new copies. A disabled wrapping key, ciphertexts
// swapped between key IDs and a configuration naming another wrapping key
// each stop cratectld before it serves.
func TestObjectStoreUnwrapsCustomerKeysThroughKMS(t *testing.T) {
	const tenant = "kms-keys"
	f := newReclaimProcesses(t, tenant)
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	gateway, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", gateway+"/cratectl-kms"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: gateway, Bucket: "cratectl-kms", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	kms, aws := localKMS(t)
	must := func(args ...string) string {
		t.Helper()
		out, err := aws(args...)
		if err != nil {
			t.Fatal("aws", args[:2], err, out)
		}
		return out
	}
	wrappingKey := must("kms", "create-key", "--description", "cratectl object keys", "--query", "KeyMetadata.Arn")
	otherKey := must("kms", "create-key", "--description", "another team's key", "--query", "KeyMetadata.Arn")
	private := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(f.private, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	configure := func(name string, encryption map[string]any) string {
		raw, err := json.Marshal(map[string]any{"endpoint": gateway, "bucket": "cratectl-kms", "region": "us-east-1",
			"access_key_id": access, "secret_access_key": secret, "encryption": encryption})
		if err != nil {
			t.Fatal(err)
		}
		return private(name, raw)
	}
	type daemon struct {
		log    string
		cmd    *exec.Cmd
		exited chan struct{}
		err    error
	}
	// Each daemon gets an empty local directory, so every read of an older
	// object restores its bucket copy by decrypting it.
	started := 0
	start := func(label, config string) *daemon {
		t.Helper()
		started++
		d := &daemon{log: filepath.Join(f.private, label+".log"), exited: make(chan struct{})}
		log, err := os.OpenFile(d.log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		d.cmd = exec.Command(f.daemon, "serve", "--dev-loopback-http", "--listen", "127.0.0.1:38443", "--public-url", reclaimPublicURL,
			"--objects", filepath.Join(f.private, "objects-"+strconv.Itoa(started)), "--pagination-key-file", filepath.Join(f.private, "pagination.key"),
			"--object-store-config", config)
		d.cmd.Env, d.cmd.Dir, d.cmd.Stdout, d.cmd.Stderr = f.environment, f.private, log, log
		if err := d.cmd.Start(); err != nil {
			t.Fatal("start owned cratectld process", label, err)
		}
		go func() {
			d.err = d.cmd.Wait()
			log.Close()
			close(d.exited)
		}()
		t.Cleanup(func() {
			_ = d.cmd.Process.Kill()
			<-d.exited
		})
		return d
	}
	// ready reports whether the daemon serves, or false once it has exited.
	ready := func(d *daemon) bool {
		t.Helper()
		probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			select {
			case <-d.exited:
				return false
			default:
			}
			if response, err := probe.Get(reclaimPublicURL + "/health/ready"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return true
				}
			}
		}
		t.Fatal("cratectld neither became ready nor exited; inspect its private log", d.log)
		return false
	}
	halt := func(d *daemon) {
		_ = d.cmd.Process.Kill()
		<-d.exited
	}
	logged := func(d *daemon) string {
		raw, _ := os.ReadFile(d.log)
		return string(raw)
	}
	sealed := func(body []byte, keyID string) {
		t.Helper()
		code, stored := s3curl(t, access, secret, gateway+"/cratectl-kms/"+remote.Key(tenant, crypt.Digest(body)))
		if code != "200" || int64(len(stored)) != crypt.EnvelopeSize(int64(len(body)), keyID) || !strings.Contains(stored[:16], keyID) ||
			strings.Contains(stored, string(body[:24])) {
			t.Fatal("the bucket copy is not sealed under", keyID, code, len(stored))
		}
	}
	read := func(name string, want []byte) {
		t.Helper()
		if code, out := f.hosted(http.MethodGet, "/r/files/"+name, nil); code != http.StatusOK || !bytes.Equal(out, want) {
			t.Fatal("restore by decrypting", name, code, string(out))
		}
	}

	// A plaintext key file, as ADR 0133 configured keys.
	k1, err := hex.DecodeString(crypt.Digest([]byte("cratectl kms journey key k1")))
	if err != nil {
		t.Fatal(err)
	}
	k1File := private("k1.key", []byte(hex.EncodeToString(k1)+"\n"))
	first := start("cratectld-key-file", configure("key-file.json", map[string]any{"current_key_id": "k1", "key_files": map[string]string{"k1": k1File}}))
	if !ready(first) {
		t.Fatal("cratectld with a key file did not start", logged(first))
	}
	if code, raw := f.request("POST", "/api/v1/repositories", "kms-repository", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("CLI repository creation", string(raw))
	}
	before := []byte("sealed under a key file, later wrapped by the key management service\n")
	if code, raw := f.hosted(http.MethodPut, "/r/files/before.txt", before); code/100 != 2 {
		t.Fatal("publish", code, string(raw))
	}
	sealed(before, "k1")
	halt(first)

	// The customer wraps k1 and destroys the plaintext, and has the service
	// generate k2, whose plaintext never leaves it except to cratectld.
	raw := private("k1.bin", k1)
	k1Wrapped := private("k1.wrapped", []byte(must("kms", "encrypt", "--key-id", wrappingKey, "--plaintext", "fileb://"+raw,
		"--encryption-context", blob.KMSKeyContext+"=k1", "--query", "CiphertextBlob")+"\n"))
	os.Remove(raw)
	os.Remove(k1File)
	k2Wrapped := private("k2.wrapped", []byte(must("kms", "generate-data-key-without-plaintext", "--key-id", wrappingKey, "--key-spec", "AES_256",
		"--encryption-context", blob.KMSKeyContext+"=k2", "--query", "CiphertextBlob")+"\n"))
	service := func(key string) map[string]string {
		return map[string]string{"endpoint": kms, "region": "us-east-1", "key_id": key, "access_key_id": "cratectl-kms-access", "secret_access_key": "cratectl-kms-secret"}
	}
	wrapped := configure("kms.json", map[string]any{"current_key_id": "k2", "kms": service(wrappingKey),
		"wrapped_key_files": map[string]string{"k1": k1Wrapped, "k2": k2Wrapped}})
	second := start("cratectld-kms", wrapped)
	if !ready(second) {
		t.Fatal("cratectld did not start with keys from the key management service", logged(second))
	}
	read("before.txt", before)
	after := []byte("sealed under a key the key management service generated\n")
	if code, raw := f.hosted(http.MethodPut, "/r/files/after.txt", after); code/100 != 2 {
		t.Fatal("publish", code, string(raw))
	}
	sealed(after, "k2")
	halt(second)

	refused := func(label, config, want string) {
		t.Helper()
		d := start(label, config)
		if ready(d) {
			t.Fatal("cratectld served without its keys", label)
		}
		if out := logged(d); d.err == nil || !strings.Contains(out, want) {
			t.Fatal("cratectld did not refuse to start", label, d.err, out)
		}
	}
	// Disabling the wrapping key in the service stops cratectld starting.
	must("kms", "disable-key", "--key-id", wrappingKey)
	refused("cratectld-disabled-key", wrapped, "the key management service refused: 400 DisabledException")
	must("kms", "enable-key", "--key-id", wrappingKey)
	// The encryption context binds each ciphertext to its key ID.
	refused("cratectld-swapped-keys", configure("swapped.json", map[string]any{"current_key_id": "k2", "kms": service(wrappingKey),
		"wrapped_key_files": map[string]string{"k1": k2Wrapped, "k2": k1Wrapped}}), "the key management service refused: 400 InvalidCiphertextException")
	// Every unwrap names the configured wrapping key.
	refused("cratectld-other-key", configure("other-key.json", map[string]any{"current_key_id": "k2", "kms": service(otherKey),
		"wrapped_key_files": map[string]string{"k1": k1Wrapped, "k2": k2Wrapped}}), "the key management service refused: 400 InvalidCiphertextException")

	// Re-enabled, the keys open both bucket copies again.
	third := start("cratectld-kms-restored", wrapped)
	if !ready(third) {
		t.Fatal("cratectld did not start once the key was enabled", logged(third))
	}
	read("before.txt", before)
	read("after.txt", after)
	for _, label := range []string{"cratectld-kms", "cratectld-kms-restored"} {
		out, _ := os.ReadFile(filepath.Join(f.private, label+".log"))
		if strings.Contains(string(out), hex.EncodeToString(k1)) || bytes.Contains(out, k1) {
			t.Fatal("a daemon logged key material", label)
		}
	}
}

// An archived repository's bytes leave the local tier (ADR 0187). Naming
// the repository moves the local copies only its archived content needs,
// whatever their age, once the bucket confirms it holds them, and keeps
// bytes an active repository shares. Stock curl still downloads the
// archived files, restoring their local copies. An unarchived repository
// is refused, and only administrators move bytes.
func TestObjectStoreTiersArchivedRepositories(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-archive-tier"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-archive-tier", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "archive-tier-other")
	defer done()
	p.s.Blobs.SetRemote(remote, nil)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "old-line", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "current", Format: "generic", Mode: "hosted", Access: "tenant"})
	cold, shared := []byte("bytes only the archived release line needs\n"), []byte("bytes an active repository still serves\n")
	mavenPut(t, p.s, p.sourceOwner, "old-line", "1.0/cold.txt", string(cold))
	mavenPut(t, p.s, p.sourceOwner, "old-line", "1.0/shared.txt", string(shared))
	mavenPut(t, p.s, p.sourceOwner, "current", "2.0/shared.txt", string(shared))
	local := func(body []byte) bool {
		f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(body))
		if err != nil {
			return false
		}
		f.Close()
		return true
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	tier := func(dryRun bool) map[string]any {
		return map[string]any{"repository": "old-line", "older_than_days": 0, "limit": 10, "dry_run": dryRun}
	}
	if w := api("POST", "/api/v1/maintenance/tiering", tier(true), ""); w.Code != 409 || !strings.Contains(w.Body.String(), "repository_not_archived") {
		t.Fatal("tiered an unarchived repository", w.Code, w.Body.String())
	}
	if w := api("PUT", "/api/v1/repositories/old-line/state", store.RepositoryStateRequest{Action: "archive", ExpectedRevision: 0, Reason: "release line 1 is retired"}, "archive-old-line"); w.Code != 200 {
		t.Fatal("archive", w.Code, w.Body.String())
	}
	reader := provisionReader(t, p, "archive-tier-reader")
	if w := lifecycleHTTP(t, p.s, reader)("POST", "/api/v1/maintenance/tiering", tier(true), ""); w.Code != 403 {
		t.Fatal("a reader previewed tiering", w.Code)
	}
	w := api("POST", "/api/v1/maintenance/tiering", tier(true), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), crypt.Digest(cold)) || strings.Contains(w.Body.String(), crypt.Digest(shared)) || !strings.Contains(w.Body.String(), `"count":1`) {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	if w := api("POST", "/api/v1/maintenance/tiering", tier(false), "archive-tier-apply"); w.Code != 200 || !strings.Contains(w.Body.String(), `"evicted":1`) || !strings.Contains(w.Body.String(), `"repository":"old-line"`) {
		t.Fatal("apply", w.Code, w.Body.String())
	}
	if local(cold) || !local(shared) {
		t.Fatal("tiering moved the wrong local copies", local(cold), local(shared))
	}
	if w := api("POST", "/api/v1/maintenance/tiering", tier(true), ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"count":0`) {
		t.Fatal("a second preview found bytes left to move", w.Code, w.Body.String())
	}
	// The archived file is still served, from the bucket.
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required", err)
	}
	header := filepath.Join(t.TempDir(), "auth")
	os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600)
	var out bytes.Buffer
	cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, p.base+"/r/old-line/1.0/cold.txt")
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil || !bytes.Equal(out.Bytes(), cold) {
		t.Fatal("stock curl after tiering an archived repository", err, out.String())
	}
	if !local(cold) {
		t.Fatal("reading did not restore the local copy")
	}
}

// Bucket copies are audited and repaired (ADR 0189). An object stored before
// the object store was configured, a bucket copy deleted and one replaced
// with other bytes are reported, page by page; repair restores each from its
// verified local copy, while a corrupt local copy is never uploaded and an
// object without one is reported. A sealed object's copy is repaired sealed.
// Readers cannot audit, and without an object store both are refused.
func TestObjectStoreAuditsAndRepairsBucketCopies(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-repair"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-repair", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "repair-other")
	defer done()
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	audit := func(after string, limit int) map[string]any {
		t.Helper()
		body := map[string]any{"limit": limit}
		if after != "" {
			body["after"] = after
		}
		w := api("POST", "/api/v1/maintenance/object-store/audit", body, "")
		var out map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("audit", w.Code, w.Body.String())
		}
		return out
	}
	if w := api("POST", "/api/v1/maintenance/object-store/audit", map[string]any{"limit": 10}, ""); w.Code != 409 || !strings.Contains(w.Body.String(), "object_store_required") {
		t.Fatal("audited without an object store", w.Code, w.Body.String())
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	contents := map[string][]byte{}
	publish := func(name string) {
		contents[name] = []byte("bytes of " + name + "\n")
		mavenPut(t, p.s, p.sourceOwner, "files", name, string(contents[name]))
	}
	// Stored before the object store was configured: no bucket copy.
	publish("before.txt")
	p.s.Blobs.SetRemote(remote, nil)
	for _, name := range []string{"deleted.txt", "replaced.txt", "intact.txt", "corrupt.txt", "lost.txt"} {
		publish(name)
	}
	key := func(name string) string {
		return endpoint + "/cratectl-repair/" + remote.Key(p.source.Tenant, crypt.Digest(contents[name]))
	}
	for _, name := range []string{"deleted.txt", "corrupt.txt", "lost.txt"} {
		if code, body := s3curl(t, access, secret, "--request", "DELETE", key(name)); code != "204" {
			t.Fatal("delete bucket copy", name, code, body)
		}
	}
	other := filepath.Join(t.TempDir(), "other")
	os.WriteFile(other, []byte("other bytes of another length\n"), 0600)
	if code, body := s3curl(t, access, secret, "--upload-file", other, key("replaced.txt")); code != "200" {
		t.Fatal("replace bucket copy", code, body)
	}
	local := func(name string) string {
		f, err := p.s.Blobs.Open(p.source.Tenant, crypt.Digest(contents[name]))
		if err != nil {
			t.Fatal("local copy", name, err)
		}
		f.Close()
		return f.Name()
	}
	// The local copy of corrupt.txt changes; lost.txt's is gone.
	if err := os.WriteFile(local("corrupt.txt"), []byte("bytes of corrupt.tXt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(local("lost.txt")); err != nil {
		t.Fatal(err)
	}
	// Two objects a page: every problem is reported across the pages.
	problems := map[string]string{}
	checked := 0
	for after, pages := "", 0; ; pages++ {
		page := audit(after, 2)
		checked += int(page["checked"].(float64))
		for _, raw := range page["problems"].([]any) {
			o := raw.(map[string]any)
			problems[o["digest"].(string)] = o["state"].(string)
		}
		if after = page["next"].(string); after == "" || pages > 10 {
			break
		}
	}
	want := map[string]string{"before.txt": "missing", "deleted.txt": "missing", "replaced.txt": "mismatched", "corrupt.txt": "missing", "lost.txt": "missing"}
	if checked != 6 || len(problems) != len(want) {
		t.Fatal("audit", checked, problems)
	}
	for name, state := range want {
		if problems[crypt.Digest(contents[name])] != state {
			t.Fatal("audit state", name, problems)
		}
	}
	reader := provisionReader(t, p, "repair-reader")
	if w := lifecycleHTTP(t, p.s, reader)("POST", "/api/v1/maintenance/object-store/audit", map[string]any{"limit": 10}, ""); w.Code != 403 {
		t.Fatal("a reader audited the object store", w.Code)
	}
	digests := []string{}
	for _, name := range []string{"before.txt", "deleted.txt", "replaced.txt", "intact.txt", "corrupt.txt", "lost.txt"} {
		digests = append(digests, crypt.Digest(contents[name]))
	}
	digests = append(digests, crypt.Digest([]byte("never stored")))
	if w := api("POST", "/api/v1/maintenance/object-store/repair", map[string]any{"digests": digests, "dry_run": false}, ""); w.Code != 400 {
		t.Fatal("repaired without an idempotency key", w.Code)
	}
	w := api("POST", "/api/v1/maintenance/object-store/repair", map[string]any{"digests": digests, "dry_run": false}, "bucket-repair")
	var repaired struct {
		Objects []struct{ Digest, State string } `json:"objects"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &repaired) != nil {
		t.Fatal("repair", w.Code, w.Body.String())
	}
	states := map[string]string{}
	for _, o := range repaired.Objects {
		states[o.Digest] = o.State
	}
	for name, state := range map[string]string{"before.txt": "repaired", "deleted.txt": "repaired", "replaced.txt": "repaired", "intact.txt": "present", "corrupt.txt": "local_copy_corrupt", "lost.txt": "no_local_copy"} {
		if states[crypt.Digest(contents[name])] != state {
			t.Fatal("repair state", name, w.Body.String())
		}
	}
	if states[crypt.Digest([]byte("never stored"))] != "not_referenced" {
		t.Fatal("repaired an unreferenced digest", w.Body.String())
	}
	for _, name := range []string{"before.txt", "deleted.txt", "replaced.txt"} {
		if code, stored := s3curl(t, access, secret, key(name)); code != "200" || stored != string(contents[name]) {
			t.Fatal("the repaired bucket copy differs", name, code)
		}
	}
	if code, _ := s3curl(t, access, secret, "--head", key("corrupt.txt")); code != "404" {
		t.Fatal("a corrupt local copy was uploaded", code)
	}
	page := audit("", 100)
	if len(page["problems"].([]any)) != 2 {
		t.Fatal("after repair", page)
	}
	// A sealed object's bucket copy is repaired sealed.
	p.s.Blobs.SetRemote(remote, &crypt.Keyring{Current: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{0x31}, 32)}})
	publish("sealed.txt")
	if code, body := s3curl(t, access, secret, "--request", "DELETE", key("sealed.txt")); code != "204" {
		t.Fatal("delete sealed copy", code, body)
	}
	w = api("POST", "/api/v1/maintenance/object-store/repair", map[string]any{"digests": []string{crypt.Digest(contents["sealed.txt"])}, "dry_run": false}, "bucket-repair-sealed")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"repaired"`) {
		t.Fatal("sealed repair", w.Code, w.Body.String())
	}
	if code, stored := s3curl(t, access, secret, key("sealed.txt")); code != "200" || int64(len(stored)) != crypt.EnvelopeSize(int64(len(contents["sealed.txt"])), "k1") ||
		strings.Contains(stored, "bytes of sealed") {
		t.Fatal("the repaired copy is not sealed", code, len(stored))
	}
}

// An integrity sweep reads the bucket copy of an object the local tier no
// longer holds (ADR 0190): after tiering, an intact copy is verified, a
// changed copy is corrupt and a deleted one is missing, and the sweep leaves
// the local tier as it found it.
func TestObjectStoreIntegritySweepReadsTieredObjects(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-sweep"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-sweep", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, d, token, i := schemaServer(t)
	s.Blobs.SetRemote(remote, nil)
	api := lifecycleHTTP(t, s, token)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "sweep-repo", "format": "generic"}, "create-sweep-repo"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	contents := map[string][]byte{"intact.txt": []byte("a tiered object whose bucket copy is intact\n"),
		"changed.txt": []byte("a tiered object whose bucket copy changes\n"), "gone.txt": []byte("a tiered object whose bucket copy is deleted\n")}
	old := time.Now().Add(-72 * time.Hour)
	local := map[string]string{}
	for name, body := range contents {
		if w := repairBytes(t, s, token, "PUT", "/r/sweep-repo/"+name, "", body); w.Code != 201 {
			t.Fatal(w.Code, w.Body.String())
		}
		f, err := s.Blobs.Open(i.Tenant, crypt.Digest(body))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		local[name] = f.Name()
		os.Chtimes(f.Name(), old, old)
	}
	if w := api("POST", "/api/v1/maintenance/tiering", map[string]any{"older_than_days": 2, "limit": 10, "dry_run": false}, "sweep-tiering"); w.Code != 200 || !strings.Contains(w.Body.String(), `"evicted":3`) {
		t.Fatal("tiering", w.Code, w.Body.String())
	}
	key := func(name string) string {
		return endpoint + "/cratectl-sweep/" + remote.Key(i.Tenant, crypt.Digest(contents[name]))
	}
	changed := filepath.Join(t.TempDir(), "changed")
	os.WriteFile(changed, bytes.ToUpper(contents["changed.txt"]), 0600)
	if code, body := s3curl(t, access, secret, "--upload-file", changed, key("changed.txt")); code != "200" {
		t.Fatal("change bucket copy", code, body)
	}
	if code, body := s3curl(t, access, secret, "--request", "DELETE", key("gone.txt")); code != "204" {
		t.Fatal("delete bucket copy", code, body)
	}
	done := repairWorker(t, s, d)
	defer done()
	w := api("POST", "/api/v1/maintenance/integrity-sweeps", map[string]string{"repository": "sweep-repo"}, "sweep-tiered")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.Job == "" {
		t.Fatal("sweep admission", w.Code, w.Body.String())
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		w := api("GET", "/api/v1/jobs/"+admitted.Job, nil, "")
		if strings.Contains(w.Body.String(), `"state":"succeeded"`) {
			break
		}
		if strings.Contains(w.Body.String(), `"state":"failed"`) || time.Now().After(deadline) {
			t.Fatal("sweep job", w.Body.String())
		}
	}
	w = api("GET", "/api/v1/maintenance/integrity-sweeps/"+admitted.Job+"/items?limit=10", nil, "")
	var items struct {
		Items []struct {
			Digest, Status string
		} `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &items) != nil || len(items.Items) != 3 {
		t.Fatal("sweep items", w.Code, w.Body.String())
	}
	status := map[string]string{}
	for _, item := range items.Items {
		status[item.Digest] = item.Status
	}
	for name, want := range map[string]string{"intact.txt": "verified", "changed.txt": "corrupt", "gone.txt": "missing"} {
		if status[crypt.Digest(contents[name])] != want {
			t.Fatal("sweep status", name, w.Body.String())
		}
	}
	for name, path := range local {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("the sweep restored a local copy", name, err)
		}
	}
}

// Scheduled tiering (ADR 0191) runs in a worker that has the object store,
// as the administrator who configured it. A schedule whose administrator's
// credential lapsed is disabled rather than run; one re-enabled by a current
// administrator moves only the local copy older than its age, once the
// bucket holds it, and journals the run. A change against an old revision is
// refused.
func TestTierScheduleMovesLocalCopiesThroughTheWorker(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-tier-schedule"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-tier-schedule", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, d, token, i := schemaServer(t)
	s.Blobs.SetRemote(remote, nil)
	api := lifecycleHTTP(t, s, token)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "tier-repo", "format": "generic"}, "create-tier-repo"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	cold, hot := []byte("bytes the schedule moves to the object store\n"), []byte("bytes stored recently\n")
	for name, body := range map[string][]byte{"cold.txt": cold, "hot.txt": hot} {
		if w := repairBytes(t, s, token, "PUT", "/r/tier-repo/"+name, "", body); w.Code != 201 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	localCopy := func(body []byte) string {
		f, err := s.Blobs.Open(i.Tenant, crypt.Digest(body))
		if err != nil {
			return ""
		}
		f.Close()
		return f.Name()
	}
	old := time.Now().Add(-72 * time.Hour)
	os.Chtimes(localCopy(cold), old, old)
	if w := api("GET", "/api/v1/maintenance/tier-schedule", nil, ""); w.Code != 404 {
		t.Fatal("a schedule existed", w.Code, w.Body.String())
	}
	schedule := func(as string, enabled bool, revision int64, key string) *httptest.ResponseRecorder {
		return lifecycleHTTP(t, s, as)("PUT", "/api/v1/maintenance/tier-schedule", store.TierScheduleRequest{OlderThanDays: 2, Limit: 10, IntervalSeconds: 3600,
			Enabled: enabled, ExpectedRevision: revision}, key)
	}
	read := func() store.TierSchedule {
		t.Helper()
		var out store.TierSchedule
		if w := api("GET", "/api/v1/maintenance/tier-schedule", nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("read schedule", w.Code, w.Body.String())
		}
		return out
	}
	// An administrator whose credential lapses configures the schedule.
	lapsing, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), d.OwnerDSN, i.Tenant, "tier-admin", "admin", lapsing, time.Now().Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if w := schedule(lapsing, true, 0, "tier-schedule-lapsing"); w.Code != 200 {
		t.Fatal("configure", w.Code, w.Body.String())
	}
	time.Sleep(time.Until(time.Now().Add(2500 * time.Millisecond)))
	done := repairWorker(t, s, d)
	defer done()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if current := read(); current.LastError == "schedule_authorization_unavailable" && !current.Enabled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the schedule was not disabled", read())
		}
	}
	if localCopy(cold) == "" {
		t.Fatal("a schedule without authority moved a local copy")
	}
	if w := schedule(token, true, 0, "tier-schedule-stale"); w.Code != 409 || !strings.Contains(w.Body.String(), "tier_schedule_changed") {
		t.Fatal("a change against an old revision", w.Code, w.Body.String())
	}
	if w := schedule(token, true, 1, "tier-schedule-current"); w.Code != 200 {
		t.Fatal("re-enable", w.Code, w.Body.String())
	}
	var ran store.TierSchedule
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if ran = read(); ran.LastRunAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the schedule did not run", ran)
		}
	}
	if ran.Revision != 2 || ran.LastEvicted != 1 || ran.LastKept != 0 || ran.LastError != "" || ran.NextDueAt == nil || ran.NextDueAt.Before(time.Now().Add(59*time.Minute)) {
		t.Fatal("the run", ran)
	}
	if localCopy(cold) != "" || localCopy(hot) == "" {
		t.Fatal("the schedule moved the wrong local copies")
	}
	if code, _ := s3curl(t, access, secret, "--head", endpoint+"/cratectl-tier-schedule/"+remote.Key(i.Tenant, crypt.Digest(cold))); code != "200" {
		t.Fatal("the bucket lacks the moved object", code)
	}
	owner, err := pgx.Connect(context.Background(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	var revision, evicted int
	var actor string
	if err := owner.QueryRow(context.Background(), `SELECT (payload::jsonb->'data'->>'schedule_revision')::int,(payload::jsonb->'data'->>'evicted')::int,payload::jsonb->>'actor'
 FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.tier.evicted'`, i.Tenant).Scan(&revision, &evicted, &actor); err != nil {
		t.Fatal("journal", err)
	}
	if revision != 2 || evicted != 1 || actor != "repair-worker" {
		t.Fatal("journaled run", revision, evicted, actor)
	}
}

// A server that is killed in the middle of a large publication leaves an unfinished
// upload in the bucket, which no listing of objects shows. The installation gives it
// up once it is too old to go on, and neither a younger one nor another program's. A
// server looks for such uploads when it starts, and the publication works then.
func TestAKilledServersUploadsLeaveTheBucket(t *testing.T) {
	const access, bucket = "cratectl-test-access", "/cratectl-unfinished"
	secret, err := crypt.RandomHex(20)
	if err != nil {
		t.Fatal(err)
	}
	gateway, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", gateway+bucket); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	// The proxy keeps the second part of an upload waiting.
	target, err := url.Parse(gateway)
	if err != nil {
		t.Fatal(err)
	}
	var stall atomic.Bool
	var looked atomic.Int64
	reached, end := make(chan struct{}, 8), make(chan struct{})
	forward := &httputil.ReverseProxy{ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target); r.Out.Host = r.In.Host }}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Has("uploads") {
			looked.Add(1)
		}
		if stall.Load() && r.URL.Query().Get("partNumber") == "2" {
			reached <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-end:
			}
			return
		}
		forward.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	defer close(end)
	f := newReclaimProcesses(t, "unfinished")
	config, _ := json.Marshal(map[string]any{"endpoint": proxy.URL, "bucket": bucket[1:], "region": "us-east-1", "access_key_id": access, "secret_access_key": secret, "part_bytes": 5 << 20})
	f.serveArgs = []string{"--object-store-config", lifecycleFile(t, f.private, "object-store.json", config)}
	daemon := f.serve("cratectld-killed")
	if code, raw := f.request("POST", "/api/v1/repositories", "create-files", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create", string(raw))
	}
	unfinished := func() int {
		t.Helper()
		code, body := s3curl(t, access, secret, gateway+bucket+"?uploads")
		if code != "200" {
			t.Fatal("list uploads", code, body)
		}
		return strings.Count(body, "<UploadId>")
	}
	if code, body := s3curl(t, access, secret, "--request", "POST", gateway+bucket+"/backup.tar?uploads"); code != "200" || unfinished() != 1 {
		t.Fatal("another program's upload", code, body, unfinished())
	}
	large := bytes.Repeat([]byte("0123456789abcdef"), (12<<20)/16)
	stall.Store(true)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		request, err := http.NewRequest(http.MethodPut, f.url()+"/r/files/large.bin", bytes.NewReader(large))
		if err != nil {
			return
		}
		request.Header.Set("Authorization", "Bearer "+f.admin)
		if response, err := f.client(time.Minute).Do(request); err == nil {
			response.Body.Close()
			t.Error("a publication got an answer from a killed server", response.StatusCode)
		}
	}()
	select {
	case <-reached:
	case <-time.After(time.Minute):
		t.Fatal("the second part was never sent")
	}
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = daemon.Process.Wait()
	<-sent
	stall.Store(false)
	if n := unfinished(); n != 2 {
		t.Fatal("unfinished uploads after the kill", n)
	}
	before := looked.Load()
	f.serve("cratectld-again")
	for deadline := time.Now().Add(30 * time.Second); looked.Load() == before; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the server did not look for unfinished uploads")
		}
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: gateway, Bucket: bucket[1:], Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := remote.AbandonUploads(t.Context(), time.Now().Add(-blob.AbandonAfter)); err != nil || n != 0 || unfinished() != 2 {
		t.Fatal("a young upload was given up", n, err, unfinished())
	}
	if n, err := remote.AbandonUploads(t.Context(), time.Now().Add(time.Hour)); err != nil || n != 1 || unfinished() != 1 {
		t.Fatal("an old upload stayed", n, err, unfinished())
	}
	if code, raw := f.hosted(http.MethodPut, "/r/files/large.bin", large); code != 201 {
		t.Fatal("publish again", code, string(raw))
	}
	if code, body := s3curl(t, access, secret, gateway+bucket+"/"+remote.Key("unfinished", crypt.Digest(large))); code != "200" || body != string(large) {
		t.Fatal("the bucket's copy", code, len(body))
	}
}
