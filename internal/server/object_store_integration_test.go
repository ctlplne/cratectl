//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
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
	blobs.SetRemote(remote)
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
