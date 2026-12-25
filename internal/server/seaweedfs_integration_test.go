//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// startSeaweedFS starts stock SeaweedFS 4.59 over a private directory: a master,
// a volume server, a filer and an S3 gateway in one process.
func startSeaweedFS(t *testing.T, data, address, access, secret string) (string, func()) {
	t.Helper()
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(root, ".cache/cratectl-seaweedfs-4.59/weed")
	if _, err := os.Stat(binary); err != nil {
		t.Fatal("stock SeaweedFS 4.59 is required at", binary, err)
	}
	private := t.TempDir()
	identities, err := json.Marshal(map[string]any{"identities": []map[string]any{{"name": "cratectl", "credentials": []map[string]string{{"accessKey": access, "secretKey": secret}},
		"actions": []string{"Admin", "Read", "List", "Tagging", "Write"}}}})
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-logtostderr=true", "server", "-dir=" + data, "-ip=127.0.0.1", "-ip.bind=127.0.0.1", "-filer", "-s3", "-s3.port=" + address[strings.LastIndex(address, ":")+1:],
		"-s3.config=" + lifecycleFile(t, private, "s3.json", identities), "-s3.iam=false", "-master.volumeSizeLimitMB=64", "-master.telemetry=false"}
	taken := []net.Listener{}
	for _, name := range []string{"master.port", "master.port.grpc", "volume.port", "volume.port.grpc", "filer.port", "filer.port.grpc", "s3.port.grpc"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		taken = append(taken, listener)
		args = append(args, "-"+name+"="+strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	}
	for _, listener := range taken {
		listener.Close()
	}
	cmd := exec.Command(binary, args...)
	var logs bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = private, []string{"PATH=/usr/bin:/bin", "HOME=" + private}, &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		cmd.Process.Kill()
		cmd.Wait()
	}
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		connection, err := net.Dial("tcp", address)
		if err != nil {
			continue
		}
		connection.Close()
		if code, _ := s3curl(t, access, secret, "http://"+address+"/"); code == "200" {
			return "http://" + address, stop
		}
	}
	stop()
	t.Fatal("SeaweedFS did not answer", logs.String()[max(0, logs.Len()-4000):])
	return "", nil
}

// onSeaweedFS lets a test's object store be SeaweedFS.
func onSeaweedFS(t *testing.T) {
	t.Helper()
	before := objectStoreServer
	objectStoreServer = "seaweedfs"
	t.Cleanup(func() { objectStoreServer = before })
}

// The journeys over the object store again, with a second and independent
// S3-compatible server.
func TestObjectStoreJourneysOnSeaweedFS(t *testing.T) {
	onSeaweedFS(t)
	for _, journey := range []struct {
		name string
		run  func(*testing.T)
	}{{"publications", TestObjectStoreHoldsEveryPublication}, {"encryption", TestObjectStoreEncryptsBucketCopies}, {"versions-and-locks", TestObjectStoreVersionsAndLocksObjects},
		{"tiers", TestObjectStoreTiersLocalCopies}, {"archived-repositories", TestObjectStoreTiersArchivedRepositories}, {"scheduled-tiers", TestTierScheduleMovesLocalCopiesThroughTheWorker},
		{"audit-and-repair", TestObjectStoreAuditsAndRepairsBucketCopies}, {"integrity-sweep", TestObjectStoreIntegritySweepReadsTieredObjects}, {"collection", TestGCSafetyHonoursReleasesAndReclaimsBucketCopies},
		{"unfinished-uploads", TestAKilledServersUploadsLeaveTheBucket}} {
		t.Run(journey.name, journey.run)
	}
}

// The bucket keeps every copy, small or uploaded in parts, in the storage class
// that the installation names, and a new choice holds for what comes later. A
// file whose local copy moved out is read back from its class.
func TestObjectStoreKeepsTheChosenStorageClass(t *testing.T) {
	onSeaweedFS(t)
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	const bucket = "/cratectl-classes"
	endpoint, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+bucket); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	s, _, token, admin := schemaServer(t)
	mavenRepositories(t, s, admin, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	var remote *blob.S3
	choose := func(class string) {
		t.Helper()
		var err error
		if remote, err = blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: bucket[1:], Region: "us-east-1", AccessKey: access, SecretKey: secret, PartBytes: 5 << 20, StorageClass: class}, nil); err != nil {
			t.Fatal(err)
		}
		blobs, err := blob.New(t.TempDir(), 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		blobs.SetRemote(remote, nil)
		s.Blobs = blobs
	}
	class := func(body string) string {
		t.Helper()
		code, head := s3curl(t, access, secret, "--head", endpoint+bucket+"/"+remote.Key(admin.Tenant, crypt.Digest([]byte(body))))
		if code != "200" {
			t.Fatal("the bucket copy", code, head)
		}
		for line := range strings.Lines(head) {
			if name, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && strings.EqualFold(name, "x-amz-storage-class") {
				return strings.TrimSpace(value)
			}
		}
		return "STANDARD"
	}
	small, large := "seldom read\n", strings.Repeat("0123456789abcdef", (11<<20)/16)
	choose("STANDARD_IA")
	for path, body := range map[string]string{"small.txt": small, "large.bin": large} {
		mavenPut(t, s, token, "files", path, body)
		if got := class(body); got != "STANDARD_IA" {
			t.Error(path, "is in", got)
		}
	}
	choose("GLACIER_IR")
	const later = "stored after the change\n"
	mavenPut(t, s, token, "files", "later.txt", later)
	if got := class(later); got != "GLACIER_IR" {
		t.Error("a later file is in", got)
	}
	if got := class(small); got != "STANDARD_IA" {
		t.Error("an earlier file moved to", got)
	}
	// The new object folder is empty, so these come out of the bucket.
	for path, body := range map[string]string{"small.txt": small, "large.bin": large} {
		if w := mavenHTTP(t, s, token, "GET", "/r/files/"+path, ""); w.Code != 200 || w.Body.String() != body {
			t.Error("read back", path, w.Code, w.Body.Len())
		}
	}
	choose("")
	const plain = "the bucket's own class\n"
	mavenPut(t, s, token, "files", "plain.txt", plain)
	if got := class(plain); got != "STANDARD" {
		t.Error("without a choice a file is in", got)
	}
}
