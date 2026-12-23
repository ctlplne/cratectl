//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testdb"
)

// clusterNode is one cratectld serve process of the cluster.
type clusterNode struct {
	label, url, objects string
	cmd                 *exec.Cmd
	log                 *os.File
}

// The named topology (ADR 0146): two cratectld serve nodes on one host,
// each with its own local object directory, sharing one forced-RLS
// PostgreSQL database, one S3 bucket (stock Versity Gateway) and one
// pagination secret. Stock curl is the client.
//
// Content published through one node is served by the other, which
// restores it from the bucket; a listing cursor from one node continues
// on the other. Killing a node loses no acknowledged publication (RPO 0)
// and the other node keeps serving and accepting writes; the killed node
// restarts and serves the other's writes. With the bucket unreachable,
// publication fails closed on every node while locally held content stays
// served and unheld content is refused, and both recover when it returns,
// without restart.
//
// Conflicting publications of one path through both nodes at the same moment
// leave one winner, and an upload cut off by a node's death leaves nothing.
func TestClusterNodesShareStateFailOverAndRecover(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectld; integration never silently skips")
	}
	root, _ := filepath.Abs("../..")
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	daemon := filepath.Join(binaries, "cratectld")
	gateway := filepath.Join(root, ".cache/cratectl-versitygw-1.12.0/versitygw")
	for _, binary := range []string{daemon, gateway} {
		if _, err := os.Stat(binary); err != nil {
			t.Fatal("required binary missing", binary, err)
		}
	}
	ctx := context.Background()
	database := testdb.New(t)
	if err := store.Migrate(ctx, database.OwnerDSN); err != nil {
		t.Fatal(err)
	}
	const tenant = "cluster"
	admin, _ := crypt.Token()
	if err := store.Provision(ctx, database.OwnerDSN, tenant, "operator", "admin", admin, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()

	// The shared bucket, on a fixed data directory and port so it can be
	// stopped and started again.
	const access, secret = "cratectl-cluster-access", "cratectl-cluster-secret-key-0123456789"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s3Address := listener.Addr().String()
	listener.Close()
	s3Data := filepath.Join(private, "bucket-data")
	os.MkdirAll(s3Data, 0700)
	var bucket *exec.Cmd
	startBucket := func() {
		t.Helper()
		bucket = exec.Command(gateway, "--access", access, "--secret", secret, "--port", s3Address, "posix", s3Data)
		if err := bucket.Start(); err != nil {
			t.Fatal(err)
		}
		for attempt := 0; attempt < 100; attempt++ {
			if c, err := net.Dial("tcp", s3Address); err == nil {
				c.Close()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("versitygw did not listen")
	}
	stopBucket := func() { bucket.Process.Kill(); bucket.Wait() }
	startBucket()
	defer func() { stopBucket() }()
	if code, body := s3curl(t, access, secret, "--request", "PUT", "http://"+s3Address+"/cratectl-cluster"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	storeConfig := filepath.Join(private, "object-store.json")
	raw, _ := json.Marshal(map[string]any{"endpoint": "http://" + s3Address, "bucket": "cratectl-cluster", "region": "us-east-1", "prefix": "cluster/", "access_key_id": access, "secret_access_key": secret})
	os.WriteFile(storeConfig, raw, 0600)

	start := func(n *clusterNode) time.Duration {
		t.Helper()
		listen := strings.TrimPrefix(n.url, "http://")
		log, err := os.OpenFile(filepath.Join(private, n.label+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		n.log = log
		n.cmd = exec.Command(daemon, "serve", "--dev-loopback-http", "--listen", listen, "--public-url", n.url, "--objects", n.objects,
			"--pagination-key-file", filepath.Join(private, "pagination.key"), "--object-store-config", storeConfig,
			"--allow-private-upstreams", "127.0.0.1/32", "--proxy-lease", "2s")
		n.cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_DSN=" + database.RuntimeDSN}
		n.cmd.Dir, n.cmd.Stdout, n.cmd.Stderr = private, log, log
		began := time.Now()
		if err := n.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			if response, err := probe.Get(n.url + "/health/ready"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return time.Since(began)
				}
			}
		}
		logs, _ := os.ReadFile(filepath.Join(private, n.label+".log"))
		t.Fatal("node did not become ready", n.label, string(logs))
		return 0
	}
	kill := func(n *clusterNode) {
		n.cmd.Process.Signal(syscall.SIGKILL)
		n.cmd.Wait()
		n.log.Close()
	}
	listener, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	other := listener.Addr().String()
	listener.Close()
	a := &clusterNode{label: "node-a", url: "http://127.0.0.1:38443", objects: filepath.Join(private, "objects-a")}
	b := &clusterNode{label: "node-b", url: "http://" + other, objects: filepath.Join(private, "objects-b")}
	start(a)
	start(b)
	defer func() { kill(a); kill(b) }()

	header := filepath.Join(private, "admin.header")
	os.WriteFile(header, []byte("Authorization: Bearer "+admin+"\n"), 0600)
	calls := 0
	call := func(n *clusterNode, method, path string, body []byte) (int, []byte) {
		t.Helper()
		calls++
		args := []string{"--silent", "--noproxy", "*", "--max-time", "20", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "body-"+strconv.Itoa(calls))
			os.WriteFile(file, body, 0600)
			if strings.HasPrefix(path, "/r/") {
				args = append(args, "--upload-file", file)
			} else {
				args = append(args, "--header", "Content-Type: application/json", "--header", "Idempotency-Key: cluster-"+strconv.Itoa(calls), "--data-binary", "@"+file)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, n.url+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		cmd.Run()
		text := out.Bytes()
		i := bytes.LastIndexByte(text, '\n')
		if i < 0 {
			return 0, text
		}
		code, _ := strconv.Atoi(string(text[i+1:]))
		return code, text[:i]
	}
	repository, _ := json.Marshal(store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	if code, body := call(a, "POST", "/api/v1/repositories", repository); code != 201 {
		t.Fatal("create repository", code, string(body))
	}
	payload := func(n int) []byte {
		b := make([]byte, 64<<10+n)
		rand.New(rand.NewSource(time.Now().UnixNano() + int64(n))).Read(b)
		return b
	}
	published := map[string][]byte{}
	publish := func(n *clusterNode, path string, body []byte) int {
		code, _ := call(n, "PUT", "/r/files/"+path, body)
		if code == 201 {
			published[path] = body
		}
		return code
	}
	// Content published through node A is served by node B from the bucket.
	for i := 0; i < 3; i++ {
		if code := publish(a, "a/file-"+strconv.Itoa(i)+".bin", payload(i)); code != 201 {
			t.Fatal("publish on A", code)
		}
	}
	if code, body := call(b, "GET", "/r/files/a/file-0.bin", nil); code != 200 || !bytes.Equal(body, published["a/file-0.bin"]) {
		t.Fatal("node B did not serve node A's publication", code)
	}
	// A listing cursor from one node continues on the other.
	code, body := call(a, "GET", "/api/v1/repositories/files/artifacts?limit=1", nil)
	var page struct {
		Items []struct {
			Path string `json:"path"`
		} `json:"items"`
		Next string `json:"next"`
	}
	if code != 200 || json.Unmarshal(body, &page) != nil || page.Next == "" {
		t.Fatal("first page on A", code, string(body))
	}
	first := page.Items[0].Path
	if code, body = call(b, "GET", "/api/v1/repositories/files/artifacts?limit=1&cursor="+url.QueryEscape(page.Next), nil); code != 200 || json.Unmarshal(body, &page) != nil || len(page.Items) != 1 || page.Items[0].Path == first {
		t.Fatal("cursor continued on B", code, string(body))
	}

	// Different bytes for one new path reach both nodes at the same moment.
	// One publication wins and both nodes serve its bytes. The same bytes
	// from both sides are no conflict.
	put := func(n *clusterNode, path string, body io.Reader, size int) (int, error) {
		request, err := http.NewRequest("PUT", n.url+"/r/files/"+path, body)
		if err != nil {
			return 0, err
		}
		request.ContentLength = int64(size)
		request.Header.Set("Authorization", "Bearer "+admin)
		client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		response, err := client.Do(request)
		if err != nil {
			return 0, err
		}
		response.Body.Close()
		return response.StatusCode, nil
	}
	nodes := []*clusterNode{a, b}
	wins := map[string]int{}
	for round := range 20 {
		same := round%5 == 4
		path := fmt.Sprintf("race/file-%d.bin", round)
		bodies := [][]byte{payload(100 + round), payload(200 + round)}
		if same {
			bodies[1] = bodies[0]
		}
		var codes [2]int
		var failures [2]error
		var both sync.WaitGroup
		begin := make(chan struct{})
		for i := range nodes {
			both.Go(func() {
				<-begin
				codes[i], failures[i] = put(nodes[i], path, bytes.NewReader(bodies[i]), len(bodies[i]))
			})
		}
		close(begin)
		both.Wait()
		winner := 0
		if codes[0] != 201 {
			winner = 1
		}
		if failures[0] != nil || failures[1] != nil || codes[winner] != 201 || !same && codes[1-winner] != 409 || same && codes[1-winner] >= 300 {
			t.Fatal("simultaneous publication", round, same, codes, failures)
		}
		if !same {
			wins[nodes[winner].label]++
		}
		published[path] = bodies[winner]
		for _, n := range nodes {
			if code, body := call(n, "GET", "/r/files/"+path, nil); code != 200 || !bytes.Equal(body, published[path]) {
				t.Fatal("the nodes disagree about a contested path", round, n.label, code)
			}
		}
	}
	t.Log("contested paths won by node:", wins)

	// Node A dies while it receives an upload. The path stays free, B
	// publishes other bytes there, and A serves those once it is back.
	reader, writer := io.Pipe()
	interrupted := make(chan error, 1)
	go func() {
		_, err := put(a, "interrupted.bin", reader, 1<<20)
		interrupted <- err
	}()
	if _, err := writer.Write(make([]byte, 512<<10)); err != nil {
		t.Fatal(err)
	}
	kill(a)
	writer.CloseWithError(errors.New("the sender stopped"))
	if err := <-interrupted; err == nil {
		t.Fatal("a killed node answered an unfinished upload")
	}
	if code, _ := call(b, "GET", "/r/files/interrupted.bin", nil); code != 404 {
		t.Fatal("an unfinished upload became visible", code)
	}
	if code := publish(b, "interrupted.bin", payload(300)); code != 201 {
		t.Fatal("an unfinished upload kept its path", code)
	}
	start(a)
	if code, body := call(a, "GET", "/r/files/interrupted.bin", nil); code != 200 || !bytes.Equal(body, published["interrupted.bin"]) {
		t.Fatal("restarted A disagrees about the interrupted path", code)
	}

	// Node failure: kill A; nothing acknowledged is lost and B carries on.
	kill(a)
	failedAt := time.Now()
	served := time.Duration(0)
	for path, want := range published {
		code, body := call(b, "GET", "/r/files/"+path, nil)
		if code != 200 || !bytes.Equal(body, want) {
			t.Fatal("an acknowledged publication was lost when A failed", path, code)
		}
		if served == 0 {
			served = time.Since(failedAt)
		}
	}
	if code := publish(b, "b/after-failure.bin", payload(7)); code != 201 {
		t.Fatal("B refused a publication after A failed", code)
	}
	recovered := start(a)
	if code, body := call(a, "GET", "/r/files/b/after-failure.bin", nil); code != 200 || !bytes.Equal(body, published["b/after-failure.bin"]) {
		t.Fatal("restarted A did not serve B's publication", code)
	}

	// Storage partition: with the bucket unreachable, publication fails
	// closed on both nodes; content a node holds locally stays served and
	// content it does not hold is refused, not served unverified.
	if code := publish(a, "a/fresh.bin", payload(13)); code != 201 {
		t.Fatal("publish before the partition", code)
	}
	stopBucket()
	partitioned := time.Now()
	for _, n := range []*clusterNode{a, b} {
		if code := publish(n, "partition/"+n.label+".bin", payload(9)); code == 201 {
			t.Fatal("a node acknowledged a publication the bucket could not hold", n.label)
		}
	}
	if code, body := call(a, "GET", "/r/files/a/file-1.bin", nil); code != 200 || !bytes.Equal(body, published["a/file-1.bin"]) {
		t.Fatal("A stopped serving content it holds during the partition", code)
	}
	if code, _ := call(b, "GET", "/r/files/a/fresh.bin", nil); code == 200 {
		t.Fatal("B served content it could neither hold nor restore during the partition")
	}
	startBucket()
	healed := time.Now()
	var healedAfter time.Duration
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if code := publish(b, "partition/healed.bin", payload(11)); code == 201 {
			healedAfter = time.Since(healed)
			break
		}
	}
	if healedAfter == 0 {
		t.Fatal("publication did not recover after the bucket returned")
	}
	if code, body := call(b, "GET", "/r/files/a/fresh.bin", nil); code != 200 || !bytes.Equal(body, published["a/fresh.bin"]) {
		t.Fatal("B did not restore content after the partition healed", code)
	}
	for path, want := range published {
		if code, body := call(a, "GET", "/r/files/"+path, nil); code != 200 || !bytes.Equal(body, want) {
			t.Fatal("A lost an acknowledged publication", path, code)
		}
	}
	measurements, _ := json.Marshal(map[string]any{"acknowledged_publications": len(published), "lost_after_node_failure": 0,
		"surviving_node_first_read_ms": served.Milliseconds(), "failed_node_restart_ms": recovered.Milliseconds(),
		"partition_duration_ms": healed.Sub(partitioned).Milliseconds(), "publication_recovery_after_heal_ms": healedAfter.Milliseconds()})
	t.Log("cluster measurements:", string(measurements))
}
