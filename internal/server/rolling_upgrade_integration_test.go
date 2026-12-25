//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// rollingPriorRelease is the last accepted release with the database schema of this
// one. A release with another schema needs the maintenance that the guide describes.
const rollingPriorRelease = "2b52270497e750a4573a634db4220bf4ac74e12d"

// Two servers and a worker of the prior release share a database and a bucket, and
// each server has its own disk. While clients publish and read without a pause, one
// after the other is replaced by this release, one goes back and is replaced again.
// A client that finds a server stopped asks the other one, as a load balancer does.
// No request fails on both. Everything that was acknowledged is there on both servers,
// journaled once, and a change that is repeated at the other release is made once.
func TestClusterNodesAreUpgradedOneAtATime(t *testing.T) {
	const access, tenant = "cratectl-rolling-access", "rolling"
	secret, err := crypt.RandomHex(20)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs("../..")
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	f := newReclaimProcesses(t, tenant)
	candidate, prior := f.daemon, filepath.Join(f.private, "prior-cratectld")
	compiler := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(compiler); err != nil {
		if compiler, err = exec.LookPath("go"); err != nil {
			t.Fatal("the go command is required", err)
		}
	}
	build := exec.Command(compiler, "build", "-trimpath", "-o", prior, "./cmd/cratectld")
	build.Dir, build.Env = releaseSource(t, git, root, t.TempDir(), rollingPriorRelease), append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("build the prior release", err, string(out))
	}
	gateway, stopGateway := objectStoreGateway(t, access, secret)
	defer stopGateway()
	if code, body := s3curl(t, access, secret, "--request", "PUT", gateway+"/cratectl-rolling"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	raw, _ := json.Marshal(map[string]any{"endpoint": gateway, "bucket": "cratectl-rolling", "region": "us-east-1", "access_key_id": access, "secret_access_key": secret})
	bucket := lifecycleFile(t, f.private, "object-store.json", raw)

	type node struct {
		name, address, url string
		process            *exec.Cmd
	}
	starts := 0
	start := func(n *node, program string) {
		t.Helper()
		f.daemon = program
		starts++
		label := fmt.Sprintf("cratectld-%s-%d", n.name, starts)
		n.process = f.process(label, "serve", "--dev-loopback-http", "--listen", n.address, "--public-url", n.url, "--objects", filepath.Join(f.private, "disk-"+n.name),
			"--pagination-key-file", filepath.Join(f.private, "pagination.key"), "--object-store-config", bucket)
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if response, err := f.client(time.Second).Get(n.url + "/health/ready"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("a server did not become ready: ", label, f.said(label))
			}
		}
	}
	// A server that is asked to stop finishes what it has begun.
	finish := func(cmd *exec.Cmd) {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Error("a server that was asked to stop ended with", err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	other := listener.Addr().String()
	listener.Close()
	nodes := []*node{{name: "a", address: "127.0.0.1:38443", url: reclaimPublicURL}, {name: "b", address: other, url: "http://" + other}}
	for _, n := range nodes {
		start(n, prior)
	}
	f.workerArgs = []string{"--object-store-config", bucket, "--event-concurrency", "2", "--integrity-concurrency", "2"}
	f.daemon = prior
	worker := f.worker()
	if code, raw := f.request("POST", "/api/v1/repositories", "create-files", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create", string(raw))
	}

	// ask sends one request to a server, and to the other one when the first cannot
	// answer it. The bytes of a repeated publication are the same.
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8}}
	var moved atomic.Int64
	ask := func(first int, method, path, body string) (int, string) {
		code, text := 0, ""
		for attempt := range 40 {
			r, err := http.NewRequest(method, nodes[(first+attempt)%2].url+path, strings.NewReader(body))
			if err != nil {
				return 0, err.Error()
			}
			r.Header.Set("Authorization", "Bearer "+f.admin)
			response, err := client.Do(r)
			if err == nil {
				var data []byte
				if data, err = io.ReadAll(response.Body); err == nil {
					code, text = response.StatusCode, string(data)
				}
				response.Body.Close()
			}
			if err == nil && code != 502 && code != 503 {
				return code, text
			}
			if err != nil {
				code, text = 0, err.Error()
			}
			moved.Add(1)
			// Both servers can be full for a moment. One that is stopped is not asked twice in a row.
			if attempt%2 == 1 {
				time.Sleep(50 * time.Millisecond)
			}
		}
		return code, text
	}
	var lock sync.Mutex
	stored := []string{}
	contents := func(path string) string { return strings.Repeat("contents of "+path+"\n", 400) }
	stop := make(chan struct{})
	var clients sync.WaitGroup
	for c := range 6 {
		clients.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				path := fmt.Sprintf("%d/%d.txt", c, n)
				if code, text := ask(c+n, "PUT", "/r/files/"+path, contents(path)); code != 201 {
					t.Error("publication", path, code, text)
					return
				}
				lock.Lock()
				stored = append(stored, path)
				path = stored[(n*7+c)%len(stored)]
				lock.Unlock()
				if code, text := ask(c+n+1, "GET", "/r/files/"+path, ""); code != 200 || text != contents(path) {
					t.Error("download", path, code, len(text))
					return
				}
			}
		})
	}
	defer func() { clients.Wait() }()
	stopClients := sync.OnceFunc(func() { close(stop) })
	defer stopClients()
	acknowledged := func() int { lock.Lock(); defer lock.Unlock(); return len(stored) }
	// progress waits until the clients have got further with the servers as they are.
	progress := func(why string) {
		t.Helper()
		from := acknowledged()
		for deadline := time.Now().Add(time.Minute); acknowledged() < from+60; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) || t.Failed() {
				t.Fatal(why, "the clients did not get further than", acknowledged(), "from", from)
			}
		}
	}
	// A change goes to one release, and the same request again to the other.
	create := func(first, again int, name string) {
		t.Helper()
		answers := []string{}
		for _, n := range []int{first, again} {
			r, _ := http.NewRequest("POST", nodes[n].url+"/api/v1/repositories", strings.NewReader(`{"name":"`+name+`","format":"generic"}`))
			r.Header.Set("Authorization", "Bearer "+f.admin)
			r.Header.Set("Idempotency-Key", "create-"+name)
			response, err := client.Do(r)
			if err != nil {
				t.Fatal("create", name, err)
			}
			data, _ := io.ReadAll(response.Body)
			response.Body.Close()
			answers = append(answers, fmt.Sprint(response.StatusCode, string(data)))
		}
		if answers[0] != answers[1] || !strings.HasPrefix(answers[0], "201") {
			t.Fatal("a change and its repetition", name, answers)
		}
	}
	progress("the prior release")
	finish(nodes[0].process)
	start(nodes[0], candidate)
	progress("one server upgraded")
	create(0, 1, "new-then-prior")
	create(1, 0, "prior-then-new")
	finish(nodes[1].process)
	start(nodes[1], candidate)
	progress("both servers upgraded, with the prior worker")
	finish(worker)
	f.daemon = candidate
	worker = f.worker()
	progress("everything upgraded")
	finish(nodes[0].process)
	start(nodes[0], prior)
	progress("one server gone back")
	finish(nodes[0].process)
	start(nodes[0], candidate)
	progress("everything upgraded again")
	stopClients()
	clients.Wait()
	if t.Failed() {
		return
	}
	t.Log("published", len(stored), "files;", moved.Load(), "requests moved to the other server")
	for n, path := range stored {
		if n%5 != 0 && n < len(stored)-50 {
			continue
		}
		for _, node := range nodes {
			response, err := http.NewRequest("GET", node.url+"/r/files/"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			response.Header.Set("Authorization", "Bearer "+f.admin)
			answer, err := client.Do(response)
			if err != nil {
				t.Fatal(node.name, path, err)
			}
			data, err := io.ReadAll(answer.Body)
			answer.Body.Close()
			if err != nil || answer.StatusCode != 200 || string(data) != contents(path) {
				t.Fatal("an acknowledged file at", node.name, path, answer.StatusCode, err)
			}
		}
	}

	f.eventsSettled(tenant)
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	rows, err := owner.Query(t.Context(), `SELECT sequence,payload,previous_hash,hash FROM cratectl.events WHERE tenant=$1 ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	previous, expected, published, created := "", int64(1), map[string]int{}, 0
	for rows.Next() {
		var sequence int64
		var payload, before, hash string
		if err := rows.Scan(&sequence, &payload, &before, &hash); err != nil {
			t.Fatal(err)
		}
		if sequence != expected || before != previous || hash != crypt.Digest([]byte(previous+"\n"+payload)) {
			t.Fatal("the journal is broken at", sequence, "expected", expected)
		}
		previous, expected = hash, expected+1
		var record struct {
			Kind string
			Data json.RawMessage
		}
		if err := json.Unmarshal([]byte(payload), &record); err != nil {
			t.Fatal(err)
		}
		switch record.Kind {
		case "artifact.published":
			var data []struct{ Path string }
			if err := json.Unmarshal(record.Data, &data); err != nil || len(data) != 1 {
				t.Fatal("publication record", err, payload)
			}
			published[data[0].Path]++
		case "repository.created":
			created++
		}
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	for _, path := range stored {
		if published[path] == 0 {
			t.Fatal("an acknowledged publication is not journaled", path)
		}
	}
	if len(published) != len(stored) || created != 3 {
		t.Fatal("journaled publications", len(published), "of", len(stored), "and repositories", created, "of 3")
	}
	var failed int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.jobs WHERE tenant=$1 AND state IN ('failed','cancelled')`, tenant).Scan(&failed); err != nil || failed != 0 {
		t.Fatal("jobs that failed", failed, err)
	}
}
