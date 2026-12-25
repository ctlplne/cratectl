//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// link is the network between one node and one of its dependencies. It can be
// cut, so that connections are refused and open ones reset. It can fall silent,
// so that they stay open and nothing arrives. And it can lose the answer to one
// change that the database has committed.
type link struct {
	target   string
	listener net.Listener
	postgres bool

	mu     sync.Mutex
	change *sync.Cond
	state  string
	open   map[net.Conn]bool
	lose   bool
	lost   int
}

const (
	linkCut    = "cut"
	linkSilent = "silent"
)

func newLink(t *testing.T, target string, postgres bool) *link {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &link{target: target, listener: listener, postgres: postgres, open: map[net.Conn]bool{}}
	l.change = sync.NewCond(&l.mu)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go l.carry(client)
		}
	}()
	t.Cleanup(func() { listener.Close(); l.set(linkCut) })
	return l
}

func (l *link) address() string { return l.listener.Addr().String() }

func (l *link) set(state string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.state = state
	if state == linkCut {
		for c := range l.open {
			c.Close()
		}
	}
	l.change.Broadcast()
}

// passes waits while the link is silent. It is false once the link is cut.
func (l *link) passes() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.state == linkSilent {
		l.change.Wait()
	}
	return l.state != linkCut
}

// loseNextAnswer makes the link lose the answer to the next change of the
// journal, once the database has committed it.
func (l *link) loseNextAnswer() {
	l.mu.Lock()
	l.lose = true
	l.mu.Unlock()
}

func (l *link) takeLoss() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	taken := l.lose
	if l.lose = false; taken {
		l.lost++
	}
	return taken
}

func (l *link) carry(client net.Conn) {
	defer client.Close()
	if !l.passes() {
		return
	}
	server, err := net.Dial("tcp", l.target)
	if err != nil {
		return
	}
	defer server.Close()
	l.mu.Lock()
	l.open[client], l.open[server] = true, true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.open, client)
		delete(l.open, server)
		l.mu.Unlock()
	}()
	var answered sync.WaitGroup
	losing := make(chan struct{})
	answered.Go(func() {
		defer client.Close()
		buffer := make([]byte, 32<<10)
		for {
			n, err := server.Read(buffer)
			select {
			case <-losing:
				return
			default:
			}
			if n > 0 && (!l.passes() || writeAll(client, buffer[:n]) != nil) || err != nil {
				return
			}
		}
	})
	if l.postgres {
		l.carryStatements(client, server, losing)
	} else {
		buffer := make([]byte, 32<<10)
		for {
			n, err := client.Read(buffer)
			if n > 0 && (!l.passes() || writeAll(server, buffer[:n]) != nil) || err != nil {
				break
			}
		}
	}
	select {
	case <-losing:
	default:
		server.Close()
	}
	answered.Wait()
}

func writeAll(w io.Writer, data []byte) error {
	_, err := w.Write(data)
	return err
}

// carryStatements passes on PostgreSQL messages one by one and closes losing
// when it sends the commit of a journal entry whose answer is to be lost.
func (l *link) carryStatements(client, server net.Conn, losing chan struct{}) {
	in := bufio.NewReader(client)
	statements := map[string]bool{}
	journal, start := false, 1
	for {
		// The first message of a connection has no type.
		head := make([]byte, 5)
		if _, err := io.ReadFull(in, head[start:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint32(head[1:])) - 4
		if size < 0 || size > 64<<20 {
			return
		}
		message := append(head[start:], make([]byte, size)...)
		body := message[len(message)-size:]
		if _, err := io.ReadFull(in, body); err != nil {
			return
		}
		if !l.passes() {
			return
		}
		if start == 0 {
			first, rest, _ := bytes.Cut(body, []byte{0})
			second, _, _ := bytes.Cut(rest, []byte{0})
			switch head[0] {
			case 'P':
				statements[string(first)] = bytes.Contains(second, []byte("INSERT INTO cratectl.events"))
			case 'B':
				journal = journal || statements[string(second)]
			case 'Q':
				if journal && string(first) == "commit" && l.takeLoss() {
					close(losing)
					_ = writeAll(server, message)
					return
				}
				journal = false
			}
		}
		start = 0
		if writeAll(server, message) != nil {
			return
		}
	}
}

// follower starts a second server that follows c, from a base backup of it.
func (c *ownCluster) follower(name string) *ownCluster {
	c.t.Helper()
	s := &ownCluster{t: c.t, bin: c.bin, private: c.t.TempDir(), owner: c.owner, passwords: c.passwords, port: freePort(c.t), name: name}
	s.data = filepath.Join(s.private, "data")
	s.settle(c.settings)
	c.run("pg_basebackup", "--host=127.0.0.1", "--port="+strconv.Itoa(c.port), "--username=cratectl_owner", "--no-password", "--pgdata="+s.data, "--wal-method=stream", "--checkpoint=fast")
	s.follow(c)
	c.t.Cleanup(func() { s.stop("immediate") })
	return s
}

// follow starts a stopped server as a standby of another one.
func (c *ownCluster) follow(primary *ownCluster) {
	c.t.Helper()
	c.configure(c.configuration + fmt.Sprintf("primary_conninfo = 'host=127.0.0.1 port=%d user=cratectl_owner passfile=''%s'' application_name=%s'\n", primary.port, c.passwords, c.name))
	lifecycleFile(c.t, c.data, "standby.signal", nil)
	c.start()
}

// confirmedBy makes every commit of c wait until a follower has it.
func (c *ownCluster) confirmedBy(follower *ownCluster) {
	c.t.Helper()
	c.exec("ALTER SYSTEM SET synchronous_standby_names = '" + follower.name + "'")
	c.exec("SELECT pg_reload_conf()")
	for deadline := time.Now().Add(time.Minute); c.exec("SELECT coalesce(max(sync_state),'') FROM pg_stat_replication WHERE application_name='"+follower.name+"'") != "sync"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			c.t.Fatal("the follower does not confirm", follower.name)
		}
	}
}

// Two nodes and a worker, each with its own network to a database and its
// standby and to the bucket. The networks fail one at a time, first by refusing
// connections and then by falling silent: the node behind one says that it is
// not ready, answers within a bounded time and accepts nothing, the other node
// goes on, and both agree afterwards without a restart. An administrator repeats
// a change whose answer was lost after the commit, and it happened once. Then the
// machine of the database dies while clients publish and a sweep runs. Its
// standby takes over, and everything that was acknowledged is there. The dead
// machine comes back as a standby and takes over again when the other one dies.
func TestClusterOutlivesPartitionsAndDatabaseFailovers(t *testing.T) {
	one := newOwnCluster(t, "wal_level = replica\nmax_wal_senders = 6\nwal_log_hints = on\nwal_keep_size = 256MB\n")
	one.name = "one"
	const tenant = "failover"
	f := newReclaimProcesses(t, tenant)
	two := one.follower("two")
	const access, secret = "cratectl-failover-access", "cratectl-failover-secret-0123456789"
	bucket, stopBucket := objectStoreGateway(t, access, secret)
	defer stopBucket()
	if code, body := s3curl(t, access, secret, "--request", "PUT", bucket+"/cratectl-failover"); code != "200" {
		t.Fatal("create the bucket", code, body)
	}
	runtime, err := url.Parse(f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	// member is a node or a worker with links of its own.
	type member struct {
		*reclaimProcesses
		databases []*link
		storage   *link
	}
	join := func(label string) member {
		t.Helper()
		m := member{databases: []*link{newLink(t, "127.0.0.1:"+strconv.Itoa(one.port), true), newLink(t, "127.0.0.1:"+strconv.Itoa(two.port), true)},
			storage: newLink(t, strings.TrimPrefix(bucket, "http://"), false)}
		own := *f
		dsn := *runtime
		dsn.Host = m.databases[0].address() + "," + m.databases[1].address()
		dsn.RawQuery = "sslmode=disable&target_session_attrs=read-write"
		own.environment = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private, "CRATECTL_DSN=" + dsn.String()}
		own.objects = filepath.Join(f.private, label+"-objects")
		raw, err := json.Marshal(map[string]any{"endpoint": "http://" + m.storage.address(), "bucket": "cratectl-failover", "region": "us-east-1", "prefix": "failover/", "access_key_id": access, "secret_access_key": secret})
		if err != nil {
			t.Fatal(err)
		}
		own.serveArgs = []string{"--object-store-config", lifecycleFile(t, f.private, label+"-store.json", raw)}
		own.workerArgs = own.serveArgs
		m.reclaimProcesses = &own
		return m
	}
	a, b := join("a"), join("b")
	_, a.public = a.serveBeside("node-a")
	_, b.public = b.serveBeside("node-b")
	w := join("worker")
	var worker *exec.Cmd
	worker = w.worker()

	if code, out := a.request("POST", "/api/v1/repositories", "failover-files", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create the repository", string(out))
	}
	published := []string{}
	// put publishes one file and says how long the answer took.
	put := func(m member, name string) (int, time.Duration, string) {
		t.Helper()
		began := time.Now()
		r, err := http.NewRequest(http.MethodPut, m.url()+"/r/files/"+name, strings.NewReader(recoveryText(name)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+m.admin)
		response, err := m.client(90 * time.Second).Do(r)
		if err != nil {
			return 0, time.Since(began), err.Error()
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
		if response.StatusCode == 201 {
			published = append(published, name)
		}
		return response.StatusCode, time.Since(began), string(body)
	}
	ready := func(m member) int {
		response, err := m.client(5 * time.Second).Get(m.url() + "/health/ready")
		if err != nil {
			return 0
		}
		response.Body.Close()
		return response.StatusCode
	}
	recovers := func(m member, name string) time.Duration {
		t.Helper()
		began := time.Now()
		for time.Since(began) < time.Minute {
			if code, _, _ := put(m, name); code == 201 && ready(m) == 200 {
				return time.Since(began)
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the node did not recover", name)
		return 0
	}
	measured := map[string]any{}
	for _, m := range []member{a, b} {
		if code, _, body := put(m, "before/"+strconv.Itoa(len(published))+".txt"); code != 201 {
			t.Fatal("publish before any failure", code, body)
		}
	}

	// One node loses the database, then its storage.
	const bound = 45 * time.Second
	for _, state := range []string{linkCut, linkSilent} {
		name := "database-" + state
		var busy sync.WaitGroup
		for n := range 6 { // Several connections are open and idle by now.
			busy.Go(func() { a.hosted("GET", "/r/files/before/"+strconv.Itoa(n%2)+".txt", nil) })
		}
		busy.Wait()
		for _, l := range a.databases {
			l.set(state)
		}
		if code := ready(a); code == 200 {
			t.Error("a node without its database says that it is ready", state)
		}
		code, took, body := put(a, name+"/lost.txt")
		t.Log("a node without its database answered", state, code, took.Round(time.Millisecond), body)
		if code != 503 || took > bound {
			t.Error("a publication without the database", state, code, took, body)
		}
		if code, _, body := put(b, name+"/other.txt"); code != 201 || ready(b) != 200 {
			t.Fatal("the other node stopped", state, code, body)
		}
		for _, l := range a.databases {
			l.set("")
		}
		measured["database "+state+" recovered ms"] = recovers(a, name+"/healed.txt").Milliseconds()
		if code, _ := a.hosted("GET", "/r/files/"+name+"/other.txt", nil); code != 200 {
			t.Fatal("the healed node disagrees", state, code)
		}

		a.storage.set(state)
		code, took, body = put(a, "storage-"+state+"/lost.txt")
		t.Log("a node without its bucket answered", state, code, took.Round(time.Millisecond), body)
		if code != 503 || took > bound {
			t.Error("a publication without the bucket", state, code, took, body)
		}
		if code, body := a.hosted("GET", "/r/files/before/0.txt", nil); code != 200 || string(body) != recoveryText("before/0.txt") {
			t.Fatal("a file that the node holds", state, code)
		}
		if code, _, body := put(b, "storage-"+state+"/other.txt"); code != 201 {
			t.Fatal("the other node stopped", state, code, body)
		}
		a.storage.set("")
		measured["storage "+state+" recovered ms"] = recovers(a, "storage-"+state+"/healed.txt").Milliseconds()
	}

	// The answer to a committed change is lost.
	created := store.Repository{Name: "answered-once", Format: "generic", Mode: "hosted", Access: "tenant"}
	events := func() string {
		return one.on(f.database.OwnerDSN, "SELECT count(*) FROM cratectl.events WHERE payload LIKE '%answered-once%'")
	}
	for _, l := range a.databases {
		l.loseNextAnswer()
	}
	code, out := a.request("POST", "/api/v1/repositories", "answered-once", created)
	t.Log("a change whose answer was lost", code, string(out))
	if code == 0 || a.databases[0].lost != 1 || events() != "1" {
		t.Fatal("the change was to be committed without an answer", code, string(out), a.databases[0].lost, events())
	}
	a.databases[1].takeLoss()
	for _, m := range []member{a, b} {
		if code, out := m.request("POST", "/api/v1/repositories", "answered-once", created); code != 0 || !strings.Contains(string(out), `"answered-once"`) {
			t.Fatal("the change repeated", code, string(out))
		}
	}
	if events() != "1" {
		t.Fatal("the change happened more than once", events())
	}

	// The machine of the database dies, with the worker, while clients publish.
	primary, standby := one, two
	for round, label := range []string{"failover", "failback"} {
		primary.confirmedBy(standby)
		writers := []*recoveryWriter{startRecoveryWriter(a.reclaimProcesses, label+"-a"), startRecoveryWriter(b.reclaimProcesses, label+"-b")}
		for _, w := range writers {
			w.wait(t, 10)
		}
		code, raw := b.request("POST", "/api/v1/maintenance/integrity-sweeps", "sweep-"+label, map[string]string{"repository": "files"})
		if code != 0 {
			t.Fatal("integrity sweep", string(raw))
		}
		sweep := b.job(raw)
		primary.kill()
		began := time.Now()
		if round == 0 {
			stopProcess(t, worker)
		}
		primary.gone()
		standby.run("pg_ctl", "--pgdata", standby.data, "--wait", "--timeout=60", "promote")
		promoted := time.Since(began)
		for _, w := range writers {
			w.wait(t, 1)
		}
		restored := time.Since(began)
		if round == 0 {
			worker = w.worker()
		}
		for _, w := range writers {
			w.wait(t, 10)
			published = append(published, w.finish()...)
		}
		b.wait(sweep)
		for _, m := range []member{a, b} {
			for _, name := range published {
				if code, body := m.hosted("GET", "/r/files/"+name, nil); code != 200 || string(body) != recoveryText(name) {
					t.Fatal("an acknowledged publication is lost", label, name, code)
				}
			}
		}
		measured[label+" promoted ms"], measured[label+" service restored ms"], measured[label+" acknowledged"], measured[label+" lost"] = promoted.Milliseconds(), restored.Milliseconds(), len(published), 0

		// The dead machine returns as the standby of the other one.
		standby.exec("CHECKPOINT")
		primary.run("pg_rewind", "--target-pgdata="+primary.data, "--source-server="+fmt.Sprintf("host=127.0.0.1 port=%d user=cratectl_owner dbname=postgres passfile='%s'", standby.port, standby.passwords))
		primary.follow(standby)
		primary, standby = standby, primary
	}
	report, err := json.Marshal(measured)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("measured:", string(report))

	// The journal is one unbroken chain after both failovers.
	jt, sequence, hash := recoveryCheckpoint(t, a.reclaimProcesses)
	exportJournal(t, a.reclaimProcesses, jt, sequence, hash)
	if found := sweepStatuses(t, b.reclaimProcesses, "sweep-end"); found["verified"] != len(published) || len(found) != 1 {
		t.Fatal("integrity at the end", found, len(published))
	}
}
