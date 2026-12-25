//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// ownCluster is a PostgreSQL cluster that belongs to one test, which can lose
// and restore it.
type ownCluster struct {
	t                        *testing.T
	name, bin, private, data string
	port                     int
	owner                    string
	dsn                      string
	settings                 string
	configuration, passwords string
}

// newOwnCluster starts stock PostgreSQL 16 with the given settings and makes the
// harness use it instead of the shared test cluster.
func newOwnCluster(t *testing.T, settings string) *ownCluster {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	c := &ownCluster{t: t, private: t.TempDir()}
	for _, dir := range []string{filepath.Join(root, ".cache/postgresql-16.15-install/bin"), "/usr/lib/postgresql/16/bin"} {
		if _, err := os.Stat(filepath.Join(dir, "pg_basebackup")); err == nil && c.bin == "" {
			c.bin = dir
		}
	}
	if c.bin == "" {
		t.Fatal("the programs of stock PostgreSQL 16 are required; integration never silently skips")
	}
	c.data = filepath.Join(c.private, "data")
	runtime := ""
	for _, password := range []*string{&c.owner, &runtime} {
		if *password, err = crypt.RandomHex(20); err != nil {
			t.Fatal(err)
		}
	}
	c.port = freePort(t)
	c.run("initdb", "--pgdata", c.data, "--username=cratectl_owner", "--pwfile="+lifecycleFile(t, c.private, "owner.password", []byte(c.owner+"\n")), "--auth=scram-sha-256", "--locale=C", "--encoding=UTF8")
	c.passwords = lifecycleFile(t, c.private, "pgpass", []byte("127.0.0.1:*:*:cratectl_owner:"+c.owner+"\n"))
	c.settle(settings)
	c.configure(c.configuration)
	c.start()
	t.Cleanup(func() { c.stop("immediate") })
	c.exec("CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD '" + runtime + "'")
	t.Setenv("CRATECTL_OWNER_DSN", c.dsn)
	t.Setenv("CRATECTL_DSN", fmt.Sprintf("postgres://cratectl_app:%s@127.0.0.1:%d/postgres?sslmode=disable", runtime, c.port))
	return c
}

// settle fixes the settings and the address of a server that has its port.
func (c *ownCluster) settle(settings string) {
	c.settings = settings
	c.configuration = fmt.Sprintf("listen_addresses = '127.0.0.1'\nport = %d\nunix_socket_directories = ''\nmax_connections = 60\nshared_buffers = 32MB\n%s", c.port, settings)
	c.dsn = fmt.Sprintf("postgres://cratectl_owner:%s@127.0.0.1:%d/postgres?sslmode=disable", c.owner, c.port)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func (c *ownCluster) configure(text string) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.data, "postgresql.auto.conf"), []byte(text), 0600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *ownCluster) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(filepath.Join(c.bin, name), args...)
	cmd.Env = []string{"PATH=" + c.bin + ":/usr/bin:/bin", "HOME=" + c.private, "LC_ALL=C", "PGPASSFILE=" + c.passwords}
	return cmd
}

func (c *ownCluster) run(name string, args ...string) {
	c.t.Helper()
	if out, err := c.command(name, args...).CombinedOutput(); err != nil {
		c.t.Fatal(name, err, strings.ReplaceAll(string(out), c.owner, "[redacted]"))
	}
}

// start waits until the cluster answers, which it does after a recovery.
func (c *ownCluster) start() {
	c.t.Helper()
	c.run("pg_ctl", "--pgdata", c.data, "--log", filepath.Join(c.private, "postgres.log"), "--wait", "--timeout=120", "start")
}

func (c *ownCluster) stop(mode string) {
	c.command("pg_ctl", "--pgdata", c.data, "--mode="+mode, "--wait", "stop").Run()
}

// recovered waits until a restored server takes changes. It answers questions
// before that.
func (c *ownCluster) recovered() {
	c.t.Helper()
	for deadline := time.Now().Add(time.Minute); c.exec("SELECT pg_is_in_recovery()") != "false"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			c.t.Fatal("the recovery did not end")
		}
	}
}

// kill ends the server and everything it started, as a lost machine does.
func (c *ownCluster) kill() {
	c.t.Helper()
	pid, err := os.ReadFile(filepath.Join(c.data, "postmaster.pid"))
	if err != nil {
		c.t.Fatal(err)
	}
	postmaster, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(string(pid), "\n", 2)[0]))
	if err != nil {
		c.t.Fatal(err)
	}
	process, err := os.FindProcess(postmaster)
	if err != nil || process.Kill() != nil {
		c.t.Fatal("kill the database", err)
	}
}

// gone waits until a killed server has left its address.
func (c *ownCluster) gone() {
	c.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if connection, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(c.port)); err != nil {
			return
		} else if connection.Close(); time.Now().After(deadline) {
			c.t.Fatal("the killed database still answers")
		}
	}
}

// exec runs a query in the cluster's first database, and on in the one named.
func (c *ownCluster) exec(query string) string {
	c.t.Helper()
	return c.on(c.dsn, query)
}

func (c *ownCluster) on(dsn, query string) string {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		c.t.Fatal("connect to the test's own cluster", err)
	}
	defer db.Close(ctx)
	rows, err := db.Query(ctx, query)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	out := ""
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			c.t.Fatal(err)
		}
		out = strings.TrimSpace(out + " " + fmt.Sprint(values...))
	}
	if rows.Err() != nil {
		c.t.Fatal(rows.Err())
	}
	return out
}

// copyNew copies the files of one folder that another does not have yet, as an
// incremental copy of stored objects does. They never change once they have
// their names, apart from the tenant's journal checkpoints. It leaves out what is
// still being written, and stops after limit files unless that is zero.
func copyNew(t *testing.T, from, to string, limit int) int {
	t.Helper()
	copied := 0
	if err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "staged" {
				return fs.SkipDir
			}
			return os.MkdirAll(filepath.Join(to, name), 0700)
		}
		if _, err := os.Stat(filepath.Join(to, name)); err == nil && entry.Name() != "journal-checkpoints" {
			return nil
		}
		if limit > 0 && copied == limit {
			return fs.SkipAll
		}
		source, err := os.Open(path)
		if err != nil {
			return err
		}
		defer source.Close()
		partial := filepath.Join(to, name+".partial")
		target, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = io.Copy(target, source); err != nil || target.Sync() != nil || target.Close() != nil {
			return fmt.Errorf("copy %s: %v", name, err)
		}
		copied++
		return os.Rename(partial, filepath.Join(to, name))
	}); err != nil {
		t.Fatal(err)
	}
	return copied
}

// recoveryWriter publishes one file after another through the daemon and keeps
// what was acknowledged, in order.
type recoveryWriter struct {
	mu    sync.Mutex
	acked []string
	stop  chan struct{}
	done  chan struct{}
}

func recoveryText(name string) string { return "the content of " + name + "\n" }

func startRecoveryWriter(f *reclaimProcesses, prefix string) *recoveryWriter {
	w := &recoveryWriter{stop: make(chan struct{}), done: make(chan struct{})}
	client := f.client(5 * time.Second)
	go func() {
		defer close(w.done)
		for n := 0; ; n++ {
			select {
			case <-w.stop:
				return
			default:
			}
			name := prefix + "/" + strconv.Itoa(n) + ".txt"
			r, err := http.NewRequest(http.MethodPut, f.url()+"/r/files/"+name, strings.NewReader(recoveryText(name)))
			if err != nil {
				return
			}
			r.Header.Set("Authorization", "Bearer "+f.admin)
			response, err := client.Do(r)
			if err != nil {
				continue
			}
			response.Body.Close()
			if response.StatusCode == 201 {
				w.mu.Lock()
				w.acked = append(w.acked, name)
				w.mu.Unlock()
			}
		}
	}()
	return w
}

func (w *recoveryWriter) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string{}, w.acked...)
}

func (w *recoveryWriter) wait(t *testing.T, more int) {
	t.Helper()
	at := len(w.names())
	for deadline := time.Now().Add(time.Minute); len(w.names()) < at+more; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the writer published nothing for a minute")
		}
	}
}

func (w *recoveryWriter) finish() []string {
	close(w.stop)
	<-w.done
	return w.names()
}

func recoveryCheckpoint(t *testing.T, f *reclaimProcesses) (string, int64, string) {
	t.Helper()
	var head struct {
		Checkpoint struct {
			Tenant, Hash string
			Sequence     int64
		}
	}
	if code, raw := f.request("GET", "/api/v1/audit/checkpoint", "", nil); code != 0 || json.Unmarshal(raw, &head) != nil || head.Checkpoint.Sequence == 0 {
		t.Fatal("journal checkpoint", code, string(raw))
	}
	return head.Checkpoint.Tenant, head.Checkpoint.Sequence, head.Checkpoint.Hash
}

// exportJournal exports a journal with the CLI, which verifies the whole chain
// up to a checkpoint.
func exportJournal(t *testing.T, f *reclaimProcesses, tenant string, sequence int64, hash string) {
	t.Helper()
	config, err := json.Marshal(map[string]any{"version": 1, "url": f.url(), "token_file": f.adminFile})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if out, err := lifecycleClient(t, f.private, f.admin, []string{"HOME=" + f.private}, f.cli, "journal-export", "--config", lifecycleFile(t, dir, "client.json", config),
		"--tenant", tenant, "--through", strconv.FormatInt(sequence, 10), "--through-hash", hash, "--output", filepath.Join(dir, "journal.jsonl")); err != nil {
		t.Fatal("journal export", err, out)
	}
}

// sweepStatuses reads every stored byte of a repository again through the worker
// and counts what it found.
func sweepStatuses(t *testing.T, f *reclaimProcesses, key string) map[string]int {
	t.Helper()
	code, raw := f.request("POST", "/api/v1/maintenance/integrity-sweeps", key, map[string]string{"repository": "files"})
	if code != 0 {
		t.Fatal("integrity sweep", string(raw))
	}
	job := f.job(raw)
	f.wait(job)
	found := map[string]int{}
	for after := int64(0); ; {
		var page struct {
			Items []struct {
				Ordinal int64
				Status  string
			}
			More bool
		}
		code, raw := f.request("GET", "/api/v1/maintenance/integrity-sweeps/"+job+"/items?limit=200&after="+strconv.FormatInt(after, 10), "", nil)
		if code != 0 || json.Unmarshal(raw, &page) != nil || len(page.Items) == 0 {
			t.Fatal("sweep items", string(raw))
		}
		for _, item := range page.Items {
			found[item.Status]++
			after = item.Ordinal
		}
		if !page.More {
			return found
		}
	}
}

// An installation is backed up while people publish: a base backup, the archived
// log that follows it, and copies of the stored objects. After somebody removed
// files for good it is restored to the moment before. Everything that was
// acknowledged by then is there with its exact bytes, the removed files too, and
// nothing later. The journal continues from the checkpoint of that moment. The
// restore was interrupted twice, once in the database and once among the
// objects. An object copy that is older than the database shows as missing
// bytes, never as other ones, until it is completed.
func TestLiveBackupRestoresToAChosenMoment(t *testing.T) {
	archive := t.TempDir()
	c := newOwnCluster(t, "wal_level = replica\narchive_mode = on\narchive_command = 'test ! -f \""+archive+"/%f\" && cp \"%p\" \""+archive+"/%f\"'\n")
	const tenant = "live-recovery"
	f := newReclaimProcesses(t, tenant)
	daemon, worker := f.serve("before"), f.worker()
	if code, out := f.request("POST", "/api/v1/repositories", "recovery-files", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create the repository", string(out))
	}
	for _, name := range []string{"keep/first.txt", "keep/removed.txt"} {
		if code, _ := f.hosted("PUT", "/r/files/"+name, []byte(recoveryText(name))); code != 201 {
			t.Fatal("publish", name, code)
		}
	}
	// The backup, while a client publishes.
	backup, objects := filepath.Join(c.private, "backup"), t.TempDir()
	early := startRecoveryWriter(f, "early")
	early.wait(t, 5)
	c.run("pg_basebackup", "--host=127.0.0.1", "--port="+strconv.Itoa(c.port), "--username=cratectl_owner", "--no-password", "--pgdata="+backup, "--wal-method=stream", "--checkpoint=fast", "--manifest-checksums=SHA256")
	c.run("pg_verifybackup", backup)
	early.wait(t, 5)
	copyNew(t, f.objects, objects, 0)
	early.wait(t, 5)
	before := early.finish()
	stale := t.TempDir()
	copyNew(t, objects, stale, 0)

	// The moment to return to, and the copy of the objects that follows it.
	// A worker is still busy, so the journal may move between the two notes; then
	// the moment is a later one.
	moment := ""
	var jt string
	var sequence int64
	var hash string
	for n := 0; moment == ""; n++ {
		if n == 200 {
			t.Fatal("the journal never stood still")
		}
		jt, sequence, hash = recoveryCheckpoint(t, f)
		name := fmt.Sprintf("before_the_mistake_%d", n)
		c.exec("SELECT pg_create_restore_point('" + name + "')")
		if rt, rs, rh := recoveryCheckpoint(t, f); rt == jt && rs == sequence && rh == hash {
			moment = name
		}
	}
	copyNew(t, f.objects, objects, 0)

	// The mistake: a file is retired and purged, and others are published.
	var state store.ArtifactState
	if code, raw := f.request("GET", "/api/v1/repositories/files/artifacts/lifecycle?path=keep%2Fremoved.txt", "", nil); code != 0 || json.Unmarshal(raw, &state) != nil {
		t.Fatal("lifecycle", string(raw))
	}
	if code, raw := f.request("PUT", "/api/v1/repositories/files/artifacts/lifecycle", "recovery-mistake", map[string]any{"path": "keep/removed.txt", "digest": crypt.Digest([]byte(recoveryText("keep/removed.txt"))),
		"action": "delete", "expected_revision": state.Revision, "reason": "a mistake"}); code != 0 {
		t.Fatal("the mistake", string(raw))
	}
	late := startRecoveryWriter(f, "late")
	late.wait(t, 5)
	after := late.finish()
	last := c.exec("SELECT pg_walfile_name(pg_current_wal_lsn())")
	c.exec("SELECT pg_switch_wal()")
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if archived := c.exec("SELECT coalesce(last_archived_wal,'') FROM pg_stat_archiver"); archived >= last {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the log was not archived", archived, last)
		}
	}

	// Both disks are gone.
	stopProcess(t, daemon)
	stopProcess(t, worker)
	c.stop("immediate")
	for _, lost := range []string{c.data, f.objects} {
		if err := os.RemoveAll(lost); err != nil {
			t.Fatal(err)
		}
	}
	began := time.Now()
	c.run("pg_verifybackup", backup)
	restoreCluster(t, c, backup, "restore_command = 'sleep 0.3; cp \""+archive+"/%f\" \"%p\"'\nrecovery_target_name = '"+moment+"'\nrecovery_target_action = 'promote'\n")
	// The database restore is cut off, and starts again.
	interrupted := c.command("pg_ctl", "--pgdata", c.data, "--log", filepath.Join(c.private, "postgres.log"), "--no-wait", "start")
	if out, err := interrupted.CombinedOutput(); err != nil {
		t.Fatal("start the recovery", err, string(out))
	}
	time.Sleep(700 * time.Millisecond)
	c.stop("immediate")
	c.start()
	c.recovered()
	// So is the restore of the objects. The copy continues where it stopped.
	if n := copyNew(t, objects, f.objects, 7); n != 7 {
		t.Fatal("copied", n)
	}
	copyNew(t, objects, f.objects, 0)
	// The journal is where it was. A worker goes on with the work of that moment and
	// adds to it, so it starts after the comparison.
	daemon = f.serve("restored")
	if rt, rs, rh := recoveryCheckpoint(t, f); rt != jt || rs != sequence || rh != hash {
		t.Fatal("the journal is at", rs, rh, "and was at", sequence, hash)
	}
	worker = f.worker()
	read := func(name string, want int) {
		t.Helper()
		code, body := f.hosted("GET", "/r/files/"+name, nil)
		if code != want || want == 200 && string(body) != recoveryText(name) {
			t.Fatal(name, code, "want", want, string(body))
		}
	}
	for _, name := range append([]string{"keep/first.txt", "keep/removed.txt"}, before...) {
		read(name, 200)
	}
	t.Logf("restored %d files to a chosen moment in %.1f s, with two interruptions", len(before)+2, time.Since(began).Seconds())
	for _, name := range after {
		read(name, 404)
	}

	// The whole journal verifies against the checkpoint that was kept elsewhere,
	// and goes on from there.
	exportJournal(t, f, jt, sequence, hash)
	if code, _ := f.hosted("PUT", "/r/files/later/new.txt", []byte(recoveryText("later/new.txt"))); code != 201 {
		t.Fatal("publish after the restore", code)
	}
	if _, rs, _ := recoveryCheckpoint(t, f); rs <= sequence {
		t.Fatal("the journal did not go on", rs)
	}
	want := len(before) + 3
	if found := sweepStatuses(t, f, "sweep-restored"); found["verified"] != want || len(found) != 1 {
		t.Fatal("integrity after the restore", found, want)
	}

	// The same database beside an older copy of the objects.
	stopProcess(t, daemon)
	stopProcess(t, worker)
	if err := os.RemoveAll(f.objects); err != nil {
		t.Fatal(err)
	}
	copyNew(t, stale, f.objects, 0)
	f.serve("older-objects")
	f.worker()
	found := sweepStatuses(t, f, "sweep-older")
	if found["missing"] == 0 || found["missing"]+found["verified"] != want || len(found) != 2 {
		t.Fatal("integrity with an older copy", found, want)
	}
	absent := 0
	for _, name := range before {
		if code, body := f.hosted("GET", "/r/files/"+name, nil); code != 200 {
			absent++
			if code != 503 || strings.Contains(string(body), "the content of") {
				t.Fatal("a file without its bytes", name, code, string(body))
			}
		} else if string(body) != recoveryText(name) {
			t.Fatal("other bytes for", name)
		}
	}
	if absent == 0 {
		t.Fatal("every file was served from an older copy")
	}
	copyNew(t, objects, f.objects, 0)
	if code, body := f.hosted("PUT", "/r/files/later/new.txt", []byte(recoveryText("later/new.txt"))); code != 201 && code != 200 {
		t.Fatal("publish the file that no copy has again", code, string(body))
	}
	if found := sweepStatuses(t, f, "sweep-completed"); found["verified"] != want || len(found) != 1 {
		t.Fatal("integrity after the copy was completed", found, want)
	}
}

// restoreCluster puts a base backup in place with the settings of a recovery.
func restoreCluster(t *testing.T, c *ownCluster, backup, recovery string) {
	t.Helper()
	if out, err := exec.Command("/bin/cp", "-R", backup, c.data).CombinedOutput(); err != nil {
		t.Fatal("copy the backup", err, string(out))
	}
	if err := os.Chmod(c.data, 0700); err != nil {
		t.Fatal(err)
	}
	c.configure(c.configuration + recovery)
	lifecycleFile(t, c.data, "recovery.signal", nil)
}

// The disk of the database dies without warning while clients publish. Its log
// went to a second place as it was written, and a transaction counted as
// committed only once it was there. Nothing that cratectl acknowledged is
// missing after the restore.
func TestDatabaseLossKeepsEveryAcknowledgedPublication(t *testing.T) {
	c := newOwnCluster(t, "wal_level = replica\nmax_wal_senders = 4\n")
	const tenant = "database-loss"
	f := newReclaimProcesses(t, tenant)
	daemon := f.serve("before")
	if code, out := f.request("POST", "/api/v1/repositories", "loss-files", store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create the repository", string(out))
	}
	received := t.TempDir()
	access := []string{"--host=127.0.0.1", "--port=" + strconv.Itoa(c.port), "--username=cratectl_owner", "--no-password"}
	c.run("pg_receivewal", append([]string{"--slot=log_copy", "--create-slot"}, access...)...)
	receiver := c.command("pg_receivewal", append([]string{"--directory=" + received, "--slot=log_copy", "--synchronous", "--no-loop"}, access...)...)
	receiver.Env = append(receiver.Env, "PGAPPNAME=log_copy")
	var said bytes.Buffer
	receiver.Stdout, receiver.Stderr = &said, &said
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { receiver.Process.Kill(); receiver.Wait() }()
	backup := filepath.Join(c.private, "backup")
	c.run("pg_basebackup", append([]string{"--pgdata=" + backup, "--wal-method=none", "--checkpoint=fast", "--manifest-checksums=SHA256"}, access...)...)
	c.exec("ALTER SYSTEM SET synchronous_standby_names = 'log_copy'")
	c.exec("SELECT pg_reload_conf()")
	for deadline := time.Now().Add(30 * time.Second); c.exec("SELECT coalesce(max(sync_state),'') FROM pg_stat_replication WHERE application_name='log_copy'") != "sync"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the copy of the log is not synchronous", said.String())
		}
	}
	writers := []*recoveryWriter{startRecoveryWriter(f, "one"), startRecoveryWriter(f, "two"), startRecoveryWriter(f, "three")}
	for _, w := range writers {
		w.wait(t, 15)
	}
	c.kill()
	acked := []string{}
	for _, w := range writers {
		acked = append(acked, w.finish()...)
	}
	receiver.Wait()
	stopProcess(t, daemon)
	c.gone()
	if err := os.RemoveAll(c.data); err != nil {
		t.Fatal(err)
	}

	began := time.Now()
	// The segment that was being received has a name of its own.
	restoreCluster(t, c, backup, "restore_command = 'cp \""+received+"/%f\" \"%p\" 2>/dev/null || cp \""+received+"/%f.partial\" \"%p\"'\nrecovery_target_timeline = 'latest'\n")
	c.start()
	c.recovered()
	f.serve("after")
	if code, _ := f.hosted("GET", "/r/files/"+acked[0], nil); code != 200 {
		t.Fatal("the first file", code)
	}
	t.Logf("%d acknowledged publications; first read %.1f s after the restore began", len(acked), time.Since(began).Seconds())
	for _, name := range acked {
		if code, body := f.hosted("GET", "/r/files/"+name, nil); code != 200 || string(body) != recoveryText(name) {
			t.Fatal("an acknowledged publication is lost", name, code)
		}
	}
	if code, _ := f.hosted("PUT", "/r/files/later.txt", []byte("later")); code != 201 {
		t.Fatal("publish after the restore", code)
	}
}
