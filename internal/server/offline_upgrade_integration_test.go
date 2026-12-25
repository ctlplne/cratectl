//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// offlinePriorRelease is the build an offline installation upgrades from:
// the schema 22 candidate accepted at e092eee, which is also the upgrade
// qualification's schema 22 baseline.
const offlinePriorRelease = "e092eeedfc7e78dbe9907d7080c7f39e3e85641b"

const offlineUpgradeScript = `set -eu
# No network beyond loopback: the vendor and every other host are unreachable.
echo "ROUTES=$(tail -n +2 /proc/net/route | wc -l)"
if getent hosts github.com >/dev/null 2>&1; then echo "UNEXPECTED: name resolution works"; exit 1; fi
export PGPASSWORD=owner-local-pass
export CRATECTL_OWNER_DSN="postgres://cratectl_owner:owner-local-pass@127.0.0.1:5432/postgres?sslmode=disable"
psql -h 127.0.0.1 -U cratectl_owner -d postgres -v ON_ERROR_STOP=1 -qc "CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD 'runtime-local-pass'"
export CRATECTL_DSN="postgres://cratectl_app:runtime-local-pass@127.0.0.1:5432/postgres?sslmode=disable"
mkdir -m 700 /opt/cratectl
/opt/prior/cratectld init --directory /opt/cratectl/install --tenant first-team
echo "PRIOR-INIT-DONE"
cd /opt/cratectl/install
start() {
  env -u CRATECTL_OWNER_DSN -u CRATECTL_DSN "$1/cratectld" serve --config runtime.json > /opt/cratectl/serve.log 2>&1 &
  echo $! > /opt/cratectl/serve.pid
  for i in $(seq 1 100); do
    if env -u CRATECTL_OWNER_DSN -u CRATECTL_DSN "$1/cratectl" --config client.json --path /api/v1/repositories >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  cat /opt/cratectl/serve.log; exit 1
}
stop() {
  pid="$(cat /opt/cratectl/serve.pid)"
  kill "$pid"
  while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
}
TOKEN=$(sed -n 's/.*"token_file": *"\([^"]*\)".*/\1/p' client.json)
fetch() { /opt/bin/fetch "$@" ca.crt "$TOKEN"; }
schema() { psql -h 127.0.0.1 -p "$1" -U cratectl_owner -d postgres -Atqc "SELECT max(version) FROM cratectl_private.schema_migrations"; }

# The prior release publishes a package.
start /opt/prior
echo '{"name": "files", "format": "generic", "mode": "hosted", "access": "tenant"}' > /opt/cratectl/repo.json
env -u CRATECTL_OWNER_DSN -u CRATECTL_DSN /opt/prior/cratectl --config client.json --method POST --path /api/v1/repositories --body-file /opt/cratectl/repo.json --idempotency-key offline-repo
printf 'published by the prior release\n' > /opt/cratectl/one.txt
fetch PUT https://localhost:38443/r/files/app/1.0/app.txt /opt/cratectl/one.txt
echo "PRIOR=$(fetch GET https://localhost:38443/r/files/app/1.0/app.txt -)"
stop
echo "PRIOR-SCHEMA=$(schema 5432)"

# The candidate migrates the database and serves the package it finds.
began=$(date +%s.%N)
/opt/bin/cratectld migrate
echo "MIGRATE-SECONDS=$(awk -v a="$began" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
echo "UPGRADED-SCHEMA=$(schema 5432)"
start /opt/bin
echo "UPGRADED=$(fetch GET https://localhost:38443/r/files/app/1.0/app.txt -)"
printf 'published after the upgrade\n' > /opt/cratectl/two.txt
fetch PUT https://localhost:38443/r/files/app/2.0/app.txt /opt/cratectl/two.txt
stop

# A cold physical backup with stock PostgreSQL tools, paired with the
# stopped installation tree (docs/operator/cold-recovery.md).
began=$(date +%s.%N)
pg_basebackup -h 127.0.0.1 -U cratectl_owner --pgdata /opt/backup/pgdata --wal-method=stream --manifest-checksums=SHA256 --checkpoint=fast
pg_verifybackup /opt/backup/pgdata
cp -a /opt/cratectl/install /opt/backup/install
echo "BACKUP-SECONDS=$(awk -v a="$began" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
echo "BACKUP-DONE"

# The original installation is lost: its tree is moved away and its
# database refuses the runtime role. The backup is restored to the same
# path and to a second cluster.
mv /opt/cratectl/install /opt/cratectl/install.lost
psql -h 127.0.0.1 -U cratectl_owner -d postgres -v ON_ERROR_STOP=1 -qc "ALTER ROLE cratectl_app NOLOGIN"
if PGPASSWORD=runtime-local-pass psql -h 127.0.0.1 -p 5432 -U cratectl_app -d postgres -qc "SELECT 1" >/dev/null 2>&1; then echo "UNEXPECTED: the original database still admits the runtime role"; exit 1; fi
echo "ORIGINAL-REFUSED"
began=$(date +%s.%N)
mkdir -m 700 /opt/backup/log
chown -R postgres:postgres /opt/backup/pgdata /opt/backup/log
chmod 700 /opt/backup/pgdata
gosu postgres pg_ctl --pgdata /opt/backup/pgdata --log /opt/backup/log/postgres.log --options "-p 5433 -c listen_addresses=127.0.0.1" --wait start
cp -a /opt/backup/install /opt/cratectl/install
cd /opt/cratectl/install
sed -i 's#@127.0.0.1:5432/#@127.0.0.1:5433/#' runtime.json
chmod 600 runtime.json
grep -q '@127.0.0.1:5433/' runtime.json || { echo "UNEXPECTED: the runtime configuration still names the original database"; exit 1; }
echo "RESTORED-SCHEMA=$(schema 5433)"
start /opt/bin
echo "RESTORE-SECONDS=$(awk -v a="$began" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
echo "RESTORED-1=$(fetch GET https://localhost:38443/r/files/app/1.0/app.txt -)"
echo "RESTORED-2=$(fetch GET https://localhost:38443/r/files/app/2.0/app.txt -)"
stop
echo "OFFLINE-UPGRADE-COMPLETE"
`

// releaseSource unpacks the source of an earlier release. It comes from this
// checkout, or from the public repository when a shallow checkout lacks it.
func releaseSource(t *testing.T, git, root, private, commit string) string {
	t.Helper()
	source := filepath.Join(private, "source-"+commit[:8])
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	repo := root
	if exec.Command(git, "-C", root, "cat-file", "-e", commit+"^{commit}").Run() != nil {
		repo = filepath.Join(private, "repository-"+commit[:8])
		for _, args := range [][]string{{"init", "--quiet", repo}, {"-C", repo, "fetch", "--quiet", "--depth=1", "https://github.com/ctlplne/cratectl", commit}} {
			if out, err := exec.Command(git, args...).CombinedOutput(); err != nil {
				t.Fatal("source of an earlier release", args, err, string(out))
			}
		}
	}
	var archived, archiveErrors bytes.Buffer
	archive := exec.Command(git, "-C", repo, "archive", "--format=tar", commit)
	archive.Stdout, archive.Stderr = &archived, &archiveErrors
	if err := archive.Run(); err != nil {
		t.Fatal("git archive", err, archiveErrors.String())
	}
	extract := exec.Command("tar", "-x", "-C", source)
	extract.Stdin = &archived
	if out, err := extract.CombinedOutput(); err != nil {
		t.Fatal("unpack an earlier release", err, string(out))
	}
	return source
}

// An installation upgrades from a prior release and is restored from a cold
// physical backup with the vendor and every other network unavailable: in a
// container with no network beyond loopback and a blank PostgreSQL 16, the
// prior release initializes an installation and publishes a package, the
// candidate migrates the database and serves it and a newer package, and a
// cold physical backup made with stock PostgreSQL tools, restored to a
// second cluster after the original is lost, serves both packages, with no
// account, key, entitlement check or telemetry.
func TestCoreUpgradesAndRestoresWithNoNetwork(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required; integration never silently skips", err)
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	private := t.TempDir()
	goCommand := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCommand); err != nil {
		if goCommand, err = exec.LookPath("go"); err != nil {
			t.Fatal("the go command is required", err)
		}
	}
	linux := append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	build := func(source, output, pkg string) {
		t.Helper()
		cmd := exec.Command(goCommand, "build", "-trimpath", "-o", output, pkg)
		cmd.Dir, cmd.Env = source, linux
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("linux build", source, pkg, err, string(out))
		}
	}
	for _, name := range []string{"cratectld", "cratectl"} {
		build(root, filepath.Join(private, "bin", name), "./cmd/"+name)
	}
	prior := releaseSource(t, git, root, private, offlinePriorRelease)
	for _, name := range []string{"cratectld", "cratectl"} {
		build(prior, filepath.Join(private, "prior", name), "./cmd/"+name)
	}
	if err := os.WriteFile(filepath.Join(private, "journey.sh"), []byte(offlineUpgradeScript), 0o700); err != nil {
		t.Fatal(err)
	}
	fetchDir := filepath.Join(private, "fetch")
	program, err := os.ReadFile(filepath.Join(root, "internal/server/testdata/offline_fetch/main.go.txt"))
	if err != nil || os.MkdirAll(fetchDir, 0o700) != nil || os.WriteFile(filepath.Join(fetchDir, "go.mod"), []byte("module fetch\n\ngo 1.22\n"), 0o600) != nil ||
		os.WriteFile(filepath.Join(fetchDir, "main.go"), program, 0o600) != nil {
		t.Fatal("fetch helper source", err)
	}
	build(fetchDir, filepath.Join(private, "fetch-bin"), ".")

	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("docker", args, err, out.String())
		}
		return out.String()
	}
	if strings.TrimSpace(run("images", "-q", offlinePostgresImage)) == "" {
		run("pull", offlinePostgresImage)
	}
	name := "cratectl-offline-upgrade-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	run("run", "--detach", "--rm", "--network", "none", "--name", name, "-e", "POSTGRES_USER=cratectl_owner", "-e", "POSTGRES_PASSWORD=owner-local-pass", "-e", "POSTGRES_DB=postgres", offlinePostgresImage)
	defer exec.Command(docker, "stop", name).Run()
	for attempt := 0; ; attempt++ {
		out, _ := exec.Command(docker, "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "cratectl_owner").CombinedOutput()
		if strings.Contains(string(out), "accepting connections") {
			break
		}
		if attempt > 120 {
			t.Fatal("PostgreSQL did not start", string(out))
		}
		time.Sleep(500 * time.Millisecond)
	}
	// The image's entrypoint restarts PostgreSQL once after initialization.
	time.Sleep(2 * time.Second)
	run("exec", name, "mkdir", "-p", "/opt/bin", "/opt/prior", "/opt/backup")
	for _, file := range []string{"cratectld", "cratectl"} {
		run("cp", filepath.Join(private, "bin", file), name+":/opt/bin/"+file)
		run("cp", filepath.Join(private, "prior", file), name+":/opt/prior/"+file)
	}
	run("cp", filepath.Join(private, "journey.sh"), name+":/opt/bin/journey.sh")
	run("cp", filepath.Join(private, "fetch-bin"), name+":/opt/bin/fetch")
	out := run("exec", name, "bash", "/opt/bin/journey.sh")
	t.Log(out)
	for _, want := range []string{"ROUTES=0", "PRIOR-INIT-DONE", "PRIOR=published by the prior release", "PRIOR-SCHEMA=22", "UPGRADED-SCHEMA=23",
		"UPGRADED=published by the prior release", "BACKUP-DONE", "ORIGINAL-REFUSED", "RESTORED-SCHEMA=23", "RESTORED-1=published by the prior release",
		"RESTORED-2=published after the upgrade", "OFFLINE-UPGRADE-COMPLETE"} {
		if !strings.Contains(out, want) {
			t.Fatal("offline upgrade journey missing", want, out)
		}
	}
}
