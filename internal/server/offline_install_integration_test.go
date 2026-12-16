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

const offlinePostgresImage = "postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"

const offlineScript = `set -eu
# No network beyond loopback: the vendor and every other host are unreachable.
echo "ROUTES=$(tail -n +2 /proc/net/route | wc -l)"
if getent hosts github.com >/dev/null 2>&1; then echo "UNEXPECTED: name resolution works"; exit 1; fi
export CRATECTL_OWNER_DSN="postgres://cratectl_owner:owner-local-pass@127.0.0.1:5432/postgres?sslmode=disable"
PGPASSWORD=owner-local-pass psql -h 127.0.0.1 -U cratectl_owner -d postgres -v ON_ERROR_STOP=1 -qc "CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD 'runtime-local-pass'"
export CRATECTL_DSN="postgres://cratectl_app:runtime-local-pass@127.0.0.1:5432/postgres?sslmode=disable"
mkdir -m 700 /opt/cratectl
/opt/bin/cratectld init --directory /opt/cratectl/install --tenant first-team
echo "INIT-DONE"
cd /opt/cratectl/install
start() {
  env -u CRATECTL_OWNER_DSN -u CRATECTL_DSN /opt/bin/cratectld serve --config runtime.json > /opt/cratectl/serve.log 2>&1 &
  echo $! > /opt/cratectl/serve.pid
  for i in $(seq 1 100); do
    if /opt/bin/cratectl --config client.json --path /api/v1/repositories >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  cat /opt/cratectl/serve.log; exit 1
}
cli() { env -u CRATECTL_OWNER_DSN -u CRATECTL_DSN /opt/bin/cratectl --config client.json "$@"; }
start
echo '{"name": "files", "format": "generic", "mode": "hosted", "access": "tenant"}' > /opt/cratectl/repo.json
cli --method POST --path /api/v1/repositories --body-file /opt/cratectl/repo.json --idempotency-key offline-repo
printf 'published with no network\n' > /opt/cratectl/app.txt
TOKEN=$(sed -n 's/.*"token_file": *"\([^"]*\)".*/\1/p' client.json)
fetch() { /opt/bin/fetch "$@" ca.crt "$TOKEN"; }
fetch PUT https://localhost:38443/r/files/app/1.0/app.txt /opt/cratectl/app.txt
echo "FIRST=$(fetch GET https://localhost:38443/r/files/app/1.0/app.txt -)"
kill "$(cat /opt/cratectl/serve.pid)"; sleep 1
start
echo "AFTER-RESTART=$(fetch GET https://localhost:38443/r/files/app/1.0/app.txt -)"
/opt/bin/cratectld migrate --plan > /opt/cratectl/plan.json
echo "MIGRATION-PLAN=$(head -c 300 /opt/cratectl/plan.json)"
echo "OFFLINE-JOURNEY-COMPLETE"
`

// Core installs, serves, restarts and plans upgrades with the vendor and
// every other network unavailable: in a container with no network beyond
// loopback, a blank PostgreSQL 16 and the candidate binaries initialize an
// installation, publish and read a package through the stock CLI, restart
// and read it again, and plan migrations, with no account, key, entitlement
// check or telemetry.
func TestCoreRunsWithNoNetwork(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	private := t.TempDir()
	for _, name := range []string{"cratectld", "cratectl"} {
		build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", filepath.Join(private, name), "./cmd/"+name)
		build.Dir = root
		build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatal("linux build", name, err, string(out))
		}
	}
	os.WriteFile(filepath.Join(private, "journey.sh"), []byte(offlineScript), 0700)
	// A minimal standard-library HTTPS client for the native publish and
	// download, since the database image carries no HTTP tools.
	fetchDir := filepath.Join(private, "fetch")
	os.MkdirAll(fetchDir, 0700)
	os.WriteFile(filepath.Join(fetchDir, "go.mod"), []byte("module fetch\n\ngo 1.22\n"), 0600)
	program, err := os.ReadFile(filepath.Join(root, "internal/server/testdata/offline_fetch/main.go.txt"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(fetchDir, "main.go"), program, 0600)
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-o", filepath.Join(private, "fetch-bin"), ".")
	build.Dir = fetchDir
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("fetch helper", err, string(out))
	}
	run := func(want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("docker", args, err, out.String())
		}
		return out.String()
	}
	if strings.TrimSpace(run(true, "images", "-q", offlinePostgresImage)) == "" {
		run(true, "pull", offlinePostgresImage)
	}
	name := "cratectl-offline-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	run(true, "run", "--detach", "--rm", "--network", "none", "--name", name, "-e", "POSTGRES_USER=cratectl_owner", "-e", "POSTGRES_PASSWORD=owner-local-pass", "-e", "POSTGRES_DB=postgres", offlinePostgresImage)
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
	run(true, "exec", name, "mkdir", "-p", "/opt/bin")
	for _, file := range []string{"cratectld", "cratectl", "journey.sh"} {
		run(true, "cp", filepath.Join(private, file), name+":/opt/bin/"+file)
	}
	run(true, "cp", filepath.Join(private, "fetch-bin"), name+":/opt/bin/fetch")
	out := run(true, "exec", name, "bash", "/opt/bin/journey.sh")
	t.Log(out)
	for _, want := range []string{"INIT-DONE", "FIRST=published with no network", "AFTER-RESTART=published with no network", "OFFLINE-JOURNEY-COMPLETE"} {
		if !strings.Contains(out, want) {
			t.Fatal("offline journey missing", want, out)
		}
	}
	if !strings.Contains(out, "ROUTES=0") {
		t.Fatal("the container had a route beyond loopback", out)
	}
}
