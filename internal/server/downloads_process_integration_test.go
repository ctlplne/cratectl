//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A cratectld process asked to stop finishes the downloads it is serving, as
// stock curl confirms, and records them and those it had gathered before it
// ends. Killed instead, it loses at most what it had not written yet, and
// nothing when it writes each record first.
func TestDownloadsAreRecordedAcrossShutdownAndKill(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant = "downloads-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-downloads")
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	if code, raw := f.request("POST", "/api/v1/repositories", "downloads-repository", map[string]any{"name": "files", "format": "generic", "mode": "hosted"}); code != 0 {
		t.Fatal("repository", string(raw))
	}
	header := filepath.Join(f.private, "admin.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+f.admin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	big := []byte(strings.Repeat("0123456789abcdef", 24<<16))
	for name, body := range map[string][]byte{"big.bin": big, "small.txt": []byte("small\n")} {
		if code, raw := f.hosted("PUT", "/r/files/"+name, body); code != 201 {
			t.Fatal("publish", name, code, string(raw))
		}
	}
	recorded := func(path string) (n int64) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT COALESCE((SELECT downloads FROM cratectl.artifact_downloads WHERE tenant=$1 AND path=$2),0)`, tenant, path).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	small := func() {
		t.Helper()
		if code, body := f.hosted("GET", "/r/files/small.txt", nil); code != 200 || string(body) != "small\n" {
			t.Fatal("small download", code)
		}
	}
	target := filepath.Join(f.private, "slow.bin")
	slow := exec.Command(curl, "--disable", "--silent", "--show-error", "--fail", "--noproxy", "*", "--limit-rate", "6M", "--header", "@"+header, "--output", target, reclaimPublicURL+"/r/files/big.bin")
	slow.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}
	if err := slow.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if info, err := os.Stat(target); err == nil && info.Size() > 1<<20 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow download never began")
		}
	}
	small()
	if err := serve.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := slow.Wait(); err != nil {
		t.Fatal("a download was cut off by an orderly stop", err)
	}
	if err := serve.Wait(); err != nil {
		t.Fatal("an orderly stop failed", err)
	}
	if string(mustRead(t, target)) != string(big) {
		t.Fatal("the download that outlived the stop has other bytes")
	}
	if recorded("big.bin") != 1 || recorded("small.txt") != 1 {
		t.Fatal("records after an orderly stop", recorded("big.bin"), recorded("small.txt"))
	}

	// Gathered records are written every few seconds; a kill loses the rest.
	serve = f.serve("cratectld-downloads-gathering")
	small()
	for deadline := time.Now().Add(20 * time.Second); recorded("small.txt") != 2; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a running server never wrote its records", recorded("small.txt"))
		}
	}
	small()
	_ = serve.Process.Kill()
	_ = serve.Wait()
	if n := recorded("small.txt"); n < 2 || n > 3 {
		t.Fatal("records after a kill", n)
	}
	before := recorded("small.txt")
	f.serveArgs = append(f.serveArgs, "--download-log-direct")
	serve = f.serve("cratectld-downloads-direct")
	for range 5 {
		small()
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	if n := recorded("small.txt"); n != before+5 {
		t.Fatal("direct records after a kill", n, "want", before+5)
	}
}
