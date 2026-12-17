//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock micromamba against a real cratectld process: a package upload cut
// off midway stores nothing; concurrent uploads of different bytes to one
// filename have exactly one winner; and after the daemon is killed and
// restarted, stock micromamba installs both versions with the winner's
// bytes.
func TestCondaSurviveDaemonRestartInterruptedAndConcurrentTransfer(t *testing.T) {
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if client == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	const tenant, repo = "conda-process", "conda"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-conda")
	if code, out := f.request("POST", "/api/v1/repositories", "conda-process-repository", map[string]any{"name": repo, "format": "conda", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Conda repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "conda-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	put := func(path string, data []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", "/conda/"+repo+"/"+path, data)
		return code
	}
	firstPath, first := condaModernFixture(t, "noarch", "cratectl-restart", "1.0.0", "h0_0", 0, "restart 1.0.0\n")
	if code := put(firstPath, first); code != 201 {
		t.Fatal("publish 1.0.0", code)
	}

	// An upload cut off midway stores nothing.
	secondPath, contenders := "", [][]byte{}
	for n := 0; n < 6; n++ {
		path, data := condaModernFixture(t, "noarch", "cratectl-restart", "1.1.0", "h0_0", 0, "restart 1.1.0 contender "+strconv.Itoa(n)+"\n")
		secondPath, contenders = path, append(contenders, data)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /conda/%s/%s HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", repo, secondPath, f.admin, len(contenders[0]))
	conn.Write(contenders[0][:len(contenders[0])/2])
	conn.Close()
	if code, _ := f.hosted("GET", "/conda/"+repo+"/"+secondPath, nil); code != 404 {
		t.Fatal("an interrupted upload became visible", code)
	}

	// Concurrent uploads of different bytes to one filename: one winner.
	results := make([]int, len(contenders))
	var group sync.WaitGroup
	for n, data := range contenders {
		group.Add(1)
		go func() {
			defer group.Done()
			request, _ := http.NewRequest("PUT", reclaimPublicURL+"/conda/"+repo+"/"+secondPath, bytes.NewReader(data))
			request.Header.Set("Authorization", "Bearer "+f.admin)
			response, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(request)
			if err == nil {
				results[n] = response.StatusCode
				response.Body.Close()
			}
		}()
	}
	group.Wait()
	winner := slices.Index(results, 201)
	if winner < 0 || len(slices.DeleteFunc(slices.Clone(results), func(code int) bool { return code != 201 })) != 1 ||
		slices.IndexFunc(results, func(code int) bool { return code != 201 && code != 409 }) >= 0 {
		t.Fatal("concurrent upload outcomes", results)
	}

	// The daemon restarts; stock micromamba installs both versions.
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-conda-restarted")
	if code, stored := f.hosted("GET", "/conda/"+repo+"/"+secondPath, nil); code != 200 || !bytes.Equal(stored, contenders[winner]) {
		t.Fatal("the restarted daemon serves other bytes than the winner's", code)
	}
	root := t.TempDir()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "MAMBA_ROOT_PREFIX=" + root + "/root", "XDG_CONFIG_HOME=" + root + "/config", "XDG_CACHE_HOME=" + root + "/cache", "LC_ALL=C"}
	micromamba := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(client, append([]string{"--no-rc"}, args...)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = env, root, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	channel := reclaimPublicURL + "/conda/" + repo
	if out, err := micromamba(reader+"\n", "auth", "login", channel, "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("micromamba auth login", err, out)
	}
	for _, v := range [][2]string{{"1.0.0", "restart 1.0.0\n"}, {"1.1.0", "restart 1.1.0 contender " + strconv.Itoa(winner) + "\n"}} {
		prefix := filepath.Join(root, "env-"+v[0])
		if out, err := micromamba("", "create", "--yes", "--prefix", prefix, "--override-channels", "--channel", channel, "--platform", "linux-64",
			"--repodata-ttl", "0", "cratectl-restart=="+v[0]); err != nil {
			t.Fatal("micromamba create after restart", v[0], err, out)
		}
		if got, err := os.ReadFile(filepath.Join(prefix, "share", "cratectl-restart", "version.txt")); err != nil || string(got) != v[1] {
			t.Fatal("installed file after restart", v[0], err, string(got))
		}
	}
}
