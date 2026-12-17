//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock hf (huggingface_hub) against a real cratectld process: an LFS
// object upload cut off midway and a commit request cut off midway leave
// the branch where it was; after a full upload the daemon is killed and
// restarted, and stock hf downloads the branch and the earlier commit with
// exact bytes.
func TestHuggingFaceSurviveDaemonRestartAndInterruptedUpload(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	const tenant, repo = "hf-process", "models"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-hf")
	if code, out := f.request("POST", "/api/v1/repositories", "hf-process-repository", map[string]any{"name": repo, "format": "huggingface", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Hugging Face repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "hf-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	runs := 0
	hf := func(token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + reclaimPublicURL + "/huggingface/" + repo, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	write := func(dir string, files map[string][]byte) {
		t.Helper()
		for p, b := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil || os.WriteFile(filepath.Join(dir, p), b, 0o600) != nil {
				t.Fatal("write", p, err)
			}
		}
	}
	v1 := map[string][]byte{"config.json": []byte(`{"layers": 2}` + "\n"), "weights/model.safetensors": hfBytes(1, 300<<10)}
	v2 := map[string][]byte{"config.json": []byte(`{"layers": 4}` + "\n"), "weights/model.safetensors": hfBytes(2, 320<<10)}
	write(filepath.Join(private, "v1"), v1)
	write(filepath.Join(private, "v2"), v2)
	if out, err := hf(f.admin, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	if out, err := hf(f.admin, "upload", "demo/tiny", filepath.Join(private, "v1"), ".", "--commit-message", "first weights"); err != nil {
		t.Fatal("upload v1", err, out)
	}
	head := func() string {
		t.Helper()
		code, raw := f.hosted("GET", "/huggingface/"+repo+"/api/models/demo/tiny", nil)
		var info struct{ SHA string }
		if code != 200 || json.Unmarshal(raw, &info) != nil || info.SHA == "" {
			t.Fatal("model info", code, string(raw))
		}
		return info.SHA
	}
	commit1 := head()
	cutOff := func(method, path, contentType string, header string, body []byte, declared int) {
		t.Helper()
		conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s\r\n", method, path, f.admin, contentType, declared, header)
		conn.Write(body[:len(body)/2])
		conn.Close()
	}

	// An LFS object upload cut off midway stores nothing.
	weights := v2["weights/model.safetensors"]
	oid := crypt.Digest(weights)
	batch, _ := json.Marshal(map[string]any{"operation": "upload", "transfers": []string{"basic"}, "hash_algo": "sha256", "objects": []map[string]any{{"oid": oid, "size": len(weights)}}})
	code, raw := f.hosted("POST", "/huggingface/"+repo+"/demo/tiny.git/info/lfs/objects/batch", batch)
	var actions struct {
		Objects []struct {
			Actions map[string]struct{ Href string }
		}
	}
	if code != 200 || json.Unmarshal(raw, &actions) != nil || len(actions.Objects) != 1 || actions.Objects[0].Actions["upload"].Href == "" {
		t.Fatal("upload action", code, string(raw))
	}
	cutOff("PUT", strings.TrimPrefix(actions.Objects[0].Actions["upload"].Href, reclaimPublicURL), "application/octet-stream", "", weights, len(weights))
	if code, raw := f.hosted("POST", "/huggingface/"+repo+"/demo/tiny.git/info/lfs/objects/batch", bytes.ReplaceAll(batch, []byte(`"upload"`), []byte(`"download"`))); code == 200 &&
		bytes.Contains(raw, []byte(`"download"`)) && !bytes.Contains(raw, []byte(`"error"`)) {
		t.Fatal("an interrupted object upload became downloadable", string(raw))
	}

	// A commit request cut off midway leaves the branch where it was.
	header, _ := json.Marshal(map[string]any{"key": "header", "value": map[string]any{"summary": "cut off", "description": ""}})
	file, _ := json.Marshal(map[string]any{"key": "file", "value": map[string]any{"path": "notes.txt", "content": "Y3V0IG9mZg==", "encoding": "base64"}})
	commitBody := append(append(append(header, '\n'), file...), '\n')
	cutOff("POST", "/huggingface/"+repo+"/api/models/demo/tiny/commit/main", "application/x-ndjson", "", commitBody, len(commitBody)+4096)
	if got := head(); got != commit1 {
		t.Fatal("an interrupted commit moved the branch", got)
	}

	// A full upload, then the daemon restarts.
	if out, err := hf(f.admin, "upload", "demo/tiny", filepath.Join(private, "v2"), ".", "--commit-message", "second weights"); err != nil {
		t.Fatal("upload v2", err, out)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-hf-restarted")
	downloads := 0
	exact := func(revision string, want map[string][]byte) {
		t.Helper()
		downloads++
		dir := filepath.Join(private, "downloads", strconv.Itoa(downloads))
		args := []string{"download", "demo/tiny", "--local-dir", dir}
		if revision != "" {
			args = append(args, "--revision", revision)
		}
		if out, err := hf(reader, args...); err != nil {
			t.Fatal("download after restart", revision, err, out)
		}
		for p, b := range want {
			if got, err := os.ReadFile(filepath.Join(dir, p)); err != nil || !bytes.Equal(got, b) {
				t.Fatal("downloaded bytes after restart", revision, p, err)
			}
		}
	}
	exact("", v2)
	exact(commit1, v1)
}
