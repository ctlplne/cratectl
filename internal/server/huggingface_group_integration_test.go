//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Two hosted members publish the same Hub repository with different bytes,
// and the second also publishes another repository. Stock hf downloads
// through the group: the shared repository comes from the first member, the
// other from the second. A denial in the owning member never falls through to
// the lower member's bytes, a reader without a member grant is refused, and
// uploads to the group are refused.
func TestHuggingFaceGroupServesEachRepositoryFromItsOwnerWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "hf-group-other")
	defer done()
	ctx := context.Background()
	const first, second, group = "team-a", "team-b", "hub-group"
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: first, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: second, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: group, Format: store.HuggingFaceFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{first, second}}})
	reader := provisionReader(t, p, "hf-group-reader")
	private := t.TempDir()
	runs := 0
	hf := func(endpoint, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + p.base + "/huggingface/" + endpoint, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	publish := func(member, id string, files map[string][]byte) {
		t.Helper()
		dir := filepath.Join(private, "src", member, id)
		for name, body := range files {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, body, 0600) != nil {
				t.Fatal("model file", name, err)
			}
		}
		if out, err := hf(member, p.sourceOwner, "repos", "create", id, "--repo-type", "model"); err != nil {
			t.Fatal("repos create", member, id, err, out)
		}
		if out, err := hf(member, p.sourceOwner, "upload", id, dir, ".", "--commit-message", "publish "+id); err != nil {
			t.Fatal("upload", member, id, err, out)
		}
	}
	tinyA := map[string][]byte{"config.json": []byte(`{"team": "a"}` + "\n"), "weights/model.safetensors": hfBytes(11, 200<<10)}
	tinyB := map[string][]byte{"config.json": []byte(`{"team": "b"}` + "\n"), "weights/model.safetensors": hfBytes(13, 200<<10)}
	other := map[string][]byte{"config.json": []byte(`{"team": "b", "model": "other"}` + "\n")}
	publish(first, "demo/tiny", tinyA)
	publish(second, "demo/tiny", tinyB)
	publish(second, "demo/other", other)
	downloads := 0
	download := func(token, id string) (string, string, error) {
		downloads++
		dir := filepath.Join(private, "download", strconv.Itoa(downloads))
		out, err := hf(group, token, "download", id, "--local-dir", dir)
		return dir, out, err
	}
	same := func(dir string, files map[string][]byte) {
		t.Helper()
		for name, body := range files {
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, body) {
				t.Fatal("group bytes differ", name, err)
			}
		}
	}
	dir, out, err := download(p.sourceOwner, "demo/tiny")
	if err != nil {
		t.Fatal("download the shared repository", err, out)
	}
	same(dir, tinyA)
	dir, out, err = download(p.sourceOwner, "demo/other")
	if err != nil {
		t.Fatal("download the second member's repository", err, out)
	}
	same(dir, other)
	if out, err := hf(group, p.sourceOwner, "upload", "demo/tiny", filepath.Join(private, "src", first, "demo/tiny"), ".", "--commit-message", "into a group"); err == nil {
		t.Fatal("upload to a group accepted", out)
	}
	// A reader without a grant on the restricted member is refused.
	if _, out, err := download(reader, "demo/tiny"); err == nil {
		t.Fatal("a reader without a member grant downloaded through the group", out)
	}

	// Denying the owning member's weights moves its main back; the group
	// never substitutes the lower member's weights or config.
	prefix, _ := store.HFPrefix("model", "demo/tiny")
	weights := store.HFObjectPath(prefix, crypt.Digest(tinyA["weights/model.safetensors"]))
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, first, weights, crypt.Digest(tinyA["weights/model.safetensors"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dir, out, err = download(p.sourceOwner, "demo/tiny")
	if err != nil {
		t.Fatal("download after the owner's denial", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "weights", "model.safetensors")); err == nil {
		t.Fatal("the group served weights after the owner's denial")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "config.json")); bytes.Equal(got, tinyB["config.json"]) {
		t.Fatal("the group fell through to the lower member")
	}
}

// provisionReader creates a reader in the source tenant.
func provisionReader(t *testing.T, p *replicationPair, actor string) string {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return token
}
