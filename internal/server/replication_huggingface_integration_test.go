//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock hf (huggingface_hub) creates a model repository and uploads inline
// and LFS files to a source tenant; a replica in another tenant pulls the
// repository's commits and objects, and stock hf downloads every file from
// the replica with the source's exact bytes. The replica refuses uploads,
// and a source denial of the weights moves the replica's branch back.
func TestReplicationPullsHuggingFaceModelsWithStockHF(t *testing.T) {
	replicationHuggingFaceJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsHuggingFaceModelsWithStockHF(t *testing.T) {
	replicationHuggingFaceJourney(t, true)
}

func replicationHuggingFaceJourney(t *testing.T, installations bool) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "hf-replica", false, installations)
	defer done()
	const repo = "models"
	p.repositories(repo, store.HuggingFaceFormat)
	private := t.TempDir()
	runs := 0
	hf := func(token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		endpoint := p.base
		if token == p.replicaReader || token == p.replicaAdmin {
			endpoint = p.rbase
		}
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + endpoint + "/huggingface/" + repo, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := hf(p.sourceOwner, "version"); err != nil {
		t.Fatal("hf version", err, out)
	} else {
		t.Log("stock", strings.Join(strings.Fields(out), " "))
	}
	files := map[string][]byte{"config.json": []byte(`{"layers": 2}` + "\n"), "README.md": []byte("# demo/tiny\n"), "weights/model.safetensors": hfBytes(3, 200<<10)}
	for name, body := range files {
		path := filepath.Join(private, "model", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, body, 0600) != nil {
			t.Fatal("model file", name, err)
		}
	}
	if out, err := hf(p.sourceOwner, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	if out, err := hf(p.sourceOwner, "upload", "demo/tiny", filepath.Join(private, "model"), ".", "--commit-message", "replicated weights"); err != nil {
		t.Fatal("upload", err, out)
	}
	if got := p.replicate(repo); got["copied"] < 3 {
		t.Fatal("first pass", got)
	}
	downloads := 0
	download := func() (string, string, error) {
		downloads++
		dir := filepath.Join(private, "download", strconv.Itoa(downloads))
		out, err := hf(p.replicaReader, "download", "demo/tiny", "--local-dir", dir)
		return dir, out, err
	}
	dir, out, err := download()
	if err != nil {
		t.Fatal("download from the replica", err, out)
	}
	for name, body := range files {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, body) {
			t.Fatal("replica bytes differ", name, err)
		}
	}
	if out, err := hf(p.replicaAdmin, "upload", "demo/tiny", filepath.Join(private, "model"), ".", "--commit-message", "into a replica"); err == nil {
		t.Fatal("upload to a replica accepted", out)
	}

	// A source denial of the weights withdraws them from the replica.
	weights := ""
	for path, digest := range p.artifacts(repo) {
		if digest != "" && strings.HasSuffix(path, "objects/"+crypt.Digest(files["weights/model.safetensors"])) {
			p.deny(repo, path, digest)
			weights = path
		}
	}
	if weights == "" {
		t.Fatal("source holds no weights object", p.artifacts(repo))
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	// The branch moves back to the last commit whose bytes are all
	// consumable, so the replica no longer serves the withdrawn weights.
	after, out, err := download()
	if err != nil {
		t.Fatal("download after the withdrawal", err, out)
	}
	if _, err := os.Stat(filepath.Join(after, "weights", "model.safetensors")); err == nil {
		t.Fatal("downloaded weights withdrawn at the source")
	}
}
