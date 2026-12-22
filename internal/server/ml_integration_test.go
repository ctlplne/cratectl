//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/mlrepo"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// frogmlDriver calls the stock FrogML SDK. The model files are inert text and
// nothing is imported or deserialized from them.
const frogmlDriver = `
import json, sys, frogml
from frogml.storage.frog_ml import FrogMLStorage, SerializationMetadata
import frogml.sdk.model_version.files as files
assert frogml.__version__ == "3.0.9"
request = json.load(sys.stdin)
op, repo, name, version, path = (request.get(k) for k in ("op", "repo", "name", "version", "path"))
space, _, entity = name.rpartition("/")
at = dict(repository=repo, namespace=space or None, version=version)
if op == "log":
    files.log_model(source_path=path, repository=repo, model_name=name, version=version, properties={"stage": "test"},
                    dependencies=request["dependencies"], code_dir=request["code"], predict_file=request["code"] + "/predict.py", parameters={"depth": 3}, metrics={"auc": 0.9}, register_in_jml=False)
elif op == "load":
    print(files.load_model(repository=repo, model_name=name, version=version, target_path=path))
elif op == "upload":
    kind = SerializationMetadata(framework="files", framework_version="", serialization_format="files", runtime="python", runtime_version="3")
    print(FrogMLStorage().upload_model_version(model_name=entity, model_path=path, model_type=kind, **at).version)
elif op == "download":
    FrogMLStorage().download_model_version(model_name=entity, target_path=path, **at)
elif op == "upload-dataset":
    FrogMLStorage().upload_dataset_version(dataset_name=entity, dataset_path=path, **at)
elif op == "download-dataset":
    FrogMLStorage().download_dataset_version(dataset_name=entity, target_path=path, **at)
elif op == "info":
    print("INFO " + json.dumps(files.get_model_info(repo, name, version)))
else:
    sys.exit("unknown operation")
`

type mlClient struct {
	t                *testing.T
	python, url, ca  string
	private, program string
	runs             int
}

func newMLClient(t *testing.T, url, ca string) *mlClient {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	c := &mlClient{t: t, url: url, ca: ca, python: filepath.Join(root, ".cache/cratectl-frogml-3.0.9/venv/bin/python"), private: t.TempDir()}
	if _, err := os.Stat(c.python); err != nil {
		t.Fatal("pinned stock FrogML 3.0.9 is required (scripts/ci/frogml/requirements.txt); integration never silently skips", err)
	}
	c.program = filepath.Join(c.private, "driver.py")
	if err := os.WriteFile(c.program, []byte(frogmlDriver), 0600); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *mlClient) try(token string, request map[string]any) (string, error) {
	c.t.Helper()
	c.runs++
	home := filepath.Join(c.private, "home-"+strconv.Itoa(c.runs))
	if err := os.Mkdir(home, 0700); err != nil {
		c.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.python, "-I", c.program)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "JF_URL=" + c.url, "JF_ACCESS_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "LANG=en_US.UTF-8"}
	if c.ca != "" {
		cmd.Env = append(cmd.Env, "REQUESTS_CA_BUNDLE="+c.ca)
	}
	var out bytes.Buffer
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = home, bytes.NewReader(mustJSON(c.t, request)), &out, &out
	err := cmd.Run()
	return strings.ReplaceAll(out.String(), token, "[redacted]"), err
}

func (c *mlClient) run(token string, request map[string]any) string {
	c.t.Helper()
	out, err := c.try(token, request)
	if err != nil {
		c.t.Fatal("frogml", request["op"], request["repo"], request["name"], request["version"], err, out)
	}
	return out
}

// source writes a model folder and returns it.
func (c *mlClient) source(files map[string]string) string {
	c.t.Helper()
	c.runs++
	dir := filepath.Join(c.private, "source-"+strconv.Itoa(c.runs))
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
			c.t.Fatal("model source", name, err)
		}
	}
	return dir
}

// expect downloads a version with op and checks its exact files, or that the
// client failed when files is nil.
func (c *mlClient) expect(step, op, token, repo, name, version string, files map[string]string) {
	c.t.Helper()
	c.runs++
	target := filepath.Join(c.private, "target-"+strconv.Itoa(c.runs))
	if err := os.Mkdir(target, 0700); err != nil {
		c.t.Fatal(err)
	}
	out, err := c.try(token, map[string]any{"op": op, "repo": repo, "name": name, "version": version, "path": target})
	if (err == nil) != (files != nil) {
		c.t.Fatal(step, err, out)
	}
	got := map[string]string{}
	filepath.WalkDir(target, func(p string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			rel, _ := filepath.Rel(target, p)
			got[rel] = string(mustRead(c.t, p))
		}
		return nil
	})
	if len(got) != len(files) {
		c.t.Fatal(step, "files", len(got), len(files), out)
	}
	for name, body := range files {
		if got[name] != body {
			c.t.Fatal(step, "bytes", name)
		}
	}
}

func mlWeights(label string) map[string]string {
	return map[string]string{"weights/layer one.bin": strings.Repeat(label+" weights\n", 4000), "config.json": `{"label":"` + label + `"}`, "tokens/empty.txt": ""}
}

func mlObject(name, body string) string {
	return "models/" + name + "/objects/" + crypt.Digest([]byte(body))
}

// Stock FrogML publishes models with dependencies, a namespaced model and a
// dataset, and loads exact bytes. Nothing is visible before its manifest, a
// manifest cannot claim bytes its publisher did not upload to the same model,
// a version never changes, and access, tenant, denial, retention and restore
// each reach the client.
func TestMLRepositoryWithStockFrogML(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "ml-neighbor")
	defer done()
	const repo = "models-team"
	restricted := store.Repository{Name: repo, Format: store.MLFormat, Mode: "hosted", Access: "restricted"}
	mavenRepositories(t, p.s, p.source, restricted, store.Repository{Name: "secret-models", Format: store.MLFormat, Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, p.s, p.replica, restricted)
	c := newMLClient(t, p.base, p.caFile)
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "ml-writer", "writer")
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "ml-reader", "reader")
	galleryGrant(t, p.s, p.source, repo, "ml-writer", true, true)
	one, two := mlWeights("one"), mlWeights("two")
	requirements := filepath.Join(c.source(map[string]string{"requirements.txt": "numpy==2.3.5\n"}), "requirements.txt")
	single := filepath.Join(c.source(map[string]string{"model.onnx": "one file\n"}), "model.onnx")
	c.run(writer, map[string]any{"op": "log", "repo": repo, "name": "logged", "version": "1.0.0", "path": single, "dependencies": []string{requirements},
		"code": c.source(map[string]string{"predict.py": "def predict(model, values, **kwargs):\n    return values\n"})})
	c.run(writer, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.0.0", "path": c.source(one)})
	c.run(writer, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.1.0", "path": c.source(two)})
	c.run(writer, map[string]any{"op": "upload", "repo": repo, "name": "risk/fraud", "version": "1.0.0", "path": c.source(two)})
	c.run(writer, map[string]any{"op": "upload-dataset", "repo": repo, "name": "transactions", "version": "2026.12", "path": c.source(map[string]string{"rows.csv": "a,b\n1,2\n"})})

	c.expect("without a grant", "load", reader, repo, "fraud", "1.0.0", nil)
	galleryGrant(t, p.s, p.source, repo, "ml-reader", true, false)
	c.expect("a model", "load", reader, repo, "fraud", "1.0.0", one)
	c.expect("a namespaced model", "download", reader, repo, "risk/fraud", "1.0.0", two)
	c.expect("a dataset", "download-dataset", reader, repo, "transactions", "2026.12", map[string]string{"rows.csv": "a,b\n1,2\n"})
	c.expect("a logged file", "load", reader, repo, "logged", "1.0.0", map[string]string{"model.onnx": "one file\n"})
	info := c.run(reader, map[string]any{"op": "info", "repo": repo, "name": "logged", "version": "1.0.0"})
	for _, want := range []string{`"dependency_artifacts"`, `"code_artifacts"`, `"stage": "test"`, `"auc": "0.9"`, `"framework": "files"`, "requirements.txt"} {
		if !strings.Contains(info, want) {
			t.Fatal("model information lost", want, info)
		}
	}
	if out, err := c.try(reader, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "2.0.0", "path": c.source(one)}); err == nil {
		t.Fatal("a reader published", out)
	}
	if out, err := c.try(writer, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.0.0", "path": c.source(two)}); err == nil || !strings.Contains(out, "409") {
		t.Fatal("a published version changed", out)
	}
	generated := strings.TrimSpace(c.run(writer, map[string]any{"op": "upload", "repo": repo, "name": "drafts", "path": c.source(one)}))
	generated = generated[strings.LastIndex(generated, "\n")+1:]
	c.expect("a generated version", "download", reader, repo, "drafts", generated, one)

	// Uploaded bytes stay invisible until their manifest, and a manifest
	// names only bytes uploaded to its own model in its own repository.
	request := func(code int, token, method, path, body string, headers ...string) string {
		t.Helper()
		w := galleryRequest(p.s, token, method, path, []byte(body), headers...)
		if w.Code != code {
			t.Fatal(method, path, w.Code, code, w.Body.String())
		}
		return w.Body.String()
	}
	const hidden = "secret weights"
	digest := crypt.Digest([]byte(hidden))
	upload := func(repo, name string) string {
		return fmt.Sprintf("/artifactory/%s/models/%s/tmp/9.0/%d/", repo, name, time.Now().UnixMilli())
	}
	request(201, p.sourceOwner, "PUT", upload("secret-models", "fraud")+"files/w.bin", hidden)
	commit := func(code int, repo, name string) {
		t.Helper()
		manifest := `{"created_date":"2026-12-22T06:41:10","model_format":{"framework":"files","framework_version":"","serialization_format":"files","runtime":"python","runtime_version":"3"},"model_artifacts":[{"artifact_path":"w.bin","size":14,"checksums":{"sha2":"` + digest + `"}}]}`
		body := "--b\r\nContent-Disposition: form-data; name=\"modelManifest\"; filename=\"modelManifest\"\r\n\r\n" + manifest + "\r\n--b\r\nContent-Disposition: form-data; name=\"additionalData\"; filename=\"additionalData\"\r\n\r\nnull\r\n--b--\r\n"
		request(code, writer, "PUT", fmt.Sprintf("/artifactory/api/machinelearning/%s/model/entity-manifest/%s/9.0/%d", repo, name, time.Now().UnixMilli()), body, "Content-Type", "multipart/form-data; boundary=b")
	}
	for _, name := range []string{"fraud", "risk/fraud"} {
		request(404, writer, "PUT", upload(repo, name)+"files/w.bin", "", "X-Checksum-Deploy", "true", "X-Checksum-Sha256", digest)
		commit(422, repo, name)
	}
	request(201, writer, "PUT", upload(repo, "fraud")+"files/w.bin", hidden)
	request(422, writer, "PUT", upload(repo, "fraud")+"files/w.bin", "other bytes", "X-Checksum-Sha256", digest)
	request(404, reader, "GET", "/artifactory/"+repo+"/models/fraud/9.0/files/w.bin", "")
	request(404, reader, "GET", "/artifactory/"+repo+"/models/fraud/objects/"+digest, "")
	request(201, writer, "PUT", upload(repo, "fraud")+"files/w.bin", "", "X-Checksum-Deploy", "true", "X-Checksum-Sha256", digest)
	commit(422, repo, "risk/fraud")
	commit(201, repo, "fraud")
	c.expect("the committed version", "load", reader, repo, "fraud", "9.0", map[string]string{"w.bin": hidden})
	request(409, writer, "PUT", "/artifactory/"+repo+"/models/fraud/tmp/9.1/1/files/w.bin", hidden)
	request(400, writer, "PUT", upload(repo, "fraud")+"files/..%2fw.bin", hidden)

	// The same coordinates in another tenant are its own.
	other := mlWeights("neighbor")
	c.run(p.replicaAdmin, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.0.0", "path": c.source(other)})
	c.expect("the other tenant", "download", p.replicaAdmin, repo, "fraud", "1.0.0", other)
	c.expect("this tenant beside it", "load", reader, repo, "fraud", "1.0.0", one)

	// One denied file withholds its whole version and no other.
	const weights = "weights/layer one.bin"
	galleryDecide(t, p.s, p.source, repo, mlObject("fraud", two[weights]), []byte(two[weights]), "denied")
	c.expect("a version with a denied file", "load", reader, repo, "fraud", "1.1.0", nil)
	request(403, reader, "GET", "/artifactory/"+repo+"/models/fraud/1.1.0/files/config.json", "")
	c.expect("another version", "load", reader, repo, "fraud", "1.0.0", one)
	galleryDecide(t, p.s, p.source, repo, mlObject("fraud", two[weights]), []byte(two[weights]), "allowed")
	c.expect("after the denial", "load", reader, repo, "fraud", "1.1.0", two)

	if found := request(200, reader, "GET", "/api/v1/search?format=ml-repository&package=risk/fraud&version=1.0.0", ""); !strings.Contains(found, "models/risk/fraud/1.0.0/model-manifest.json") || strings.Contains(found, "models/fraud/") {
		t.Fatal("search", found)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	first := mlrepo.Entity{Kind: "model", Name: "fraud", Version: "1.0.0"}.ManifestPath()
	if progress["retired"] != int64(2) || items[first].Status != "eligible" || items["models/risk/fraud/1.0.0/model-manifest.json"].Status != "newest" {
		t.Fatal("retention", progress, items)
	}
	c.expect("a retired version", "load", reader, repo, "fraud", "1.0.0", nil)
	c.expect("the kept version", "load", reader, repo, "fraud", "9.0", map[string]string{"w.bin": hidden})
	restoreRetired(t, p.s, p.sourceOwner, repo, items[first])
	c.expect("a restored version", "load", reader, repo, "fraud", "1.0.0", one)
	if err := store.Revoke(t.Context(), p.ownerDSN, reader); err != nil {
		t.Fatal(err)
	}
	c.expect("a revoked credential", "load", reader, repo, "fraud", "1.0.0", nil)
}

// A group serves each model from the first member that ever published it. A
// denial or a missing grant there never releases another member's copy.
func TestMLGroupFailsClosedWithStockFrogML(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "ml-group-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "ml-first", Format: store.MLFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "ml-second", Format: store.MLFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "ml-all", Format: store.MLFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"ml-first", "ml-second"}}})
	c := newMLClient(t, p.base, p.caFile)
	first, second := mlWeights("first"), mlWeights("second")
	c.run(p.sourceOwner, map[string]any{"op": "upload", "repo": "ml-first", "name": "fraud", "version": "1.0", "path": c.source(first)})
	for _, name := range []string{"fraud", "churn"} {
		for _, version := range []string{"1.0", "2.0"} {
			c.run(p.sourceOwner, map[string]any{"op": "upload", "repo": "ml-second", "name": name, "version": version, "path": c.source(second)})
		}
	}
	reader := provisionReader(t, p, "ml-group-reader")
	galleryGrant(t, p.s, p.source, "ml-first", "ml-group-reader", true, false)
	c.expect("the owner's model", "load", reader, "ml-all", "fraud", "1.0", first)
	c.expect("another member's model", "load", reader, "ml-all", "churn", "2.0", second)
	c.expect("a version only the second member has", "load", reader, "ml-all", "fraud", "2.0", nil)
	if out, err := c.try(p.sourceOwner, map[string]any{"op": "upload", "repo": "ml-all", "name": "new", "version": "1.0", "path": c.source(first)}); err == nil {
		t.Fatal("a group accepted a publication", out)
	}
	config := first["config.json"]
	galleryDecide(t, p.s, p.source, "ml-first", mlObject("fraud", config), []byte(config), "denied")
	c.expect("denied at the owner", "load", reader, "ml-all", "fraud", "1.0", nil)
	galleryDecide(t, p.s, p.source, "ml-first", mlObject("fraud", config), []byte(config), "allowed")
	c.expect("after the denial", "load", reader, "ml-all", "fraud", "1.0", first)
	galleryGrant(t, p.s, p.source, "ml-first", "ml-group-reader", false, false)
	c.expect("without a grant at the owner", "load", reader, "ml-all", "fraud", "1.0", nil)
}

// Two installations: a replica and a proxy of the source repository. The
// replica follows a denial and its reversal. The proxy serves its cache
// through an outage, refuses corrupt bytes and applies its own decisions.
func TestMLReplicationAndProxyAcrossInstallationsWithStockFrogML(t *testing.T) {
	p, done := newReplicationPairOn(t, "ml-far", false, true)
	defer done()
	const repo = "ml-shared"
	p.repositories(repo, store.MLFormat)
	c := newMLClient(t, p.rbase, "")
	one, two := mlWeights("one"), mlWeights("two")
	publish := func(version string, files map[string]string) {
		t.Helper()
		mlPublishDirect(t, p.s, p.sourceOwner, repo, "fraud", version, files)
	}
	publish("1.0", one)
	if got := p.replicate(repo); got["copied"] != 4 {
		t.Fatal("first pass", got)
	}
	c.expect("from the replica", "load", p.replicaReader, repo, "fraud", "1.0", one)
	if out, err := c.try(p.replicaAdmin, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "3.0", "path": c.source(two)}); err == nil {
		t.Fatal("the replica accepted a publication", out)
	}
	weights := one["weights/layer one.bin"]
	galleryDecide(t, p.s, p.source, repo, mlObject("fraud", weights), []byte(weights), "denied")
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	c.expect("withdrawn at the source", "load", p.replicaReader, repo, "fraud", "1.0", nil)
	galleryDecide(t, p.s, p.source, repo, mlObject("fraud", weights), []byte(weights), "allowed")
	if got := p.replicate(repo); got["restored"] != 1 {
		t.Fatal("restoring pass", got)
	}
	c.expect("restored at the source", "load", p.replicaReader, repo, "fraud", "1.0", one)

	publish("2.0", two)
	feed := galleryToken(t, p.ownerDSN, p.source.Tenant, "ml-origin-reader", "reader")
	origin := "/artifactory/" + repo + "/"
	p.rs.UpstreamCredentials[p.replica.Tenant+"/ml-origin"] = UpstreamCredential{AllowedURL: p.base + origin, Value: feed}
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "ml-mirror", Format: store.MLFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + origin, Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "ml-origin"},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1}}})
	var mode, foreign atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, origin) || r.Header.Get("Authorization") != "Bearer "+feed {
			foreign.Add(1)
		}
		switch {
		case mode.Load() == 1:
			w.WriteHeader(503)
			return true
		case mode.Load() == 2 && strings.Contains(r.URL.Path, "/files/"):
			w.Write([]byte("tampered"))
			return true
		}
		// The registry answers no-cache; let this origin allow a short life.
		w = &mlCacheable{ResponseWriter: w}
		p.s.ServeHTTP(w, r)
		return true
	}
	p.intercept.Store(&watch)
	mode.Store(2)
	c.expect("tampered files", "load", p.replicaReader, "ml-mirror", "fraud", "2.0", nil)
	mode.Store(0)
	time.Sleep(1500 * time.Millisecond)
	c.expect("through the proxy", "load", p.replicaReader, "ml-mirror", "fraud", "2.0", two)
	mode.Store(1)
	time.Sleep(1500 * time.Millisecond)
	c.expect("during an outage", "load", p.replicaReader, "ml-mirror", "fraud", "2.0", two)
	c.expect("an uncached version during an outage", "load", p.replicaReader, "ml-mirror", "fraud", "1.0", nil)
	config := "models/fraud/2.0/files/config.json"
	galleryDecide(t, p.rs, p.replica, "ml-mirror", config, []byte(two["config.json"]), "denied")
	c.expect("a local denial", "load", p.replicaReader, "ml-mirror", "fraud", "2.0", nil)
	galleryDecide(t, p.rs, p.replica, "ml-mirror", config, []byte(two["config.json"]), "allowed")
	mode.Store(0)
	c.expect("after the outage", "load", p.replicaReader, "ml-mirror", "fraud", "1.0", one)
	if foreign.Load() != 0 {
		t.Fatal("a request left the configured upstream or its credential", foreign.Load())
	}
}

type mlCacheable struct{ http.ResponseWriter }

func (w *mlCacheable) WriteHeader(code int) {
	w.Header().Set("Cache-Control", "max-age=1")
	w.ResponseWriter.WriteHeader(code)
}

// mlPublishDirect commits a version over the protocol without the client.
func mlPublishDirect(t *testing.T, s *Server, token, repo, name, version string, files map[string]string) {
	t.Helper()
	base := fmt.Sprintf("/artifactory/%s/models/%s/tmp/%s/%d/files/", repo, name, version, time.Now().UnixMilli())
	var list []map[string]any
	for path, body := range files {
		if w := galleryRequest(s, token, "PUT", base+strings.ReplaceAll(path, " ", "%20"), []byte(body)); w.Code != 201 {
			t.Fatal("upload", path, w.Code, w.Body.String())
		}
		list = append(list, map[string]any{"artifact_path": path, "size": len(body), "checksums": map[string]string{"sha2": crypt.Digest([]byte(body))}})
	}
	manifest := string(mustJSON(t, map[string]any{"created_date": "2026-12-22T06:41:10", "model_artifacts": list,
		"model_format": map[string]string{"framework": "files", "framework_version": "", "serialization_format": "files", "runtime": "python", "runtime_version": "3"}}))
	body := "--b\r\nContent-Disposition: form-data; name=\"modelManifest\"\r\n\r\n" + manifest + "\r\n--b\r\nContent-Disposition: form-data; name=\"additionalData\"\r\n\r\nnull\r\n--b--\r\n"
	w := galleryRequest(s, token, "PUT", fmt.Sprintf("/artifactory/api/machinelearning/%s/model/entity-manifest/%s/%s/%d", repo, name, version, time.Now().UnixMilli()), []byte(body), "Content-Type", "multipart/form-data; boundary=b")
	if w.Code != 201 {
		t.Fatal("commit", name, version, w.Code, w.Body.String())
	}
}

// Stock FrogML against a real cratectld process: a file cut off midway is not
// stored, so its manifest is refused; a killed and restarted daemon serves
// the published versions with their exact bytes.
func TestMLSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	const tenant, repo = "ml-process", "models"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-ml")
	if code, out := f.request("POST", "/api/v1/repositories", "ml-process-repository", map[string]any{"name": repo, "format": store.MLFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the repository", string(out))
	}
	reader := processReader(t, f, tenant, "ml-reader")
	c := newMLClient(t, reclaimPublicURL, "")
	one, two := mlWeights("one"), mlWeights("two")
	c.run(f.admin, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.0", "path": c.source(one)})
	weights := two["weights/layer one.bin"]
	interruptUpload(t, f, fmt.Sprintf("/artifactory/%s/models/fraud/tmp/2.0/%d/files/weights.bin", repo, time.Now().UnixMilli()), []byte(weights))
	manifest := `{"created_date":"2026-12-22T06:41:10","model_format":{"framework":"files","framework_version":"","serialization_format":"files","runtime":"python","runtime_version":"3"},"model_artifacts":[{"artifact_path":"weights.bin","size":` + strconv.Itoa(len(weights)) + `,"checksums":{"sha2":"` + crypt.Digest([]byte(weights)) + `"}}]}`
	body := "--b\r\nContent-Disposition: form-data; name=\"modelManifest\"\r\n\r\n" + manifest + "\r\n--b\r\nContent-Disposition: form-data; name=\"additionalData\"\r\n\r\nnull\r\n--b--\r\n"
	req, err := http.NewRequestWithContext(t.Context(), "PUT", fmt.Sprintf("%s/artifactory/api/machinelearning/%s/model/entity-manifest/fraud/2.0/%d", reclaimPublicURL, repo, time.Now().UnixMilli()), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.admin)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 422 {
		t.Fatal("a manifest named an interrupted upload", res.StatusCode)
	}
	c.expect("the refused version", "load", reader, repo, "fraud", "2.0", nil)
	c.run(f.admin, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "2.0", "path": c.source(two)})
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-ml-restarted")
	c.expect("after the restart", "load", reader, repo, "fraud", "2.0", two)
	c.expect("the earlier version", "load", reader, repo, "fraud", "1.0", one)
	if out, err := c.try(f.admin, map[string]any{"op": "upload", "repo": repo, "name": "fraud", "version": "1.0", "path": c.source(two)}); err == nil {
		t.Fatal("a published version changed after the restart", out)
	}
}

// Promotion copies a version's manifest and every file it names; the stage
// serves exactly what was approved, and a newer build stays where it was.
func TestReleasesPromoteMLVersionsWithStockFrogML(t *testing.T) {
	const builds, prod = "ml-builds", "ml-prod"
	f, done := newReleaseFixtureWith(t, "ml-releases", store.MLFormat, builds, prod, true)
	defer done()
	c := newMLClient(t, f.p.base, f.p.caFile)
	one, two := mlWeights("one"), mlWeights("two")
	for version, files := range map[string]map[string]string{"1.0": one, "1.1": two} {
		c.run(f.builder, map[string]any{"op": "upload", "repo": builds, "name": "fraud", "version": version, "path": c.source(files)})
	}
	c.expect("before promotion", "load", f.reader, prod, "fraud", "1.0", nil)
	created := f.release("fraud", "1.0.0", mlrepo.Entity{Kind: "model", Name: "fraud", Version: "1.0"}.ManifestPath())
	if len(created.Manifest) != 4 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("fraud", "1.0.0")
	c.expect("after promotion", "load", f.reader, prod, "fraud", "1.0", one)
	c.expect("a build that was not promoted", "load", f.reader, prod, "fraud", "1.1", nil)
}

// The machine learning template, copied from the console in stock Chromium,
// works as written once its placeholders are filled: its publication section
// logs a model file with a writer's token and its first section loads it with
// a reader's.
func TestClientConfigurationMLTemplateWorksWithStockFrogML(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "ml-template-other")
	defer done()
	p.s.PublicURL = p.base
	const repo = "ml-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.MLFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "template-writer", "writer")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	consume, publish, ok := strings.Cut(template, "\n# Publish")
	address, _, ok2 := strings.Cut(consume, "export JF_ACCESS_TOKEN")
	if !ok || !ok2 {
		t.Fatal("the template lost a section", template)
	}
	c := newMLClient(t, p.base, p.caFile)
	home := c.source(map[string]string{"net.onnx": "inert weights\n"})
	shell := func(script, token, placeholder string) {
		t.Helper()
		for _, want := range []string{placeholder, `"MODEL"`, `"VERSION"`} {
			if !strings.Contains(script, want) {
				t.Fatal("the template has no placeholder", want, script)
			}
		}
		script = strings.NewReplacer(placeholder, token, "MODEL_FILE", "net.onnx", `"MODEL"`, `"net"`, `"VERSION"`, `"1.0"`).Replace(script)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-euc", script)
		cmd.Dir = home
		cmd.Env = []string{"PATH=" + filepath.Dir(c.python) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "REQUESTS_CA_BUNDLE=" + p.caFile, "NO_PROXY=*", "no_proxy=*", "LANG=en_US.UTF-8"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("template section", err, strings.ReplaceAll(string(out), token, "[redacted]"))
		}
	}
	shell(address+"#"+publish, writer, "WRITER_TOKEN")
	shell(consume, reader, "READER_TOKEN")
	if got := string(mustRead(t, filepath.Join(home, "model", "net.onnx"))); got != "inert weights\n" {
		t.Fatal("loaded model", got)
	}
}
