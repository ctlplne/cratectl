//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock ORAS against a real cratectld process, as for npm above, with whole
// graphs: the hosted greeter is an index of an image with an SBOM attached,
// and the origin's words is an index of an image with two layers and an SBOM.
//
// A layer upload cut off midway publishes nothing, and a layer the origin
// breaks off is neither served nor kept. A second layer upload is half done
// when the daemon is killed. After the restart, with the origin down, ORAS
// copies both graphs through the group that reserves greeter, every blob
// exact, and the upload continues from the bytes the daemon had confirmed. A
// group that asks the origin first stops instead. The tag then moves to a new
// image, and the old one stays readable by its digest.
func TestOCISurviveDaemonRestartAndInterruptedTransfers(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	const tenant, manifestType, indexType = "oci-process", "application/vnd.oci.image.manifest.v1+json", "application/vnd.oci.image.index.v1+json"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-oci")
	reader := processReader(t, f, tenant, "oci-reader")

	// The origin's graph.
	type descriptor struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int    `json:"size"`
	}
	bodies := map[string][]byte{}
	blob := func(kind, media string, body []byte) descriptor {
		d := descriptor{media, "sha256:" + crypt.Digest(body), len(body)}
		bodies["/v2/words/app/"+kind+"/"+d.Digest] = body
		return d
	}
	encode := func(v any) []byte {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const layerType = "application/vnd.oci.image.layer.v1.tar"
	words, more := []byte(strings.Repeat("remote words\n", 4000)), []byte("more remote words\n")
	config := blob("blobs", "application/vnd.oci.image.config.v1+json", []byte(`{"architecture":"arm64","os":"linux"}`))
	layers := []descriptor{blob("blobs", layerType, words), blob("blobs", layerType, more)}
	image := blob("manifests", manifestType, encode(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "config": config, "layers": layers}))
	index := blob("manifests", indexType, encode(map[string]any{"schemaVersion": 2, "mediaType": indexType, "manifests": []descriptor{image}}))
	bodies["/v2/words/app/manifests/1.0.0"] = bodies["/v2/words/app/manifests/"+index.Digest]
	const sbomType = "application/vnd.cratectl.sbom"
	wordsSBOM := []byte(`{"spdxVersion":"SPDX-2.3","name":"words"}`)
	attached := blob("manifests", manifestType, encode(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "artifactType": sbomType, "subject": index,
		"config": blob("blobs", "application/vnd.oci.empty.v1+json", []byte("{}")), "layers": []descriptor{blob("blobs", "application/json", wordsSBOM)}}))
	referrers := func(manifests ...any) []byte {
		return encode(map[string]any{"schemaVersion": 2, "mediaType": indexType, "manifests": append([]any{}, manifests...)})
	}
	bodies["/v2/words/app/referrers/"+index.Digest] = referrers(map[string]any{"mediaType": manifestType, "digest": attached.Digest, "size": attached.Size, "artifactType": sbomType})
	bodies["/v2/words/app/referrers/"+image.Digest], bodies["/v2/words/app/referrers/"+attached.Digest] = referrers(), referrers()
	origin, mode := recoveryOrigin(t, bodies, layers[0].Digest)
	for _, repo := range []store.Repository{{Name: "pkgs", Mode: "hosted"},
		{Name: "remote", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin + "/v2/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}}},
		{Name: "all", Mode: "group", Settings: store.RepositorySettings{Members: []string{"remote", "pkgs"}, NamespaceOwners: map[string]string{"greeter/": "pkgs"}}},
		{Name: "remote-first", Mode: "group", Settings: store.RepositorySettings{Members: []string{"remote", "pkgs"}}}} {
		repo.Format, repo.Access = "oci", "tenant"
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}

	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, oras, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker"), "NO_PROXY=*", "no_proxy=*"}
		out, err := cmd.CombinedOutput()
		return strings.NewReplacer(f.admin, "[redacted]", reader, "[redacted]").Replace(string(out)), err
	}
	publish := func(args ...string) {
		t.Helper()
		if out, err := run(f.private, append(args, "--plain-http", "--username", "token", "--password", f.admin)...); err != nil {
			t.Fatal("oras", args[0], err, out)
		}
	}
	file := func(name string, body []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(f.private, name), body, 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	// pull copies a whole graph with its referrers into a fresh layout, where
	// every named blob must be exact. It is refused over the named text when
	// refused is set.
	pull := func(refused, why, reference string, blobs ...[]byte) {
		t.Helper()
		dir := t.TempDir()
		out, err := run(dir, "copy", "--recursive", "--from-plain-http", "--from-username", "token", "--from-password", reader, "--to-oci-layout", host+"/"+reference, "layout:copied")
		if refused != "" {
			if err == nil || !strings.Contains(out, refused) {
				t.Fatal(why, "want a refusal of", refused, err, out)
			}
			return
		}
		if err != nil {
			t.Fatal(why, err, out)
		}
		for _, body := range blobs {
			if !bytes.Equal(mustRead(t, filepath.Join(dir, "layout/blobs/sha256", crypt.Digest(body))), body) {
				t.Fatal(why, "wrong bytes")
			}
		}
	}
	call := func(method, address string, headers map[string]string, body []byte) (int, http.Header) {
		t.Helper()
		if strings.HasPrefix(address, "/") {
			address = reclaimPublicURL + address
		}
		r, err := http.NewRequestWithContext(t.Context(), method, address, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+f.admin)
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		response, err := f.client(time.Minute).Do(r)
		if err != nil {
			t.Fatal(method, address, err)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		return response.StatusCode, response.Header
	}
	begin := func() string {
		t.Helper()
		code, header := call("POST", "/v2/pkgs/greeter/app/blobs/uploads/", nil, nil)
		if code != http.StatusAccepted || header.Get("Location") == "" {
			t.Fatal("begin a layer upload", code)
		}
		return strings.TrimPrefix(header.Get("Location"), reclaimPublicURL)
	}
	stored := func(body []byte) int {
		t.Helper()
		code, _ := call("HEAD", "/v2/pkgs/greeter/app/blobs/sha256:"+crypt.Digest(body), nil, nil)
		return code
	}

	greeter, sbom := []byte(strings.Repeat("hosted greeter\n", 400)), []byte(`{"spdxVersion":"SPDX-2.3","name":"greeter"}`)
	publish("push", host+"/pkgs/greeter/app:image", file("greeter.txt", greeter)+":text/plain")
	publish("manifest", "index", "create", host+"/pkgs/greeter/app:1.0.0", "image")
	publish("attach", "--artifact-type", sbomType, host+"/pkgs/greeter/app:1.0.0", file("sbom.json", sbom)+":application/json")
	first := func() string {
		t.Helper()
		code, header := call("HEAD", "/v2/pkgs/greeter/app/manifests/1.0.0", map[string]string{"Accept": indexType + ", " + manifestType}, nil)
		if code != http.StatusOK {
			t.Fatal("the tag", code)
		}
		return header.Get("Docker-Content-Digest")
	}
	original := first()
	cut := []byte(strings.Repeat("cut off\n", 4000))
	interruptRequest(t, f, "PUT", begin()+"?digest=sha256:"+crypt.Digest(cut), "application/octet-stream", cut)
	if code := stored(cut); code != http.StatusNotFound {
		t.Fatal("an interrupted upload left a blob", code)
	}

	mode.Store(1)
	pull("502", "a layer the origin broke off", "all/words/app:1.0.0")
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	pull("", "after the origin recovered", "all/words/app:1.0.0", words, more, wordsSBOM)
	pull("", "through the group that asks the origin first", "remote-first/greeter/app:1.0.0", greeter, sbom)
	remembered := time.Now().Add(recoveryNegative)

	second := []byte(strings.Repeat("second greeter\n", 4000))
	half := len(second) / 2
	upload := begin()
	code, header := call("PATCH", upload, map[string]string{"Content-Type": "application/octet-stream", "Content-Range": fmt.Sprintf("0-%d", half-1)}, second[:half])
	if code != http.StatusAccepted {
		t.Fatal("the first half of a layer", code)
	}
	upload = strings.TrimPrefix(header.Get("Location"), reclaimPublicURL)

	_ = serve.Process.Kill()
	_ = serve.Wait()
	mode.Store(2)
	f.serve("cratectld-oci-restarted")
	// Every pull also asks for each manifest and layer itself, and those
	// requests fail at the origin too. That must not spoil the next pull.
	for range 3 {
		pull("", "the origin's graph after the restart with the origin down", "all/words/app:1.0.0", words, more, wordsSBOM)
	}
	pull("", "the hosted graph after the restart with the origin down", "all/greeter/app:1.0.0", greeter, sbom)
	time.Sleep(time.Until(remembered))
	pull("502", "an unreserved name with the origin down", "remote-first/greeter/app:1.0.0")

	code, header = call("GET", upload, nil, nil)
	if code != http.StatusNoContent || header.Get("Range") != fmt.Sprintf("0-%d", half-1) {
		t.Fatal("the half upload after the restart", code, header.Get("Range"))
	}
	code, header = call("PATCH", upload, map[string]string{"Content-Type": "application/octet-stream", "Content-Range": fmt.Sprintf("%d-%d", half, len(second)-1)}, second[half:])
	if code != http.StatusAccepted {
		t.Fatal("the second half of a layer", code)
	}
	if code, _ = call("PUT", strings.TrimPrefix(header.Get("Location"), reclaimPublicURL)+"?digest=sha256:"+crypt.Digest(second), nil, nil); code != http.StatusCreated {
		t.Fatal("finish the layer", code)
	}
	if code := stored(second); code != http.StatusOK {
		t.Fatal("the finished layer", code)
	}
	publish("push", host+"/pkgs/greeter/app:1.0.0", file("second.txt", second)+":text/plain")
	if first() == original {
		t.Fatal("the tag did not move")
	}
	pull("", "the moved tag", "all/greeter/app:1.0.0", second)
	pull("", "the first graph by its digest", "all/greeter/app@"+original, greeter, sbom)
}
