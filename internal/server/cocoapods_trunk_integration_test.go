//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock CocoaPods 1.17.0 publishes with pod trunk push to a hosted
// repository's trunk endpoint, named by TRUNK_SCHEME_AND_HOST, with a
// cratectl token in COCOAPODS_TRUNK_TOKEN (ADR 0207). Once the archive is
// uploaded, pod trunk push lints the podspec against it, building it where
// Xcode is present, publishes it and prints its receipt, and stock pod
// install installs the pod hosted and through a group. A writer reads back
// its unpublished archive for that lint; a reader sees the version only once
// it is published, and its push is refused, as are a podspec whose archive
// is missing, a changed podspec for a published version and a push to a
// group; the receipt location reads without credentials, and a tampered one
// is refused. The pushed pod is then found by tenant search, copied by a
// replica in another tenant that serves pod install, and retired, which
// fences installs, and restored.
func TestCocoaPodsTrunkPushWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-trunk-other")
	defer done()
	const repo, group = "pods-trunk", "pods-trunk-all"
	// The hosted repository has a replica of the same name in another tenant.
	p.repositories(repo, store.CocoaPodsFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: group, Format: store.CocoaPodsFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	reader := provisionReader(t, p, "pod-trunk-reader")
	private := t.TempDir()
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: private}
	archivePath := func(version string) string {
		return "/cocoapods/" + repo + "/pods/TrunkKit/" + version + "/TrunkKit-" + version + ".tar.gz"
	}
	archive := podArchive(t, "TrunkKit", "public enum TrunkKit { public static let greeting = \"Hello from a trunk push\" }\n")
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", archivePath("1.0.0"), string(archive)); w.Code != 201 {
		t.Fatal("upload the archive", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, reader, "GET", archivePath("1.0.0"), ""); w.Code != 404 {
		t.Fatal("a reader read an unpublished version's archive", w.Code)
	}
	// spec is TrunkKit's podspec, its source the uploaded archive, which
	// pod trunk push downloads to lint it.
	spec := func(version, summary string) []byte {
		var fields map[string]any
		_ = json.Unmarshal(podSpecJSON("TrunkKit", version, nil), &fields)
		fields["source"] = map[string]string{"http": p.base + archivePath(version), "type": "tgz"}
		fields["summary"] = summary
		// CocoaPods unpacks an archive's single top-level directory, and a
		// macOS pod lints without a simulator.
		fields["source_files"] = "Sources/**/*.swift"
		fields["platforms"] = map[string]string{"osx": "11.0"}
		raw, _ := json.Marshal(fields)
		return raw
	}
	runs := 0
	push := func(token string, raw []byte) (string, error) {
		t.Helper()
		runs++
		dir := filepath.Join(private, "push-"+strconv.Itoa(runs))
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine 127.0.0.1 login token password "+token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "TrunkKit.podspec.json")
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(pod, "trunk", "push", file, "--allow-warnings", "--skip-tests", "--no-ansi")
		cmd.Dir = dir
		// CRATECTL_POD_PATH, when set, is the PATH pod lints with, for a
		// workstation whose Xcode cannot build: without xcodebuild, CocoaPods
		// lints without compiling, as it does on Linux.
		path := "/usr/bin:/bin:/opt/homebrew/bin"
		if override := os.Getenv("CRATECTL_POD_PATH"); override != "" {
			path = override
		}
		cmd.Env = []string{"PATH=" + path, "HOME=" + home, "LANG=en_US.UTF-8", "CP_HOME_DIR=" + filepath.Join(dir, "cocoapods"),
			"COCOAPODS_DISABLE_STATS=true", "TRUNK_SCHEME_AND_HOST=" + p.base + "/cocoapods/" + repo + "/trunk", "COCOAPODS_TRUNK_TOKEN=" + token}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := push(p.sourceOwner, spec("1.0.0", "TrunkKit for tests"))
	if err != nil || !strings.Contains(out, "TrunkKit (1.0.0) successfully published") {
		t.Fatal("pod trunk push", err, out)
	}
	// The lint's notes and warnings say whether it compiled the pod.
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, "NOTE") || strings.Contains(line, "WARN") || strings.Contains(line, "Skipping") || strings.Contains(line, "successfully published") {
			t.Log(strings.TrimSpace(line))
		}
	}
	// A reader can lint the published version but not push it.
	if out, err := push(reader, spec("1.0.0", "TrunkKit for tests")); err == nil || !strings.Contains(out, "writer or administrator token is required") {
		t.Fatal("a reader's pod trunk push was not refused for its authority", err, out)
	}
	for _, source := range []string{repo, group} {
		if lock, err := e.installFor("osx", "11.0", p.base+"/cocoapods/"+source+"/", reader, map[string]string{"TrunkKit": "1.0.0"}); err != nil || !strings.Contains(lock, "TrunkKit (1.0.0)") {
			t.Fatal("pod install of the pushed pod", source, err, lock)
		}
	}

	// The pushed pod is a hosted pod like any other: tenant search finds it,
	// the replica in another tenant copies it and serves pod install, and
	// retiring it fences installs until it is restored.
	const podspecPath = "pods/TrunkKit/1.0.0/TrunkKit.podspec.json"
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=TrunkKit", ""); w.Code != 200 || !strings.Contains(w.Body.String(), podspecPath) {
		t.Fatal("search for the pushed pod", w.Code, w.Body.String())
	}
	if got := p.replicate(repo); got["copied"] < 2 {
		t.Fatal("replication of the pushed pod", got)
	}
	if lock, err := e.installFor("osx", "11.0", p.base+"/cocoapods/"+repo+"/", p.replicaReader, map[string]string{"TrunkKit": "1.0.0"}); err != nil || !strings.Contains(lock, "TrunkKit (1.0.0)") {
		t.Fatal("pod install of the pushed pod from the replica", err, lock)
	}
	ctx := context.Background()
	state, err := p.s.DB.ArtifactState(ctx, p.source, repo, podspecPath)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/" + repo + "/artifacts/lifecycle"
	retire := store.ArtifactStateRequest{Path: podspecPath, Digest: state.Digest, Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the pushed pod"}
	if w := api("PUT", endpoint, retire, "trunk-pod-delete"); w.Code != 200 {
		t.Fatal("retire the pushed pod", w.Code, w.Body.String())
	}
	if out, err := e.installFor("osx", "11.0", p.base+"/cocoapods/"+repo+"/", reader, map[string]string{"TrunkKit": "1.0.0"}); err == nil {
		t.Fatal("installed a retired pushed pod", out)
	}
	if state, err = p.s.DB.ArtifactState(ctx, p.source, repo, podspecPath); err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	retire.Action, retire.ExpectedRevision, retire.Reason = "restore", state.Revision, "Return the pushed pod"
	if w := api("PUT", endpoint, retire, "trunk-pod-restore"); w.Code != 200 {
		t.Fatal("restore the pushed pod", w.Code, w.Body.String())
	}
	if lock, err := e.installFor("osx", "11.0", p.base+"/cocoapods/"+repo+"/", reader, map[string]string{"TrunkKit": "1.0.0"}); err != nil || !strings.Contains(lock, "TrunkKit (1.0.0)") {
		t.Fatal("pod install after restoring the pushed pod", err, lock)
	}

	// The endpoint refuses what a push cannot publish.
	trunk := func(token, target string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return mavenHTTP(t, p.s, token, "POST", "/cocoapods/"+target+"/trunk/api/v1/pods?allow_warnings=true", string(body), "Authorization", "Token "+token)
	}
	if w := trunk(p.sourceOwner, repo, spec("2.0.0", "TrunkKit without an archive")); w.Code != 409 {
		t.Fatal("a podspec was published before its archive", w.Code, w.Body.String())
	}
	if w := trunk(p.sourceOwner, repo, spec("1.0.0", "A changed TrunkKit")); w.Code != 409 {
		t.Fatal("a published version's podspec was replaced", w.Code, w.Body.String())
	}
	if w := trunk(p.sourceOwner, group, spec("1.0.0", "TrunkKit for tests")); w.Code != 405 {
		t.Fatal("a group accepted a push", w.Code, w.Body.String())
	}
	if w := trunk(p.replicaAdmin, repo, spec("1.0.0", "TrunkKit for tests")); w.Code < 400 {
		t.Fatal("another tenant pushed to this tenant's repository", w.Code)
	}

	// The receipt location reads without credentials; a tampered one does not.
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", archivePath("1.1.0"), string(archive)); w.Code != 201 {
		t.Fatal("upload the second archive", w.Code)
	}
	w := trunk(p.sourceOwner, repo, spec("1.1.0", "TrunkKit for tests"))
	location := w.Header().Get("Location")
	if w.Code != 201 || !strings.Contains(location, "/cocoapods/_trunk/") {
		t.Fatal("push", w.Code, w.Body.String())
	}
	path := strings.TrimPrefix(location, p.base)
	read := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		p.s.ServeHTTP(w, r)
		return w
	}
	receipt := read(path)
	var body struct {
		Messages []map[string]string `json:"messages"`
		DataURL  string              `json:"data_url"`
	}
	if receipt.Code != 200 || json.Unmarshal(receipt.Body.Bytes(), &body) != nil || len(body.Messages) != 1 || !strings.HasSuffix(body.DataURL, "/pods/TrunkKit/1.1.0/TrunkKit.podspec.json") {
		t.Fatal("receipt", receipt.Code, receipt.Body.String())
	}
	if tampered := read(path[:len(path)-2] + "xx"); tampered.Code != 404 {
		t.Fatal("a tampered receipt was read", tampered.Code, tampered.Body.String())
	}
}
