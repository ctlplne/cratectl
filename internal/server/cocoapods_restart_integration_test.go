//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Stock CocoaPods against a real cratectld process: a pod archive upload cut
// off midway stores nothing, so the version's podspec is refused; after a
// full publication the daemon is killed and restarted, and stock pod install
// installs the newest version and the earlier one with their exact source
// files, while a published version is refused other bytes.
func TestCocoaPodsSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	const tenant, repo = "cocoapods-process", "pods"
	p := newReclaimProcesses(t, tenant)
	serve := p.serve("cratectld-cocoapods")
	if code, out := p.request("POST", "/api/v1/repositories", "cocoapods-process-repository", map[string]any{"name": repo, "format": "cocoapods", "mode": "hosted"}); code != 0 {
		t.Fatal("create the CocoaPods repository", string(out))
	}
	reader := processReader(t, p, tenant, "cocoapods-reader")
	source := func(version string) string { return "public let acmeCoreVersion = \"" + version + "\"\n" }
	base := func(version string) string { return "/cocoapods/" + repo + "/pods/AcmeCore/" + version + "/" }
	archives := map[string][]byte{"1.0.0": podArchive(t, "AcmeCore", source("1.0.0")), "1.1.0": podArchive(t, "AcmeCore", source("1.1.0"))}
	// CocoaPods flattens an archive's single top-level directory, so the
	// podspec names its sources from inside it.
	spec := func(version string) []byte {
		var fields map[string]any
		if err := json.Unmarshal(podSpecJSON("AcmeCore", version, nil), &fields); err != nil {
			t.Fatal(err)
		}
		fields["source_files"] = "Sources/**/*.swift"
		raw, _ := json.Marshal(fields)
		return raw
	}
	publish := func(version string) {
		t.Helper()
		if code, raw := p.hosted("PUT", base(version)+"AcmeCore-"+version+".tar.gz", archives[version]); code != 201 {
			t.Fatal("archive", version, code, string(raw))
		}
		if code, raw := p.hosted("PUT", base(version)+"AcmeCore.podspec.json", spec(version)); code != 201 {
			t.Fatal("podspec", version, code, string(raw))
		}
	}
	publish("1.0.0")

	// An archive upload cut off midway stores nothing, so the version's
	// podspec is refused for want of its archive.
	interruptUpload(t, p, base("1.1.0")+"AcmeCore-1.1.0.tar.gz", archives["1.1.0"])
	if code, raw := p.hosted("PUT", base("1.1.0")+"AcmeCore.podspec.json", spec("1.1.0")); code != 409 {
		t.Fatal("a podspec was accepted after an interrupted archive upload", code, string(raw))
	}

	// A full publication, then the daemon restarts.
	publish("1.1.0")
	_ = serve.Process.Kill()
	_ = serve.Wait()
	p.serve("cratectld-cocoapods-restarted")

	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: reclaimPublicURL}
	install := func(requirement, version string) {
		t.Helper()
		lock, err := e.install(reclaimPublicURL+"/cocoapods/"+repo+"/", reader, map[string]string{"AcmeCore": requirement})
		if err != nil || !strings.Contains(lock, "AcmeCore ("+version+")") {
			t.Fatal("pod install after the restart", requirement, err, lock)
		}
		var installed []string
		pods := filepath.Join(e.private, "app-"+strings.Repeat("x", e.runs), "Pods", "AcmeCore")
		_ = filepath.WalkDir(pods, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() && entry.Name() == "AcmeCore.swift" {
				body, _ := os.ReadFile(path)
				installed = append(installed, string(body))
			}
			return nil
		})
		if len(installed) != 1 || installed[0] != source(version) {
			t.Fatal("installed source", version, installed)
		}
	}
	install("~> 1.0", "1.1.0")
	install("1.0.0", "1.0.0")
	if code, raw := p.hosted("GET", base("1.1.0")+"AcmeCore-1.1.0.tar.gz", nil); code != 200 || !bytes.Equal(raw, archives["1.1.0"]) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code, _ := p.hosted("PUT", base("1.1.0")+"AcmeCore-1.1.0.tar.gz", podArchive(t, "AcmeCore", source("other"))); code != 409 {
		t.Fatal("a published version took other bytes", code)
	}
}
