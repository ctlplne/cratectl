//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock clawhub 0.28.0 against a real cratectld process: an upload cut off
// midway and a publication request cut off midway leave no version; files
// uploaded before the daemon restarts publish after it, because their
// sealed tickets use the shared pagination key and their bytes are durable;
// and the restarted daemon serves installs and updates with the same bytes.
func TestSkillsSurviveDaemonRestartAndInterruptedUploads(t *testing.T) {
	const tenant = "skills-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-skills")
	if code, out := f.request("POST", "/api/v1/repositories", "skills-process-repository", map[string]any{"name": "agent-skills", "format": "skills", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Skills repository", string(out))
	}
	readerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "skills-reader", "reader", readerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	claw := newClawHub(t, reclaimPublicURL, "")
	publisher := claw.user(f.admin, "agent-skills")
	if out, err := publisher.run("skill", "publish", skillFolder(t, "weather", "1.0.0", "sunny"), "--slug", "weather", "--name", "Weather", "--version", "1.0.0"); err != nil {
		t.Fatal("publish 1.0.0", err, out)
	}
	reader := claw.user(readerToken, "agent-skills")
	reader.must("install", "weather")
	if got := reader.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("install 1.0.0", got)
	}
	_, before := f.hosted("GET", "/skills/agent-skills/api/v1/download?slug=weather&version=1.0.0", nil)

	// The next version's files, uploaded through tickets as clawhub does.
	folder := skillFolder(t, "weather", "1.1.0", "rain")
	type upload struct {
		Path        string `json:"path"`
		Size        int64  `json:"size"`
		SHA256      string `json:"sha256"`
		ContentType string `json:"contentType"`
		StorageID   string `json:"storageId,omitempty"`
		data        []byte
	}
	files := []*upload{}
	for _, name := range []string{"SKILL.md", "scripts/forecast.sh", "references/Units.md", "references/api-v2.md"} {
		data, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, &upload{Path: name, Size: int64(len(data)), SHA256: crypt.Digest(data), ContentType: "text/plain", data: data})
	}
	ticket := func(u *upload) string {
		t.Helper()
		body, _ := json.Marshal(u)
		code, raw := f.hosted("POST", "/skills/agent-skills/api/v1/skills/-/upload-url", body)
		var issued struct{ UploadURL string }
		if code != 200 || json.Unmarshal(raw, &issued) != nil || !strings.HasPrefix(issued.UploadURL, reclaimPublicURL+"/") {
			t.Fatal("upload ticket", code, string(raw))
		}
		return strings.TrimPrefix(issued.UploadURL, reclaimPublicURL)
	}
	cutOff := func(method, path string, body []byte) {
		t.Helper()
		conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", method, path, f.admin, len(body)+4096)
		conn.Write(body[:len(body)/2])
		conn.Close()
	}
	publication := func() []byte {
		body, _ := json.Marshal(map[string]any{"slug": "weather", "displayName": "Weather", "version": "1.1.0", "changelog": "Forecast 1.1.0", "acceptLicenseTerms": true,
			"tags": []string{"latest"}, "files": files})
		return body
	}
	absent := func(why string) {
		t.Helper()
		if code, raw := f.hosted("GET", "/skills/agent-skills/api/v1/skills/weather/versions/1.1.0", nil); code != 404 {
			t.Fatal(why, code, string(raw))
		}
	}

	// An upload cut off midway yields no storage ID, so nothing can publish.
	cutOff("POST", ticket(files[0]), files[0].data)
	absent("an interrupted upload made a version visible")

	// Every file uploads in full; a publication cut off midway commits nothing.
	for _, u := range files {
		code, raw := f.hosted("POST", ticket(u), u.data)
		var stored struct{ StorageID string }
		if code != 200 || json.Unmarshal(raw, &stored) != nil || stored.StorageID == "" {
			t.Fatal("upload", u.Path, code, string(raw))
		}
		u.StorageID = stored.StorageID
	}
	cutOff("POST", "/skills/agent-skills/api/v1/skills", publication())
	absent("an interrupted publication made a version visible")

	// The daemon restarts between upload and publication; the uploads still
	// publish, and the earlier version keeps its exact bytes.
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-skills-restarted")
	if code, raw := f.hosted("POST", "/skills/agent-skills/api/v1/skills", publication()); code != 200 {
		t.Fatal("publish after restart", code, string(raw))
	}
	if _, after := f.hosted("GET", "/skills/agent-skills/api/v1/download?slug=weather&version=1.0.0", nil); string(after) != string(before) {
		t.Fatal("the restarted daemon changed 1.0.0's bytes")
	}
	reader.must("update", "weather")
	if got := reader.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
		t.Fatal("update after restart", got)
	}
}
