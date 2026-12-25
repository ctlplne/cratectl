//go:build integration && (vsce || jetbrains_ide || jf_agent)

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// consoleTemplate copies a repository's client configuration from the console
// in stock Chromium, as an administrator would. Neither the template nor the
// page holds that administrator's credential.
func consoleTemplate(t *testing.T, base, admin, repo string) string {
	t.Helper()
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, base, admin, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if template == "" || len(copied.Errors) != 0 || strings.Contains(copied.Page, admin) || strings.Contains(template, admin) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	return template
}

// templateLines returns the lines of a template that hold the text, as written.
func templateLines(t *testing.T, template, text string, count int) string {
	t.Helper()
	var found []string
	for line := range strings.Lines(template) {
		if line = strings.TrimSpace(line); strings.Contains(line, text) {
			found = append(found, line)
		}
	}
	if len(found) != count {
		t.Fatalf("the template has %d lines with %q, not %d", len(found), text, count)
	}
	return strings.Join(found, "\n")
}

// templateUpload publishes a file with a template's own curl command, once its
// placeholders are filled in: the path of the header, the writer's address and
// the package.
func templateUpload(t *testing.T, template, writerURL, ca, token string, file []byte, name string, coordinates ...string) {
	t.Helper()
	dir := t.TempDir()
	header := lifecycleFile(t, dir, "writer.header", []byte("Authorization: Bearer "+token+"\n"))
	lifecycleFile(t, dir, name, file)
	command := strings.NewReplacer(append([]string{"/private/path/writer.header", header}, coordinates...)...).Replace(templateLines(t, template, "curl --fail", 1))
	runTemplate(t, dir, token, command, "CRATECTL_WRITER_URL="+writerURL, "CURL_CA_BUNDLE="+ca)
}

func runTemplate(t *testing.T, dir, token, script string, env ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", script)
	cmd.Dir, cmd.Env = dir, append([]string{"PATH=/usr/bin:/bin", "HOME=" + dir, "NO_PROXY=*", "no_proxy=*"}, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("the template's command", err, strings.ReplaceAll(string(out), token, "[redacted]"))
	}
}

// commandDir holds a client under the name that a template calls it by.
func commandDir(t *testing.T, name, path string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(path, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	return dir
}
