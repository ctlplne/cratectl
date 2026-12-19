//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
)

// The candidate cratectl CLI reads every page of a management list with
// --all-pages (ADR 0201): against a real server and PostgreSQL it follows the
// repository list's encrypted next cursors two at a time and returns every
// matching repository exactly once, with the search kept on each page;
// it refuses a single resource, passes a refused page through with the
// server's status, and stops at --response-limit.
func TestCLIReadsEveryPageOfAManagementList(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	s, _, operator, admin := schemaServer(t)
	want := []string{}
	for n := 0; n < 7; n++ {
		name := "pages-" + strconv.Itoa(n)
		mavenRepositories(t, s, admin, store.Repository{Name: name, Format: "generic", Mode: "hosted", Access: "tenant"})
		want = append(want, name)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: "other-npm", Format: "npm", Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	private := t.TempDir()
	token := filepath.Join(private, "operator.token")
	if err := os.WriteFile(token, []byte(operator+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cratectl := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cli, append([]string{"--url", server.URL, "--token-file", token}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private}
		err := cmd.Run()
		return out.String(), err
	}
	var listing struct {
		Items []struct {
			Name, Format string
		} `json:"items"`
		Pages int `json:"pages"`
	}
	out, err := cratectl("--all-pages", "--path", "/api/v1/repositories?limit=2&q=pages-")
	if err != nil || json.Unmarshal([]byte(out), &listing) != nil {
		t.Fatal("--all-pages", err, out)
	}
	got := []string{}
	for _, item := range listing.Items {
		if !strings.HasPrefix(item.Name, "pages-") {
			t.Fatal("a page dropped the search", out)
		}
		got = append(got, item.Name)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") || len(got) != len(listing.Items) || listing.Pages < 4 {
		t.Fatal("every repository exactly once over several pages", got, listing.Pages, out)
	}
	// One page without --all-pages carries the cursor --all-pages followed.
	if out, err = cratectl("--path", "/api/v1/repositories?limit=2&q=pages-"); err != nil || !strings.Contains(out, `"next":"`) {
		t.Fatal("a single page", err, out)
	}
	if out, err = cratectl("--all-pages", "--path", "/api/v1/repositories/pages-1"); err == nil || !strings.Contains(out, "list page") {
		t.Fatal("a single resource was accepted as a list", err, out)
	}
	if out, err = cratectl("--all-pages", "--method", "DELETE", "--path", "/api/v1/repositories/pages-1"); err == nil || !strings.Contains(out, "GET only") {
		t.Fatal("--all-pages with another method", err, out)
	}
	if out, err = cratectl("--all-pages", "--response-limit", "200", "--path", "/api/v1/repositories?limit=2&q=pages-"); err == nil || !strings.Contains(out, "--response-limit") {
		t.Fatal("the response limit", err, out)
	}
	if out, err = cratectl("--all-pages", "--path", "/api/v1/repositories?limit=2&cursor=tampered"); err == nil || !strings.Contains(out, "HTTP 400 on page 1") {
		t.Fatal("a refused page", err, out)
	}
}
