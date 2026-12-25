//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock curl labels repositories and sets artifact properties. Readers select
// repositories by label and find artifacts by property across repositories,
// under each repository's grants and policy; only administrators label
// repositories, only writers set properties, invalid keys are refused, a
// denied artifact's properties are hidden, and another tenant sees nothing.
func TestRepositoryLabelsAndArtifactPropertiesWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "labels-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "web", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "data", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "secret", Format: "generic", Mode: "hosted", Access: "restricted"})
	for key, body := range map[string]string{"web/app/1.0/app.tar": "web app\n", "data/etl/1.0/etl.tar": "data etl\n", "secret/key/1.0/key.tar": "secret\n", "web/app/2.0/app.tar": "web app two\n"} {
		repo, path, _ := strings.Cut(key, "/")
		mavenPut(t, p.s, p.sourceOwner, repo, path, body)
	}
	reader := provisionReader(t, p, "labels-reader")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: labels-journey-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+"/api/v1/"+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	names := func(body string) []string {
		var page struct {
			Items []struct {
				Name       string `json:"name"`
				Repository string `json:"repository"`
				Path       string `json:"path"`
			} `json:"items"`
		}
		if json.Unmarshal([]byte(body), &page) != nil {
			t.Fatal("page", body)
		}
		out := []string{}
		for _, item := range page.Items {
			if item.Name != "" {
				out = append(out, item.Name)
			} else {
				out = append(out, item.Repository+"/"+item.Path)
			}
		}
		slices.Sort(out)
		return out
	}

	// Labels: administrators only, validated, and selectable by readers.
	if code, _ := call(reader, "PUT", "repositories/web/labels", `{"labels": {"team": "web"}}`); code != 403 {
		t.Fatal("a reader labelled a repository", code)
	}
	if code, _ := call(p.sourceOwner, "PUT", "repositories/web/labels", `{"labels": {"Team": "web"}}`); code < 400 {
		t.Fatal("an invalid label key was accepted", code)
	}
	for repo, labels := range map[string]string{"web": `{"team": "web", "tier": "prod"}`, "data": `{"team": "data", "tier": "prod"}`, "secret": `{"team": "web"}`} {
		if code, body := call(p.sourceOwner, "PUT", "repositories/"+repo+"/labels", `{"labels": `+labels+`}`); code != 200 {
			t.Fatal("label", repo, code, body)
		}
	}
	if code, body := call(reader, "GET", "repositories?label="+url.QueryEscape("team=web"), ""); code != 200 || !slices.Equal(names(body), []string{"web"}) {
		t.Fatal("reader label selection", code, body)
	}
	if code, body := call(p.sourceOwner, "GET", "repositories?label="+url.QueryEscape("team=web"), ""); code != 200 || !slices.Equal(names(body), []string{"secret", "web"}) {
		t.Fatal("administrator label selection", code, body)
	}
	if code, body := call(reader, "GET", "repositories?label="+url.QueryEscape("tier=prod"), ""); code != 200 || !slices.Equal(names(body), []string{"data", "web"}) {
		t.Fatal("selection by tier", code, body)
	}
	if code, body := call(reader, "GET", "repositories/web/labels", ""); code != 200 || !strings.Contains(body, `"tier":"prod"`) {
		t.Fatal("read labels", code, body)
	}

	// Properties: writers set them, readers find artifacts by them.
	set := func(token, repo, path, properties string) int {
		code, _ := call(token, "PUT", "repositories/"+repo+"/properties", `{"path": "`+path+`", "properties": `+properties+`}`)
		return code
	}
	if code := set(reader, "web", "app/1.0/app.tar", `{"build.number": "42"}`); code != 403 {
		t.Fatal("a reader set properties", code)
	}
	if code := set(p.sourceOwner, "web", "app/9.9/missing.tar", `{"build.number": "42"}`); code != 404 {
		t.Fatal("properties on a missing artifact", code)
	}
	for key, properties := range map[string]string{"web/app/1.0/app.tar": `{"build.number": "42", "release": "stable"}`, "data/etl/1.0/etl.tar": `{"build.number": "42"}`,
		"secret/key/1.0/key.tar": `{"build.number": "42"}`, "web/app/2.0/app.tar": `{"build.number": "43"}`} {
		repo, path, _ := strings.Cut(key, "/")
		if code := set(p.sourceOwner, repo, path, properties); code != 200 {
			t.Fatal("set properties", key, code)
		}
	}
	if code, body := call(reader, "GET", "repositories/web/properties?path="+url.QueryEscape("app/1.0/app.tar"), ""); code != 200 || !strings.Contains(body, `"release":"stable"`) {
		t.Fatal("read properties", code, body)
	}
	if code, body := call(reader, "GET", "search?property="+url.QueryEscape("build.number=42"), ""); code != 200 || !slices.Equal(names(body), []string{"data/etl/1.0/etl.tar", "web/app/1.0/app.tar"}) {
		t.Fatal("reader property search", code, body)
	}
	if code, body := call(reader, "GET", "search?q=web&property="+url.QueryEscape("build.number=42"), ""); code != 200 || !slices.Equal(names(body), []string{"web/app/1.0/app.tar"}) {
		t.Fatal("property search with a query", code, body)
	}
	// A denied artifact disappears from property search and its properties.
	p.deny("data", "etl/1.0/etl.tar", crypt.Digest([]byte("data etl\n")))
	if code, body := call(reader, "GET", "search?property="+url.QueryEscape("build.number=42"), ""); code != 200 || !slices.Equal(names(body), []string{"web/app/1.0/app.tar"}) {
		t.Fatal("property search after a denial", code, body)
	}
	if code, _ := call(reader, "GET", "repositories/data/properties?path="+url.QueryEscape("etl/1.0/etl.tar"), ""); code == 200 {
		t.Fatal("a denied artifact's properties were served")
	}
	// Another tenant sees none of these labels or properties.
	if code, body := call(p.replicaReader, "GET", "repositories?label="+url.QueryEscape("team=web"), ""); code != 200 || len(names(body)) != 0 {
		t.Fatal("another tenant's label selection", code, body)
	}
	if code, body := call(p.replicaReader, "GET", "search?property="+url.QueryEscape("build.number=42"), ""); code != 200 || len(names(body)) != 0 {
		t.Fatal("another tenant's property search", code, body)
	}
}
