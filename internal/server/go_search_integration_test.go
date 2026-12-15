//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// The go command has no search, so hosted Go modules are searched through
// the management API. Stock curl finds each module's representations by
// module path, case-insensitively, pages them with a scoped cursor, does not
// find a denied version as a reader, and finds nothing in another tenant's
// repository of the same name; the stock go command's version list agrees.
func TestGoModuleSearchWithCurlAndStockGo(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "go-search-other", true)
	defer done()
	const repo = "gosearch"
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, "go-search-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	const words, greeter = "example.test/search/words", "example.test/search/greeter"
	zips := map[string][]byte{}
	for _, c := range [][2]string{{words, "v1.0.0"}, {words, "v1.1.0"}, {greeter, "v1.0.0"}} {
		data := goModuleZip(t, c[0], c[1], "module "+c[0]+"\n\ngo 1.21\n", "x.go", "package x\n")
		zips[c[0]+"@"+c[1]] = data
		if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/"+repo+"/"+c[0]+"/@v/"+c[1]+".zip", data); w.Code != 201 {
			t.Fatal("publish", c, w.Code, w.Body.String())
		}
	}
	private := t.TempDir()
	search := func(token, query string, extra ...string) (int, []string, string) {
		t.Helper()
		headerFile := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(headerFile, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		args := append([]string{"--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + headerFile,
			"--get", "--data-urlencode", "q=" + query, "--data-urlencode", "metadata=omit"}, extra...)
		cmd := exec.Command(curl, append(args, p.base+"/api/v1/repositories/"+repo+"/artifacts")...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		body := out.String()
		n := strings.LastIndexByte(body, '\n')
		code, _ := strconv.Atoi(body[n+1:])
		var page struct {
			Items []store.Artifact `json:"items"`
			Next  string           `json:"next"`
		}
		_ = json.Unmarshal([]byte(body[:n]), &page)
		paths := []string{}
		for _, a := range page.Items {
			paths = append(paths, a.Path)
		}
		slices.Sort(paths)
		return code, paths, page.Next
	}
	if code, paths, _ := search(reader, "search/words"); code != 200 || !slices.Equal(paths, []string{
		words + "/@v/v1.0.0.info", words + "/@v/v1.0.0.mod", words + "/@v/v1.0.0.zip", words + "/@v/v1.1.0.info", words + "/@v/v1.1.0.mod", words + "/@v/v1.1.0.zip"}) {
		t.Fatal("search by module path", code, paths)
	}
	if code, paths, _ := search(reader, "SEARCH/GREETER@V/V1.0.0.ZIP"); code != 200 || len(paths) != 0 {
		t.Fatal("a non-matching query matched", code, paths)
	}
	if code, paths, _ := search(reader, "SEARCH/GREETER/@V/V1.0.0.ZIP"); code != 200 || !slices.Equal(paths, []string{greeter + "/@v/v1.0.0.zip"}) {
		t.Fatal("case-insensitive search", code, paths)
	}
	code, first, next := search(reader, "example.test/search/", "--data-urlencode", "limit=4")
	if code != 200 || len(first) != 4 || next == "" {
		t.Fatal("first page", code, first, next)
	}
	code, second, last := search(reader, "example.test/search/", "--data-urlencode", "limit=4", "--data-urlencode", "cursor="+next)
	if code != 200 || len(second) != 4 || slices.ContainsFunc(second, func(p string) bool { return slices.Contains(first, p) }) {
		t.Fatal("second page", code, second)
	}
	if code, third, _ := search(reader, "example.test/search/", "--data-urlencode", "limit=4", "--data-urlencode", "cursor="+last); code != 200 || len(third) != 1 {
		t.Fatal("third page", code, third)
	}

	// The stock go command's version list agrees with search.
	netrc := filepath.Join(private, "netrc")
	host := strings.TrimPrefix(p.base, "https://")
	hostname, _, _ := strings.Cut(host, ":")
	if err := os.WriteFile(netrc, []byte("machine "+host+" login token password "+reader+"\nmachine "+hostname+" login token password "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	versions := func() string {
		t.Helper()
		dir := filepath.Join(private, "consumer")
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/consumer\n\ngo 1.21\n"), 0600) != nil {
			t.Fatal("consumer", err)
		}
		var out, diagnostics bytes.Buffer
		cmd := exec.Command(goCLI, "list", "-m", "-versions", words)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &diagnostics
		cmd.Env = []string{"PATH=" + filepath.Dir(goCLI) + ":/usr/bin:/bin", "HOME=" + private, "GOENV=off", "GOWORK=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOTELEMETRY=off",
			"GOPROXY=" + p.base + "/go/" + repo, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=off", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + p.caFile,
			"GOMODCACHE=" + filepath.Join(private, "modcache-"+strconv.FormatInt(time.Now().UnixNano(), 10)), "GOPATH=" + filepath.Join(private, "gopath"), "GOCACHE=" + filepath.Join(private, "buildcache")}
		if err := cmd.Run(); err != nil {
			t.Fatal("go list -m -versions", err, diagnostics.String())
		}
		return strings.TrimSpace(out.String())
	}
	if got := versions(); got != words+" v1.0.0 v1.1.0" {
		t.Fatal("go version list", got)
	}

	// A denial hides the version from a reader's search and the go command.
	path := words + "/@v/v1.1.0.zip"
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, repo, path, crypt.Digest(zips[words+"@v1.1.0"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, paths, _ := search(reader, "search/words/@v/v1.1.0"); code != 200 || slices.Contains(paths, path) {
		t.Fatal("a denied version was found by a reader", code, paths)
	}
	if got := versions(); got != words+" v1.0.0" {
		t.Fatal("go version list after denial", got)
	}
	// Another tenant's repository of the same name holds nothing of these.
	if code, paths, _ := search(p.replicaReader, "example.test/search/"); code != 200 || len(paths) != 0 {
		t.Fatal("another tenant found these modules", code, paths)
	}
}
