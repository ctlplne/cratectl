// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/management"
	"ctlplne.dev/cratectl/internal/notices"
)

func run() error {
	if len(os.Args) > 1 && os.Args[1] == sandboxCommand {
		return runSandbox(os.Args[2:])
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "licenses":
			_, err := io.WriteString(os.Stdout, notices.Text)
			return err
		case "export":
			return runTenantExport(os.Args[2:], os.Stdout)
		case "export-verify":
			return runTenantExportVerify(os.Args[2:], os.Stdout)
		case "configuration-read", "configuration-plan", "configuration-apply":
			return runConfiguration(os.Args[2:], os.Args[1], os.Stdout)
		case "repository-plan", "repository-apply", "repository-import":
			return runRepositoryManifest(os.Args[2:], os.Args[1], os.Stdout)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "go-requirement-export-collect" {
		return runGoRequirementCollect(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-requirement-export-offline" {
		return runGoRequirementOffline(os.Args[2:], os.Stdout, false)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-requirement-export-verify" {
		return runGoRequirementOffline(os.Args[2:], os.Stdout, true)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-set-offline" {
		return runGoExportSetOffline(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-set-collect" {
		return runGoExportSetCollect(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-set-verify" {
		return runGoExportSetVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-index-verify" {
		return runGoExportIndexVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-import" {
		return runGoExportImport(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-export-collect" {
		return runGoExportCollect(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-module-offline" {
		return runGoModuleOffline(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "journal-checkpoint" {
		return runJournalCheckpoint(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "journal-export" {
		return runJournalExport(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "dist-import" {
		return runDistImport(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate-nexus" {
		return runMigrateNexus(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate-artifactory" {
		return runMigrateArtifactory(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate-harbor" {
		return runMigrateHarbor(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate-pulp" {
		return runMigratePulp(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "edge-sync" {
		return runEdgeSync(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "scan-corpus" {
		return runScanCorpus(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "scan-agent" {
		return runScanAgent(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "eslint-manifest" {
		return runESLintManifest(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "release-verify" {
		return runReleaseVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "journal-verify" {
		return runJournalVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "go-checksum-verify" {
		return runGoChecksumVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "npm-config" {
		return runNPMConfig(os.Args[2:])
	}
	f := flag.NewFlagSet("cratectl", flag.ContinueOnError)
	configuration := f.String("config", "", "private client JSON from cratectld init")
	caFile := f.String("ca-file", "", "PEM CA trust file; TLS verification remains enabled")
	base := f.String("url", "https://localhost:38443", "server URL")
	tokenFile := f.String("token-file", "", "private token file")
	method := f.String("method", "GET", "HTTP method")
	p := f.String("path", "/api/v1/repositories", "API path")
	moduleTime := f.String("go-module-time", "", "stable RFC3339 publication instant for a complete Go module ZIP")
	file := f.String("body-file", "", "JSON request file")
	upload := f.String("upload-file", "", "stream exact publication or repair bytes from this regular file")
	timeout := f.Duration("timeout", 30*time.Second, "request timeout, 1s–24h; increase explicitly for large repair sources")
	responseLimit := f.Int64("response-limit", 4<<20, "maximum management response bytes, 1–1073741824; increase explicitly for complete large previews")
	rawResponse := f.Bool("raw-response", false, "write exact response bytes without an added newline; use for hashed evidence downloads")
	key := f.String("idempotency-key", "", "durable mutation key")
	tokenOutput := f.String("token-output", "", "new private file for the token a credential issue or rotation returns")
	allPages := f.Bool("all-pages", false, "GET every page of a list endpoint: follow its next cursors and write one document with all items and the page count, within --response-limit")
	if e := f.Parse(os.Args[1:]); e != nil {
		return e
	}
	if *file != "" && *upload != "" || *timeout < time.Second || *timeout > 24*time.Hour {
		return errors.New("choose body-file or upload-file and a timeout from 1s through 24h")
	}
	if *responseLimit < 1 || *responseLimit > 1<<30 {
		return errors.New("response-limit must be 1–1073741824 bytes")
	}
	if *configuration != "" {
		var c configfile.Client
		if e := configfile.Read(*configuration, &c); e != nil {
			return e
		}
		if c.Version != 1 || c.URL == "" || c.TokenFile == "" {
			return errors.New("invalid client configuration version or required fields")
		}
		set := map[string]bool{}
		f.Visit(func(v *flag.Flag) { set[v.Name] = true })
		if !set["url"] {
			*base = c.URL
		}
		if !set["token-file"] {
			*tokenFile = c.TokenFile
		}
		if !set["ca-file"] {
			*caFile = c.CAFile
		}
	}
	if e := validateClientPath(*p, *method, *upload, *moduleTime); e != nil {
		return e
	}
	if e := checkTokenOutput(*method, *p, *tokenOutput); e != nil {
		return e
	}
	if *allPages && (*method != "GET" || *file != "" || *upload != "" || *tokenOutput != "" || *moduleTime != "") {
		return errors.New("--all-pages reads a list endpoint with GET only, without a body, upload or token output")
	}
	u, e := url.Parse(*base)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("server URL must be an HTTPS authority without credentials")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return errors.New("HTTP is restricted to a literal loopback address")
		}
	}
	token, e := configfile.ReadBytes(*tokenFile, 257, true)
	if e != nil {
		return e
	}
	defer clear(token)
	var body []byte
	if *file != "" {
		body, e = configfile.ReadBytes(*file, 4<<20, false)
		if e != nil {
			return e
		}
	}
	var reader io.Reader = bytes.NewReader(body)
	length := int64(len(body))
	if *upload != "" {
		source, e := os.Open(*upload)
		if e != nil {
			return errors.New("cannot open repair source file")
		}
		defer source.Close()
		info, e := source.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() >= 1<<62 {
			return errors.New("repair source must be a regular file with a bounded declared size")
		}
		reader = source
		length = info.Size()
	}
	if *allPages {
		client, closeIdle, e := managementClient(*caFile, *timeout)
		if e != nil {
			return e
		}
		defer closeIdle()
		first, e := url.Parse(strings.TrimRight(*base, "/") + *p)
		if e != nil {
			return e
		}
		e = readAllPages(client, first, func(target string) (*http.Request, error) {
			req, e := http.NewRequest("GET", target, nil)
			if e == nil {
				req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
			}
			return req, e
		}, os.Stdout, *responseLimit)
		if e == nil && !*rawResponse {
			fmt.Println()
		}
		return e
	}
	req, e := http.NewRequest(*method, strings.TrimRight(*base, "/")+*p, reader)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	if *upload != "" {
		req.Header.Set("Content-Type", "application/octet-stream")
		req.ContentLength = length
	}
	if *moduleTime != "" {
		req.Header.Set("X-Cratectl-Module-Time", *moduleTime)
	}
	req.Header.Set("Idempotency-Key", *key)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if *caFile != "" {
		data, e := configfile.ReadBytes(*caFile, 1<<20, false)
		if e != nil {
			return e
		}
		transport.TLSClientConfig, e = crypt.TLSWithCA(data)
		if e != nil {
			return e
		}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: *timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if e != nil {
		return errors.New("request failed; check the URL and configured TLS trust")
	}
	defer resp.Body.Close()
	if resp.ContentLength > *responseLimit {
		return managementResponseLimit(*responseLimit)
	}
	if *tokenOutput != "" {
		e = writeCredentialResponse(os.Stdout, resp.Body, *tokenOutput)
	} else {
		e = copyManagementResponse(os.Stdout, resp.Body, *responseLimit)
	}
	if e != nil {
		return e
	}
	if !*rawResponse {
		fmt.Println()
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("management request returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func validateClientPath(p, method, upload, moduleTime string) error {
	if moduleTime == "" {
		if strings.HasPrefix(p, "/api/v1/") {
			return nil
		}
		return errors.New("management path must start /api/v1/; Go publication also requires --go-module-time")
	}
	invalid := errors.New("Go publication requires PUT, upload-file, a canonical /go/REPOSITORY/MODULE/@v/VERSION.zip path and a matching RFC3339 instant")
	relative, ok := strings.CutPrefix(p, "/go/")
	repository, coordinate, found := strings.Cut(relative, "/")
	if !ok || !found || !management.ValidRepositoryName(repository) || method != "PUT" || upload == "" {
		return invalid
	}
	request, e := gomodule.ParseRequest(coordinate)
	if e != nil || request.Operation != "zip" {
		return invalid
	}
	if _, e := gomodule.VersionInfo(request.Coordinate, moduleTime); e != nil {
		return invalid
	}
	return nil
}

// maxListPages bounds how many pages --all-pages follows.
const maxListPages = 100000

// managementClient is the management HTTP client: TLS verification stays on,
// with the operator's CA when one is given, and redirects are not followed.
func managementClient(caFile string, timeout time.Duration) (*http.Client, func(), error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		data, e := configfile.ReadBytes(caFile, 1<<20, false)
		if e != nil {
			return nil, nil, e
		}
		transport.TLSClientConfig, e = crypt.TLSWithCA(data)
		if e != nil {
			return nil, nil, e
		}
	}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, transport.CloseIdleConnections, nil
}

// readAllPages follows a list endpoint's next cursors from the first page
// (ADR 0201) and writes one document with every page's items and the page
// count. The pages together stay within limit bytes. A response that is not
// a list page (an items array and a next cursor) is refused, and an error
// page is written as the server sent it.
func readAllPages(client *http.Client, first *url.URL, request func(string) (*http.Request, error), out io.Writer, limit int64) error {
	items := []json.RawMessage{}
	var total int64
	target := *first
	for pages := 1; ; pages++ {
		if pages > maxListPages {
			return fmt.Errorf("the list exceeds %d pages", maxListPages)
		}
		req, e := request(target.String())
		if e != nil {
			return e
		}
		res, e := client.Do(req)
		if e != nil {
			return errors.New("request failed; check the URL and configured TLS trust")
		}
		body, e := io.ReadAll(io.LimitReader(res.Body, limit-total+1))
		res.Body.Close()
		if e != nil {
			return e
		}
		if res.StatusCode != 200 {
			out.Write(body)
			return fmt.Errorf("management request returned HTTP %d on page %d", res.StatusCode, pages)
		}
		if total += int64(len(body)); total > limit {
			return managementResponseLimit(limit)
		}
		var page struct {
			Items *[]json.RawMessage `json:"items"`
			Next  string             `json:"next"`
		}
		if json.Unmarshal(body, &page) != nil || page.Items == nil {
			return errors.New("--all-pages needs a list page with items and a next cursor; this endpoint answered something else")
		}
		items = append(items, *page.Items...)
		if page.Next == "" {
			document, e := json.Marshal(map[string]any{"items": items, "pages": pages})
			if e != nil {
				return e
			}
			_, e = out.Write(document)
			return e
		}
		q := target.Query()
		if q.Get("cursor") == page.Next {
			return errors.New("the list returned the same cursor again")
		}
		q.Set("cursor", page.Next)
		target.RawQuery = q.Encode()
	}
}

func managementResponseLimit(limit int64) error {
	return fmt.Errorf("management response exceeds %d bytes and is incomplete; retry the identical request/key with a larger --response-limit or use a smaller read page", limit)
}
func copyManagementResponse(out io.Writer, body io.Reader, limit int64) error {
	n, e := io.Copy(out, io.LimitReader(body, limit))
	if e != nil {
		return e
	}
	if n < limit {
		return nil
	}
	var sentinel [1]byte
	_, e = io.ReadFull(body, sentinel[:])
	if e == io.EOF {
		return nil
	}
	if e != nil {
		return e
	}
	return managementResponseLimit(limit)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
