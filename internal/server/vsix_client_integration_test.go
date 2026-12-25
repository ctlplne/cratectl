//go:build integration && vsce

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
)

// Package a snippet-only extension in a fresh directory. There are no
// scripts, modules, activation events or executable entry points.
func packageSnippets(t *testing.T, name, version string, dependencies ...string) ([]byte, []byte) {
	t.Helper()
	cli := os.Getenv("CRATECTL_VSCE")
	if !filepath.IsAbs(cli) {
		t.Fatal("CRATECTL_VSCE must name the absolute path of the stock vsce command")
	}
	root := t.TempDir()
	work := filepath.Join(root, "extension")
	if err := os.MkdirAll(filepath.Join(work, "snippets"), 0700); err != nil {
		t.Fatal(err)
	}
	packageJSON := map[string]any{"publisher": "cratectl", "name": name, "version": version, "description": "Private gallery fixture",
		"displayName": "Cratectl " + name, "license": "MIT", "engines": map[string]string{"vscode": "^1.75.0"},
		"categories": []string{"Snippets"}, "keywords": []string{"cratectl", "fixture"},
		"contributes": map[string]any{"snippets": []map[string]string{{"language": "plaintext", "path": "./snippets/plain.json"}}}}
	if len(dependencies) > 0 {
		packageJSON["extensionDependencies"] = dependencies
	}
	manifest, err := json.Marshal(packageJSON)
	if err != nil {
		t.Fatal(err)
	}
	snippets, err := json.Marshal(map[string]any{"Example": map[string]any{"prefix": name, "body": []string{name + " " + version}}})
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string][]byte{"package.json": manifest, "README.md": []byte("# Inert snippets\n"), "snippets/plain.json": snippets} {
		if err := os.WriteFile(filepath.Join(work, path), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	out := filepath.Join(root, "plugin.vsix")
	cmd := exec.CommandContext(ctx, cli, "package", "--no-dependencies", "--allow-missing-repository", "--skip-license", "--out", out)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + root, "TMPDIR=" + root, "PATH=" + os.Getenv("PATH"), "NPM_CONFIG_IGNORE_SCRIPTS=true", "NPM_CONFIG_OFFLINE=true", "NO_UPDATE_NOTIFIER=1"}
	if err := cmd.Run(); err != nil {
		t.Fatal("vsce package", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b, manifest
}

func TestVSCEPackageDescriptor(t *testing.T) {
	raw, want := packageSnippets(t, "helpers", "1.2.0", "cratectl.base")
	p, manifest, err := vsix.Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), vsix.Coordinate{ID: "cratectl.helpers", Version: "1.2.0"})
	if err != nil || !bytes.Equal(manifest, want) || p.Engine != "^1.75.0" || len(p.Dependencies) != 1 || p.Dependencies[0] != "cratectl.base" {
		t.Fatal("stock VSIX inspection", err, p.ID)
	}
}

func TestVSCodiumPrivateGallery(t *testing.T)      { exerciseVSCodium(t, "hosted") }
func TestVSCodiumGroupUpdate(t *testing.T)         { exerciseVSCodium(t, "group") }
func TestVSCodiumReviewedProxyUpdate(t *testing.T) { exerciseVSCodium(t, "reviewed") }
func TestVSCodiumPrivateProxy(t *testing.T)        { exerciseVSCodium(t, "proxy") }
func TestVSCodiumReplica(t *testing.T)             { exerciseVSCodium(t, "replica") }
func TestVSCodiumInterruptedDownload(t *testing.T) { exerciseVSCodium(t, "interrupted") }

// The newest release is published with the command that the console shows, and
// the editor uses the gallery address that it shows.
func TestVSCodiumConsoleTemplate(t *testing.T) { exerciseVSCodium(t, "template") }

// The stock CLI can authenticate to a proxy even when the gallery API
// omits registry credentials. Authorize only this disposable profile and
// map it to a restricted registry reader. No registry token enters the CLI.
func exerciseVSCodium(t *testing.T, mode string) {
	proxy := mode == "proxy" || mode == "reviewed"
	upgrade := mode == "group" || mode == "reviewed"
	t.Helper()
	cli := os.Getenv("CRATECTL_CODIUM")
	if !filepath.IsAbs(cli) {
		t.Fatal("CRATECTL_CODIUM must name the absolute path of the stock codium command")
	}
	p, done := newReplicationPairOn(t, "vsix-copy", true, mode == "replica" || proxy)
	stop := sync.OnceFunc(done)
	defer stop()
	s, dsn, owner, admin := p.s, p.ownerDSN, p.sourceOwner, p.source
	const origin = "https://127.0.0.1:38443"
	prefix := "/vscode/private/"
	target := map[string]string{"base": "private", "helpers": "private"}
	mavenRepositories(t, s, admin, store.Repository{Name: "private", Access: "restricted", Format: store.VSIXFormat, RequireReview: true})
	if mode == "group" {
		prefix = "/vscode/team/"
		target["base"] = "libraries"
		mavenRepositories(t, s, admin, store.Repository{Name: "libraries", Access: "restricted", Format: store.VSIXFormat, RequireReview: true},
			store.Repository{Name: "team", Access: "restricted", Mode: "group", Format: store.VSIXFormat, RequireReview: true, Settings: store.RepositorySettings{Members: []string{"private", "libraries"}}})
		for _, repo := range []string{"libraries", "team"} {
			galleryGrant(t, s, admin, repo, "vsix-reader", true, false)
		}
	}
	service := origin + prefix + "_apis/public/gallery"
	template := ""
	if mode == "template" {
		s.PublicURL = origin
		template = consoleTemplate(t, p.base, owner, "private")
		service = templateLines(t, template, origin, 1)
	}
	packages := map[string][]byte{}
	manifests := map[string][]byte{}
	for _, version := range []string{"1.9.0", "1.10.0"} {
		for _, name := range []string{"base", "helpers"} {
			var deps []string
			if name == "helpers" {
				deps = []string{"cratectl.base"}
			}
			raw, manifest := packageSnippets(t, name, version, deps...)
			c := vsix.Coordinate{ID: "cratectl." + name, Version: version}
			if template != "" && name == "helpers" && version == "1.10.0" {
				templateUpload(t, template, p.base, p.caFile, owner, raw, "helpers.vsix")
			} else if w := galleryRequest(s, owner, "PUT", "/vscode/"+target[name]+"/"+c.Path(), raw); w.Code != 201 {
				t.Fatal("publish stock VSIX", c.Path(), w.Code)
			}
			if mode != "group" || version == "1.9.0" {
				galleryDecide(t, s, admin, target[name], c.Path(), raw, "allowed")
			}
			packages[c.ID+"@"+version] = raw
			manifests[c.ID+"@"+version] = manifest
		}
	}
	if mode == "replica" {
		galleryGrant(t, s, admin, "private", "replication-feed-reader", true, false)
		s, admin, dsn = p.rs, p.replica, p.replicaDSN
		mavenRepositories(t, s, admin, store.Repository{Name: "private", Format: store.VSIXFormat, Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror", Source: upstream.Config{URL: p.base + "/api/v1/repositories/private/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
		if result := p.sync("private"); result["copied"] != 4 {
			t.Fatal("replication", result)
		}
		for id, raw := range packages {
			name, version, _ := strings.Cut(id, "@")
			c := vsix.Coordinate{ID: name, Version: version}
			galleryDecide(t, s, admin, "private", c.Path(), raw, "allowed")
		}
	}
	// Reuse the replica port for the gateway. The proxy still needs
	// the IPv6 loopback origin and its trust roots for live cache fills.
	if proxy {
		p.stopReplica()
		vsixMirror(t, p, "private", mode == "reviewed")
		s, admin, dsn = p.rs, p.replica, p.replicaDSN
	} else {
		stop()
	}
	s.PublicURL = origin
	reader := galleryToken(t, dsn, admin.Tenant, "vsix-reader", "reader")
	galleryGrant(t, s, admin, "private", "vsix-reader", true, false)
	if mode == "reviewed" {
		// Request the known origin pins to stage all four files locally. None
		// may be read or discovered before a separate local review.
		for id, raw := range packages {
			name, v, _ := strings.Cut(id, "@")
			c := vsix.Coordinate{ID: name, Version: v}
			path := prefix + "assets/" + name + "/" + v + "/" + crypt.Digest(raw) + "/" + vsix.ArchiveAsset
			if w := galleryRequest(s, reader, "GET", path, nil); w.Code != 403 {
				t.Fatal("unreviewed proxy package", c, w.Code)
			}
		}
		w := galleryRequest(s, reader, "POST", prefix+vsix.QueryPath, []byte(extensionQuery))
		if w.Code != 200 {
			t.Fatal("initial discovery", w.Code)
		}
		parseGallery(t, w.Body.Bytes(), 0)
		for _, name := range []string{"base", "helpers"} {
			c := vsix.Coordinate{ID: "cratectl." + name, Version: "1.9.0"}
			galleryDecide(t, s, admin, "private", c.Path(), packages[c.ID+"@"+c.Version], "allowed")
		}
	}
	home := t.TempDir()
	profile := filepath.Join(home, "profile")
	installed := filepath.Join(home, "extensions")
	if err := os.MkdirAll(filepath.Join(profile, "User"), 0700); err != nil {
		t.Fatal(err)
	}
	caller, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	proxyAuth := "Bearer " + caller
	proof := crypt.DigestToken([]byte(proxyAuth))
	settings, err := json.Marshal(map[string]any{"http.proxyAuthorization": proxyAuth, "telemetry.telemetryLevel": "off", "extensions.autoCheckUpdates": false, "extensions.autoUpdate": false, "update.mode": "none"})
	if err != nil || os.WriteFile(filepath.Join(profile, "User", "settings.json"), settings, 0600) != nil {
		t.Fatal("private client settings")
	}
	cert, err := crypt.LocalIdentity("127.0.0.1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(home, "gallery.pem")
	if err := os.WriteFile(ca, []byte(cert.CA), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := crypt.ServerTLS(cert)
	if err != nil {
		t.Fatal(err)
	}
	var interrupt atomic.Bool
	interrupt.Store(mode == "interrupted")
	var cut atomic.Int32
	var mu sync.Mutex
	requests := map[string]int{}
	refused := 0
	gateway := &http.Server{TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path, ok := strings.CutPrefix(r.URL.Path, prefix)
			if !ok || r.Host != "127.0.0.1:38443" || !proof.Matches(r.Header.Get("Proxy-Authorization")) {
				mu.Lock()
				refused++
				mu.Unlock()
				w.WriteHeader(403)
				return
			}
			if !(path == vsix.QueryPath && r.Method == "POST" || r.Method == "GET" && (strings.HasPrefix(path, vsix.GalleryPath) || strings.HasPrefix(path, "assets/"))) {
				w.WriteHeader(404)
				return
			}
			mu.Lock()
			requests[path]++
			if strings.HasSuffix(path, vsix.ArchiveAsset) {
				for _, kind := range []string{"install", "update"} {
					if r.URL.Query().Get(kind) == "true" {
						requests[kind]++
					}
				}
			}
			mu.Unlock()
			r.Header.Del("Proxy-Authorization")
			r.Header.Set("Authorization", "Bearer "+reader)
			if !strings.HasPrefix(path, "assets/") {
				s.ServeHTTP(w, r)
				return
			}
			parts := strings.Split(path, "/")
			if len(parts) != 5 {
				t.Error("unexpected asset URL")
				w.WriteHeader(502)
				return
			}
			id := parts[1] + "@" + parts[2]
			want := packages[id]
			if parts[4] == vsix.ManifestAsset {
				want = manifests[id]
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, r)
			if rr.Code != 200 || want == nil || !bytes.Equal(want, rr.Body.Bytes()) {
				t.Error("gallery asset mismatch", id, parts[4], rr.Code)
				w.WriteHeader(502)
				return
			}
			for k, v := range rr.Header() {
				w.Header()[k] = v
			}
			w.Header().Set("Content-Length", strconv.Itoa(rr.Body.Len()))
			w.WriteHeader(rr.Code)
			if interrupt.Load() && parts[4] == vsix.ArchiveAsset && parts[1] == "cratectl.helpers" {
				cut.Add(1)
				w.Write(rr.Body.Bytes()[:rr.Body.Len()/2])
				return
			}
			w.Write(rr.Body.Bytes())
		})}
	ln, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- gateway.ServeTLS(ln, "", "") }()
	defer func() { gateway.Close(); <-stopped }()
	roots, err := crypt.TLSWithCA([]byte(cert.CA))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: roots}}
	defer client.CloseIdleConnections()
	denyQuery := func(auth string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "POST", service+"/extensionquery", strings.NewReader(extensionQuery))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Proxy-Authorization", auth)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("restricted gallery query", res.StatusCode)
		}
	}
	denyQuery("")
	env := []string{"HOME=" + home, "CFFIXED_USER_HOME=" + home, "TMPDIR=" + home, "XDG_CONFIG_HOME=" + home + "/config", "XDG_CACHE_HOME=" + home + "/cache", "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "SHELL=/bin/sh",
		"VSCODE_GALLERY_SERVICE_URL=" + service, "VSCODE_GALLERY_ITEM_URL=" + origin + prefix + "items", "VSCODE_GALLERY_CONTROL_URL=" + origin + prefix + "control.json",
		"VSCODE_GALLERY_LATEST_URL_TEMPLATE=" + service + "/{publisher}/{name}/latest", "VSCODE_GALLERY_EXTENSION_URL_TEMPLATE=" + origin + prefix + "items/{publisher}/{name}", "VSCODE_GALLERY_RESOURCE_URL_TEMPLATE=" + origin + prefix + "resources/{publisher}/{name}/{version}/{path}",
		"NODE_EXTRA_CA_CERTS=" + ca}
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, cli, append([]string{"--user-data-dir", profile, "--extensions-dir", installed, "--disable-telemetry"}, args...)...)
		cmd.Dir, cmd.Env = home, env
		cmd.WaitDelay = 3 * time.Second
		output := new(vsixDiagnostics)
		cmd.Stdout, cmd.Stderr = output, output
		err := cmd.Run()
		if interrupt.Load() {
			if _, exited := err.(*exec.ExitError); !exited || ctx.Err() != nil || cut.Load() == 0 {
				t.Fatal("expected interrupted extension install", err, ctx.Err(), cut.Load())
			}
			return ""
		}
		if err != nil {
			mu.Lock()
			t.Log("Gateway accepted", requests, "refused", refused)
			mu.Unlock()
			for _, term := range []string{"certificate", "self-signed", "unable to verify", "fetch failed", "ECONNREFUSED", "407", "403", "401", "404", "400", "not found", "Cannot", "Error", "socket", "proxy", "invalid", "signature", "Unknown", "Unable", "trust", "Publisher", "not compatible", "Failed", "timed out", "hang up", "reset", "ECONNRESET", "ERR_", "unable", "TLS", "SSL", "ENOTFOUND", "aborted", "parse", "write EPROTO", "self signed", "first certificate", "connection", "UNABLE_TO_", "redirect"} {
				if strings.Contains(output.buf.String(), term) {
					t.Log("Client diagnostic", term)
				}
			}
			t.Fatal("stock gallery client", err)
		}
		return output.buf.String()
	}
	checkInstalled := func(version, excluded, kind string) {
		t.Helper()
		list := run("--list-extensions", "--show-versions")
		mu.Lock()
		defer mu.Unlock()
		t.Log("Gateway accepted", requests, "refused", refused)
		if requests[kind] < 2 || refused != 1 {
			t.Fatal("unexpected gallery operations", kind)
		}
		for _, name := range []string{"cratectl.base", "cratectl.helpers"} {
			id := name + "@" + version
			asset := "assets/" + name + "/" + version + "/" + crypt.Digest(packages[id]) + "/" + vsix.ArchiveAsset
			if requests[asset] == 0 || !strings.Contains(list, id) || strings.Contains(list, name+"@"+excluded) {
				t.Fatal("installed extension selection", name)
			}
			dir := filepath.Join(installed, name+"-"+version)
			b, err := os.ReadFile(filepath.Join(dir, "package.json"))
			var have, want map[string]any
			if err != nil || json.Unmarshal(b, &have) != nil || json.Unmarshal(manifests[id], &want) != nil {
				t.Fatal("installed manifest", name, err)
			}
			if _, ok := have["__metadata"]; ok {
				t.Log("Editor added __metadata", id)
				delete(have, "__metadata")
			}
			if !reflect.DeepEqual(have, want) {
				for k, v := range have {
					if !reflect.DeepEqual(want[k], v) {
						t.Log("changed manifest field", k)
					}
				}
				t.Fatal("installed manifest mismatch", name)
			}
			snippet, err := os.ReadFile(filepath.Join(dir, "snippets", "plain.json"))
			if err != nil || !bytes.Contains(snippet, []byte(strings.TrimPrefix(name, "cratectl.")+" "+version)) {
				t.Fatal("installed snippet", err)
			}
		}
	}
	if interrupt.Load() {
		run("--install-extension", "cratectl.helpers", "--force")
		interrupt.Store(false)
		t.Log("Interrupted VSIX responses", cut.Load())
		if strings.Contains(run("--list-extensions", "--show-versions"), "cratectl.helpers@") {
			t.Fatal("client accepted incomplete package")
		}
		if _, err := os.Stat(filepath.Join(installed, "cratectl.helpers-1.10.0")); !os.IsNotExist(err) {
			t.Fatal("partial installation", err)
		}
	}
	run("--install-extension", "cratectl.helpers", "--force")
	if upgrade {
		checkInstalled("1.9.0", "1.10.0", "install")
		for _, name := range []string{"base", "helpers"} {
			c := vsix.Coordinate{ID: "cratectl." + name, Version: "1.10.0"}
			galleryDecide(t, s, admin, target[name], c.Path(), packages[c.ID+"@"+c.Version], "allowed")
		}
		run("--update-extensions")
		checkInstalled("1.10.0", "1.9.0", "update")
	} else {
		checkInstalled("1.10.0", "1.9.0", "install")
	}
	galleryGrant(t, s, admin, "private", "vsix-reader", false, false)
	denyQuery(proxyAuth)
}

type vsixDiagnostics struct{ buf bytes.Buffer }

func (d *vsixDiagnostics) Write(p []byte) (int, error) {
	d.buf.Write(p[:min(len(p), (128<<10)-d.buf.Len())])
	return len(p), nil
}
