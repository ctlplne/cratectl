//go:build integration && jetbrains_ide

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A stock headless installation into a fresh profile. The private test
// gateway uses a per-run client certificate to select one restricted reader.
// No plugin is launched. Fixtures contain only an XML file and inert text.
func TestJetBrainsIDEInstallsFromPrivateGroup(t *testing.T)   { installJetBrainsPlugins(t, "group") }
func TestJetBrainsIDEInstallsFromPrivateHosted(t *testing.T)  { installJetBrainsPlugins(t, "hosted") }
func TestJetBrainsIDEInstallsFromPrivateReplica(t *testing.T) { installJetBrainsPlugins(t, "replica") }

func TestJetBrainsIDEInstallsFromPrivateProxy(t *testing.T) { installJetBrainsPlugins(t, "proxy") }

func TestJetBrainsIDERetriesInterruptedDownload(t *testing.T) {
	installJetBrainsPlugins(t, "interrupted")
}

// Preserve the original response headers while terminating the body early.
// The stock installer must reject this response and leave no partial plugin.
type interruptedPluginResponse struct {
	http.ResponseWriter
	remaining int
	truncated *atomic.Int32
}

func (w *interruptedPluginResponse) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b[:min(len(b), w.remaining)])
	w.remaining -= n
	if err == nil && n < len(b) {
		w.truncated.Add(1)
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type ideDiagnostic struct{ buf bytes.Buffer }

func (d *ideDiagnostic) Write(b []byte) (int, error) {
	d.buf.Write(b[:min(len(b), (128<<10)-d.buf.Len())])
	return len(b), nil
}

// ideFiles are the parts of a stock IntelliJ Community installation the
// journeys use. The macOS app keeps them under Contents, and the Linux
// archive keeps them in its top directory.
type ideFiles struct{ info, keytool, options, launcher string }

func jetBrainsIDE(t *testing.T) ideFiles {
	t.Helper()
	home := os.Getenv("CRATECTL_IDEA_HOME")
	if !filepath.IsAbs(home) {
		t.Fatal("CRATECTL_IDEA_HOME must be the absolute path of IntelliJ Community: the app's Contents directory on macOS, the unpacked archive on Linux")
	}
	names := ideFiles{"product-info.json", "jbr/bin/keytool", "bin/idea64.vmoptions", "bin/idea"}
	if runtime.GOOS == "darwin" {
		names = ideFiles{"Resources/product-info.json", "jbr/Contents/Home/bin/keytool", "bin/idea.vmoptions", "MacOS/idea"}
	}
	return ideFiles{filepath.Join(home, names.info), filepath.Join(home, names.keytool), filepath.Join(home, names.options), filepath.Join(home, names.launcher)}
}

// jetBrainsClient is a stock headless IDE that trusts only the test gateway
// and shows it a certificate made for this test. The gateway accepts no other.
type jetBrainsClient struct {
	t              *testing.T
	ctx            context.Context
	idea           ideFiles
	home, password string
	env            []string
	gateway        *http.Server
}

func newJetBrainsClient(t *testing.T, ctx context.Context) *jetBrainsClient {
	t.Helper()
	home := t.TempDir()
	c := &jetBrainsClient{t: t, ctx: ctx, idea: jetBrainsIDE(t), home: home,
		env: []string{"HOME=" + home, "CFFIXED_USER_HOME=" + home, "TMPDIR=" + home, "XDG_CONFIG_HOME=" + home + "/xdg", "XDG_CACHE_HOME=" + home + "/cache", "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "SHELL=/bin/sh"}}
	var info struct{ Version, BuildNumber, ProductCode string }
	if err := json.Unmarshal(mustRead(t, c.idea.info), &info); err != nil || info.ProductCode != "IC" {
		t.Fatal("IntelliJ Community required", err)
	}
	t.Log("IntelliJ Community", info.Version, info.BuildNumber)
	var err error
	if c.password, err = crypt.Token(); err != nil {
		t.Fatal(err)
	}
	passfile := lifecycleFile(t, home, "test.pass", []byte(c.password+"\n"))
	keytool := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, c.idea.keytool, append(args, "-storepass:file", passfile, "-storetype", "PKCS12")...)
		command.Dir, command.Env = home, c.env
		if err := command.Run(); err != nil {
			t.Fatal("client TLS setup", args[0], err)
		}
	}
	cert, err := crypt.LocalIdentity("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keytool("-genkeypair", "-alias", "gallery", "-dname", "CN=cratectl-test-reader", "-keyalg", "EC", "-validity", "1", "-ext", "EKU=clientAuth", "-keystore", "caller.p12")
	keytool("-exportcert", "-rfc", "-alias", "gallery", "-keystore", "caller.p12", "-file", "caller.pem")
	keytool("-importcert", "-noprompt", "-alias", "registry", "-keystore", "trust.p12", "-file", lifecycleFile(t, home, "gallery-ca.pem", []byte(cert.CA)))
	config, err := crypt.GalleryFixtureTLS(cert, mustRead(t, filepath.Join(home, "caller.pem")))
	if err != nil {
		t.Fatal(err)
	}
	c.gateway = &http.Server{TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	return c
}

// install runs the IDE's own installPlugins command with everything the IDE
// keeps in the profile directory.
func (c *jetBrainsClient) install(profile, feed string, ids ...string) ([]byte, error) {
	c.t.Helper()
	opts := []string{
		"-Duser.home=" + profile, "-Djava.io.tmpdir=" + profile, "-Djava.awt.headless=true", "-Didea.config.path=" + profile + "/config", "-Didea.system.path=" + profile + "/system",
		"-Didea.plugins.path=" + profile + "/plugins", "-Didea.log.path=" + profile + "/log", "-Didea.updates.enabled=false", "-Didea.plugins.host=https://127.0.0.1:38443/marketplace",
		"-Didea.headless.enable.statistics=false", "-Didea.fatal.error.notification=disabled",
		"-Dhttps.proxyHost=127.0.0.1", "-Dhttps.proxyPort=38443", "-Dhttp.proxyHost=127.0.0.1", "-Dhttp.proxyPort=38443", "-Dhttp.nonProxyHosts=127.0.0.1|localhost",
		"-Djavax.net.ssl.trustStore=" + c.home + "/trust.p12", "-Djavax.net.ssl.trustStorePassword=" + c.password,
		"-Djavax.net.ssl.keyStore=" + c.home + "/caller.p12", "-Djavax.net.ssl.keyStorePassword=" + c.password,
		"-XX:-HeapDumpOnOutOfMemoryError", "-Xmx1024m",
	}
	vm := lifecycleFile(c.t, profile, "client.vmoptions", []byte(string(mustRead(c.t, c.idea.options))+"\n"+strings.Join(opts, "\n")+"\n"))
	cmd := exec.CommandContext(c.ctx, c.idea.launcher, append(append([]string{"installPlugins"}, ids...), feed)...)
	cmd.Env, cmd.Dir = append(slices.Clone(c.env), "IDEA_VM_OPTIONS="+vm), profile
	cmd.WaitDelay = 5 * time.Second
	diagnostic := new(ideDiagnostic)
	cmd.Stdout, cmd.Stderr = diagnostic, diagnostic
	err := cmd.Run()
	return diagnostic.buf.Bytes(), err
}

// The IDE has no setting for a registry credential, so it reaches cratectld
// through a gateway that knows who sits at it and adds that person's
// credential. Everything else goes to the daemon itself.
func TestJetBrainsIDEAccessRulesHoldAcrossKills(t *testing.T) {
	const origin = "https://127.0.0.1:38443"
	const id = "dev.cratectl.words"
	const plugin = "plugins/" + id + "/1.0.0.jar"
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	client := newJetBrainsClient(t, ctx)
	f := newReclaimProcesses(t, "jetbrains-access")
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := free.Addr().String()
	free.Close()
	var mu sync.Mutex
	person, answers := "", map[string]int{}
	proxy := &httputil.ReverseProxy{ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "https", Host: listen})
			mu.Lock()
			defer mu.Unlock()
			r.Out.Header.Set("Authorization", "Bearer "+person)
		},
		ModifyResponse: func(r *http.Response) error {
			mu.Lock()
			defer mu.Unlock()
			answers[r.Request.URL.Path] = r.StatusCode
			return nil
		}}
	gateway := client.gateway
	gateway.Handler = proxy
	ln, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- gateway.ServeTLS(ln, "", "") }()
	defer func() { gateway.Close(); <-stopped }()
	accessJourney{format: "jetbrains", governs: func(path string) bool { return path == plugin },
		serve: func(label string) *exec.Cmd {
			daemon := f.serveTLSOn(label, listen, origin)
			// The gateway verifies the daemon's own certificate.
			mu.Lock()
			defer mu.Unlock()
			proxy.Transport = f.client(0).Transport
			return daemon
		},
		publish: func(token, repo, text string) (string, error) {
			dir := t.TempDir()
			jar := lifecycleFile(t, dir, "plugin.jar", zipJar(t, "META-INF/plugin.xml", `<idea-plugin><id>`+id+`</id><name>Owned words</name><version>1.0.0</version><vendor>cratectl</vendor>`+
				`<description>`+text+`</description><idea-version since-build="241"/><depends>com.intellij.modules.platform</depends></idea-plugin>`))
			header := lifecycleFile(t, dir, "header", []byte("Authorization: Bearer "+token+"\n"))
			return lifecycleClient(t, dir, token, nil, curl, "--disable", "--silent", "--show-error", "--fail-with-body", "--cacert", f.ca, "--header", "@"+header, "--upload-file", jar, f.url()+"/jetbrains/"+repo+"/"+plugin)
		},
		fetch: func(token, endpoint string) (string, string) {
			mu.Lock()
			person, answers = token, map[string]int{}
			mu.Unlock()
			profile := t.TempDir()
			feed := "/jetbrains/" + endpoint + "/updatePlugins.xml"
			_, err := client.install(profile, origin+feed, id)
			mu.Lock()
			defer mu.Unlock()
			seen := fmt.Sprint("the gateway saw ", answers, "; the IDE ended with ", err)
			if answers[feed] == 0 {
				t.Fatal("the IDE did not read its plugin list: ", seen)
			}
			installed, _ := filepath.Glob(filepath.Join(profile, "plugins", "*.jar"))
			if len(installed) == 0 {
				if err == nil {
					t.Fatal("the IDE reported success without the plugin: ", seen)
				}
				return "", seen
			}
			descriptor, readErr := zipMemberText(mustRead(t, installed[0]), "META-INF/plugin.xml")
			if err != nil || readErr != nil || len(installed) != 1 {
				t.Fatal("installed plugin", installed, readErr, seen)
			}
			_, text, _ := strings.Cut(descriptor, "<description>")
			text, _, _ = strings.Cut(text, "</description>")
			return text, seen
		}}.run(f, "jetbrains-access")
}

// The newest release is published with the command that the console shows, and
// the IDE uses the feed that it shows.
func TestJetBrainsIDEConsoleTemplate(t *testing.T) { installJetBrainsPlugins(t, "template") }

func installJetBrainsPlugins(t *testing.T, mode string) {
	const origin = "https://127.0.0.1:38443"
	const source = "private"
	feed := source
	if mode == "group" {
		feed = "gallery"
	}
	prefix := "/jetbrains/" + feed + "/"
	const baseID = "dev.cratectl.base"
	const appID = "dev.cratectl.editor"
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	client := newJetBrainsClient(t, ctx)
	home := client.home

	p, done := newReplicationPairOn(t, "gallery-copy", true, mode == "proxy")
	stop := sync.OnceFunc(done)
	defer stop()
	s, adminToken, admin := p.s, p.sourceOwner, p.source
	mavenRepositories(t, s, admin, store.Repository{Name: source, Format: "jetbrains", Access: "restricted", RequireReview: true})
	if mode == "group" {
		mavenRepositories(t, s, admin, store.Repository{Name: feed, Format: "jetbrains", Access: "restricted", Mode: "group", RequireReview: true, Settings: store.RepositorySettings{Members: []string{source}}})
	}
	gallery, template := origin+prefix+"updatePlugins.xml", ""
	if mode == "template" {
		s.PublicURL = origin
		template = consoleTemplate(t, p.base, adminToken, source)
		gallery = templateLines(t, template, origin, 1)
	}
	files := map[string][]byte{}
	for _, v := range []string{"1.9", "1.10"} {
		files["plugins/"+baseID+"/"+v+".jar"] = jetBrainsFixture(t, baseID, v, "241", "", "", false)
		files["plugins/"+appID+"/"+v+".zip"] = jetBrainsFixture(t, appID, v, "241", "", baseID, true)
	}
	for path, b := range files {
		if template != "" && path == "plugins/"+appID+"/1.10.zip" {
			templateUpload(t, template, p.base, p.caFile, adminToken, b, "editor.zip", "dev.example.editor", appID)
		} else if w := galleryRequest(s, adminToken, "PUT", "/jetbrains/private/"+path, b); w.Code != 201 {
			t.Fatal("publish", path, w.Code)
		}
		galleryDecide(t, s, admin, "private", path, b, "allowed")
	}
	if mode == "replica" {
		galleryGrant(t, s, admin, source, "replication-feed-reader", true, false)
		mavenRepositories(t, p.rs, p.replica, store.Repository{Name: source, Format: "jetbrains", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
				Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + source + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
		if result := p.sync(source); result["copied"] != 4 {
			t.Fatal("replication", result)
		}
		s, admin = p.rs, p.replica
		for path, b := range files {
			galleryDecide(t, s, admin, source, path, b, "allowed")
		}
	}
	// Reuse the same loopback address for the authenticated gateway.
	// The registry, storage and tenant databases remain live.
	dsn := p.ownerDSN
	if mode == "proxy" {
		p.stopReplica()
		upstreamReader := galleryToken(t, p.ownerDSN, p.source.Tenant, "gallery-origin-reader", "reader")
		galleryGrant(t, p.s, p.source, source, "gallery-origin-reader", true, false)
		url := p.base + prefix
		s, admin, dsn = p.rs, p.replica, p.replicaDSN
		s.UpstreamCredentials[admin.Tenant+"/gallery-reader"] = UpstreamCredential{AllowedURL: url, Value: upstreamReader}
		mavenRepositories(t, s, admin, store.Repository{Name: source, Mode: "proxy", Format: "jetbrains", Access: "restricted", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: url, Networks: s.PrivateUpstreamNetworks, CredentialRef: "gallery-reader"},
			Cache:    store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 30, RequireChecksum: true}}})
	} else {
		stop()
	}
	reader := galleryToken(t, dsn, admin.Tenant, "gallery-reader", "reader")
	galleryGrant(t, s, admin, source, "gallery-reader", true, false)
	if mode == "group" {
		galleryGrant(t, s, admin, feed, "gallery-reader", true, false)
	}
	const dep = "plugins/" + baseID + "/1.10.jar"
	const app = "plugins/" + appID + "/1.10.zip"
	var mu sync.Mutex
	var truncated atomic.Int32
	interrupt := mode == "interrupted"
	requests := map[string]int{}
	gateway := client.gateway
	gateway.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, prefix)
		if !ok || (path != "updatePlugins.xml" && files[path] == nil) || r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(403)
			return
		}
		mu.Lock()
		requests[path]++
		if interrupt && path == app {
			w = &interruptedPluginResponse{ResponseWriter: w, remaining: len(files[path]) / 2, truncated: &truncated}
		}
		mu.Unlock()
		r.Header.Set("Authorization", "Bearer "+reader)
		s.ServeHTTP(w, r)
	})
	ln, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- gateway.ServeTLS(ln, "", "") }()
	defer func() { gateway.Close(); <-stopped }()
	install := func(ids ...string) ([]byte, error) {
		return client.install(home, gallery, ids...)
	}
	if interrupt {
		_, first := install(appID)
		mu.Lock()
		attempts := requests[app]
		interrupt = false
		requests = map[string]int{}
		mu.Unlock()
		if first == nil || attempts == 0 || truncated.Load() == 0 || ctx.Err() != nil {
			t.Fatal("interrupted archive did not cause an installation failure", attempts, first)
		}
		entries, inspectErr := os.ReadDir(filepath.Join(home, "plugins"))
		if inspectErr != nil && !os.IsNotExist(inspectErr) {
			t.Fatal(inspectErr)
		}
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), ".jar") || strings.HasSuffix(entry.Name(), ".zip") {
				t.Fatal("interrupted install left plugin content in the profile")
			}
		}
		t.Log("IntelliJ rejected truncated ZIP, attempts", attempts, "retrying in the same profile")
	}
	raw, err := install(baseID, appID)
	mu.Lock()
	defer mu.Unlock()
	t.Log("Authenticated requests", requests)
	if err != nil || requests["updatePlugins.xml"] == 0 || requests[dep] == 0 || requests[app] == 0 || len(requests) != 3 {
		// Report only bounded diagnostic categories. IDE logs can contain
		// user paths, system properties and transient TLS configuration.
		for _, term := range []string{"SSLHandshakeException", "Connection refused", "Invalid filename returned by a server", "not compatible", "installed", "failed", "Cannot", "Exception", "license", "agreement", "Error", "Unknown command", "Unable to"} {
			if bytes.Contains(raw, []byte(term)) {
				t.Log("IDE diagnostic", term)
			}
		}
		t.Fatal("stock installation did not consume both selected distributions", err)
	}
	// The application is a ZIP and the dependency is a standalone JAR.
	// Check the exact files the installer retained, without starting the IDE.
	z, err := zip.NewReader(bytes.NewReader(files[app]), int64(len(files[app])))
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string][]byte{"dependency": files[dep]}
	for _, entry := range z.File {
		body, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.LimitReader(body, 1<<20))
		body.Close()
		if err != nil {
			t.Fatal(err)
		}
		wanted[entry.Name] = b
	}
	err = filepath.WalkDir(filepath.Join(home, "plugins"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() && strings.HasSuffix(path, ".jar") {
			file := mustRead(t, path)
			for name, want := range wanted {
				if bytes.Equal(file, want) {
					delete(wanted, name)
				}
			}
		}
		return nil
	})
	if err != nil || len(wanted) != 0 {
		t.Fatal("installed JARs do not match selected plugin and dependency", len(wanted), err)
	}
}
