//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

// TestSwiftSignedReleasesWithStockSwiftPM publishes releases signed by stock
// SwiftPM (cms-1.0.0, a P-256 code signing chain the publisher owns) and
// consumes them with SwiftPM's own signature validation. A repository whose
// signature policy names the publisher's root accepts them, refuses unsigned
// releases and signatures under another root, and serves the signature with
// each release; a repository without roots refuses signed releases rather
// than storing them unverified. Rotating the policy's roots withholds what the
// removed root signed. A proxy with the root verifies and serves signed
// upstream releases, and a proxy without roots refuses them. cratectl never
// signs: the publisher's key exists only for the stock client.
func TestSwiftSignedReleasesWithStockSwiftPM(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const signed, open, proxy, bare = "swift-signed", "swift-open", "swift-signed-proxy", "swift-bare-proxy"
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("swift-signed-reader"), provision("swift-signed-origin")

	// The proxies' remote is the signed repository behind an origin path that
	// answers without cratectl's private cache headers.
	const originBase = "/origin/"
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/swift/" + signed + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			if k != "Cache-Control" && k != "Pragma" && k != "Expires" && k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	registry := func(name string) string { return server.URL + "/swift/" + name + "/" }
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "swift-signed-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}
	mavenRepositories(t, s, admin,
		store.Repository{Name: signed, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: open, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.SwiftFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: bare, Format: store.SwiftFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})

	// The publisher's chain and a second, untrusted publisher's, written as
	// stock SwiftPM reads them: a PKCS#8 key and DER certificates, leaf first.
	private := t.TempDir()
	type publisher struct{ root, key, leaf, rootFile, trust string }
	issue := func(name string) publisher {
		t.Helper()
		fixture, err := crypt.NewCodeSigningFixture(name)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(private, "keys", strings.ToLower(strings.Fields(name)[0]))
		trust := filepath.Join(private, "trust", strings.ToLower(strings.Fields(name)[0]))
		p := publisher{root: fixture.RootPEM, key: filepath.Join(dir, "key.p8.der"), leaf: filepath.Join(dir, "leaf.der"), rootFile: filepath.Join(dir, "root.der"), trust: trust}
		for path, data := range map[string][]byte{p.key: fixture.KeyPKCS8, p.leaf: fixture.LeafDER, p.rootFile: fixture.RootDER, filepath.Join(trust, "root.cer"): fixture.RootDER} {
			if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, data, 0600) != nil {
				t.Fatal("publisher chain", path)
			}
		}
		return p
	}
	acme, rogue := issue("Acme Publisher"), issue("Rogue Publisher")
	signWith := func(p publisher) []string {
		return []string{"--private-key-path", p.key, "--cert-chain-paths", p.leaf, p.rootFile}
	}

	policies := 0
	setPolicy := func(token, name, body string) int {
		t.Helper()
		policies++
		return nugetHTTP(t, s, token, http.MethodPut, "/api/v1/repositories/"+name+"/signature-policy", []byte(body), "application/json", "Idempotency-Key", fmt.Sprintf("swift-policy-%d", policies)).Code
	}
	swiftPolicy := func(require bool, roots ...publisher) string {
		var pems []string
		for _, p := range roots {
			pems = append(pems, p.root)
		}
		body, err := json.Marshal(map[string]any{"policy": map[string]any{"swift_certificates": pems, "require_signed": require}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	for body, want := range map[string]int{
		`{"policy": {"public_keys": ["x"], "required_predicates": ["y"]}}`:                                       409,
		`{"policy": {"swift_certificates": ["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"]}}`: 409,
		`{"policy": {"swift_certificates": []}}`:                                                                 409,
	} {
		if code := setPolicy(owner, signed, body); code != want {
			t.Fatal("signature policy", body, code)
		}
	}
	if code := setPolicy(reader, signed, swiftPolicy(true, acme)); code != 403 {
		t.Fatal("a reader set a signature policy", code)
	}
	for name, want := range map[string]int{signed: 200, proxy: 200} {
		if code := setPolicy(owner, name, swiftPolicy(name == signed, acme)); code != want {
			t.Fatal("Swift signature policy", name, code)
		}
	}

	tokens := map[string]string{"admin": owner, "reader": reader}
	swiftEnv := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
	}
	global := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home, ".netrc"), "--config-path", filepath.Join(home, "config"),
			"--security-path", filepath.Join(home, "security"), "--cache-path", filepath.Join(home, "cache")}
	}
	runSwift := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = swiftEnv(user), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	// login writes what stock login records for a token credential (it refuses
	// plain HTTP) and, for a consumer, SwiftPM's signature validation: unsigned
	// releases and untrusted certificates are errors, and only the trusted
	// directory's roots count.
	login := func(user, name, trust string) {
		t.Helper()
		home := filepath.Join(private, "home", user)
		settings := map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registry(name), "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}}
		if trust != "" {
			settings["security"] = map[string]any{"default": map[string]any{"signing": map[string]any{
				"onUnsigned": "error", "onUntrustedCertificate": "error", "trustedRootCertificatesPath": trust, "includeDefaultTrustedRootCertificates": false,
				"validationChecks": map[string]any{"certificateExpiration": "enabled", "certificateRevocation": "disabled"}}}}
		}
		data, err := json.Marshal(settings)
		if err != nil || os.MkdirAll(filepath.Join(home, "config"), 0700) != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0700) != nil ||
			os.WriteFile(filepath.Join(home, "config", "registries.json"), data, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine 127.0.0.1 login token password "+tokens[user]+"\n"), 0600) != nil {
			t.Fatal("registry configuration", err)
		}
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("package source", path, err)
			}
		}
	}
	source := func(name, version, greeting string) string {
		dir := filepath.Join(private, "source", name+"-"+version)
		files := map[string]string{}
		switch name {
		case "Words":
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n"
			files["Sources/Words/Words.swift"] = "public let salutation = \"" + greeting + "\"\n"
		case "Greeter":
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\", products: [.library(name: \"Greeter\", targets: [\"Greeter\"])],\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n  targets: [.target(name: \"Greeter\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n"
			files["Sources/Greeter/Greeter.swift"] = "import Words\npublic func greet(_ name: String) -> String { \"\\(salutation), \\(name)" + greeting + "\" }\n"
			files["package-metadata.json"] = `{"description":"Signed greeter","repositoryURLs":["https://git.example.test/acme/greeter.git"],"author":{"name":"Acme"}}`
		}
		write(dir, files)
		return dir
	}
	attempts := 0
	publish := func(name, id, version, dir string, extra ...string) (string, error) {
		t.Helper()
		attempts++
		scratch := filepath.Join(private, "scratch", fmt.Sprintf("%s-%s-%s-%d", name, id, version, attempts))
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"package-registry"}, global("admin")...)
		args = append(args, "publish", id, version, "--url", registry(name), "--scratch-directory", scratch, "--allow-insecure-http")
		return runSwift("admin", dir, append(args, extra...)...)
	}
	get := func(token, name, path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, http.MethodGet, "/swift/"+name+"/"+path, nil, "", "Accept", "application/vnd.swift.registry.v1+json")
	}
	releases := func(name, id string) []string {
		t.Helper()
		var out struct {
			Releases map[string]any `json:"releases"`
		}
		w := get(reader, name, strings.Replace(id, ".", "/", 1))
		if w.Code == 404 {
			return nil
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("release list %d %s", w.Code, w.Body.String())
		}
		var versions []string
		for version := range out.Releases {
			versions = append(versions, version)
		}
		slices.Sort(versions)
		return versions
	}

	// Publication: the trusted publisher signs; unsigned releases and another
	// root's signatures are refused; a repository without roots refuses
	// signed releases and accepts unsigned ones.
	login("admin", signed, "")
	t.Logf("stock %s", strings.SplitN(func() string { out, _ := runSwift("admin", private, "--version"); return out }(), "\n", 2)[0])
	for _, release := range []struct{ name, id, version, greeting string }{{"Words", "example.words", "1.0.0", "Hello"}, {"Greeter", "example.greeter", "1.0.0", "!"}} {
		if out, err := publish(signed, release.id, release.version, source(release.name, release.version, release.greeting), signWith(acme)...); err != nil {
			t.Fatal("signed publication", release.id, err, out)
		}
	}
	if out, err := publish(signed, "example.words", "1.1.0", source("Words", "1.1.0", "Hi")); err == nil || !strings.Contains(out, "signed releases") {
		t.Fatal("an unsigned release was published under a policy requiring signatures", err, out)
	}
	if out, err := publish(signed, "example.words", "1.2.0", source("Words", "1.2.0", "Hey"), signWith(rogue)...); err == nil || !strings.Contains(out, "trusted roots") {
		t.Fatal("a release signed under an untrusted root was published", err, out)
	}
	if got := releases(signed, "example.words"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("refused releases were stored", got)
	}
	if out, err := publish(open, "example.words", "1.0.0", source("Words", "1.0.0", "Hello"), signWith(acme)...); err == nil || !strings.Contains(out, "signature policy") {
		t.Fatal("a repository without roots stored a signed release", err, out)
	}
	if out, err := publish(open, "example.words", "1.0.0", source("Words", "1.0.0", "Hello")); err != nil {
		t.Fatal("unsigned publication without a policy", err, out)
	}

	// Each signed release carries its signature: in the release metadata, on
	// the archive download and embedded in its manifest, by the publisher.
	var info struct {
		Resources []struct {
			Checksum string `json:"checksum"`
			Signing  struct {
				Signature string `json:"signatureBase64Encoded"`
				Format    string `json:"signatureFormat"`
			} `json:"signing"`
		} `json:"resources"`
		Metadata struct {
			Description string `json:"description"`
		} `json:"metadata"`
	}
	w := get(reader, signed, "example/greeter/1.0.0")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &info) != nil || len(info.Resources) != 1 || info.Resources[0].Signing.Format != "cms-1.0.0" || info.Metadata.Description != "Signed greeter" {
		t.Fatal("signed release metadata", w.Code, w.Body.String())
	}
	signature, err := base64.StdEncoding.DecodeString(info.Resources[0].Signing.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if signer, err := crypt.VerifyDetachedCMS(signature, info.Resources[0].Checksum, []string{acme.root}, time.Now()); err != nil || !strings.Contains(signer.Subject, "Acme Publisher") {
		t.Fatal("the served signature does not verify for the publisher", signer, err)
	}
	if w := get(reader, signed, "example/greeter/1.0.0.zip"); w.Code != 200 || w.Header().Get("X-Swift-Package-Signature-Format") != "cms-1.0.0" ||
		w.Header().Get("X-Swift-Package-Signature") != info.Resources[0].Signing.Signature || crypt.Digest(w.Body.Bytes()) != info.Resources[0].Checksum {
		t.Fatal("signed archive download", w.Code, w.Header())
	}
	if w := get(reader, signed, "example/greeter/1.0.0/Package.swift"); w.Code != 200 || !strings.Contains(w.Body.String(), "\n// signature: cms-1.0.0;") {
		t.Fatal("manifest signature", w.Code, w.Body.String())
	}
	if w := get(reader, open, "example/words/1.0.0"); w.Code != 200 || strings.Contains(w.Body.String(), "signing") {
		t.Fatal("unsigned release metadata", w.Code, w.Body.String())
	}

	// Stock consumption with SwiftPM's signature validation: trusting the
	// publisher's root resolves, builds and runs; trusting only another root
	// fails, as does an unsigned release.
	app := filepath.Join(private, "source", "App")
	write(app, map[string]string{
		"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
		"Sources/App/main.swift": "import Greeter\nprint(greet(\"signed registry\"))\n",
	})
	fresh := func(user string) {
		t.Helper()
		for _, dir := range []string{filepath.Join(private, "home", user, "cache"), filepath.Join(private, "home", user, "security"), filepath.Join(app, ".build")} {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Remove(filepath.Join(app, "Package.resolved"))
	}
	consume := func(name, trust string) (string, error) {
		t.Helper()
		fresh("reader")
		login("reader", name, trust)
		return runSwift("reader", app, append([]string{"run"}, append(global("reader"), "App")...)...)
	}
	if out, err := consume(signed, acme.trust); err != nil || !strings.Contains(out, "Hello, signed registry!") {
		t.Fatal("stock SwiftPM resolving signed releases with signature validation", err, out)
	}
	if out, err := consume(signed, rogue.trust); err == nil {
		t.Fatal("stock SwiftPM accepted a signature it does not trust", out)
	}
	words := filepath.Join(private, "source", "WordsApp")
	write(words, map[string]string{
		"Package.swift":               "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"WordsApp\",\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"WordsApp\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
		"Sources/WordsApp/main.swift": "import Words\nprint(salutation)\n",
	})
	fresh("reader")
	login("reader", open, acme.trust)
	if out, err := runSwift("reader", words, append([]string{"package"}, append(global("reader"), "resolve")...)...); err == nil {
		t.Fatal("stock SwiftPM accepted an unsigned release while requiring signatures", out)
	}

	// Rotating the policy's roots withholds what the removed root signed,
	// from listings and release reads alike; restoring it serves them again.
	if code := setPolicy(owner, signed, swiftPolicy(true, rogue)); code != 200 {
		t.Fatal("rotate roots", code)
	}
	if got := releases(signed, "example.greeter"); got != nil {
		t.Fatal("a release signed under a removed root stayed listed", got)
	}
	for _, path := range []string{"example/greeter/1.0.0", "example/greeter/1.0.0.zip", "example/greeter/1.0.0/Package.swift"} {
		if w := get(reader, signed, path); w.Code != 403 || !strings.Contains(w.Body.String(), "swift_signature_policy_unsatisfied") {
			t.Fatal("a release signed under a removed root was served", path, w.Code, w.Body.String())
		}
	}
	if code := setPolicy(owner, signed, swiftPolicy(false, acme, rogue)); code != 200 {
		t.Fatal("restore roots", code)
	}
	if got := releases(signed, "example.greeter"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("restored root", got)
	}

	// A proxy with the publisher's root verifies the remote's signatures and
	// serves them: stock SwiftPM validates them through it. A proxy without
	// roots refuses signed releases rather than serving them unverified.
	if out, err := consume(proxy, acme.trust); err != nil || !strings.Contains(out, "Hello, signed registry!") {
		t.Fatal("stock SwiftPM through a verifying proxy", err, out)
	}
	if w := get(reader, proxy, "example/greeter/1.0.0"); w.Code != 200 || !strings.Contains(w.Body.String(), `"signatureFormat":"cms-1.0.0"`) {
		t.Fatal("proxied signed release", w.Code, w.Body.String())
	}
	if w := get(reader, proxy, "example/greeter/1.0.0.zip"); w.Code != 200 || w.Header().Get("X-Swift-Package-Signature") == "" {
		t.Fatal("proxied signed archive", w.Code, w.Header())
	}
	greeterID, _ := swiftpkg.ParseIdentity("example", "greeter")
	if w := get(reader, bare, "example/greeter/1.0.0"); w.Code < 500 {
		t.Fatal("a proxy without roots served a signed release", w.Code, w.Body.String())
	}
	var record struct {
		LastError string `json:"last_error"`
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/api/v1/repositories/"+bare+"/cache?path="+url.QueryEscape(swiftpkg.ArchivePath(greeterID, "1.0.0")), nil, ""); w.Code != 200 ||
		json.Unmarshal(w.Body.Bytes(), &record) != nil || record.LastError != "upstream_swift_signature_untrusted" {
		t.Fatal("the bare proxy's refusal", w.Code, w.Body.String())
	}

	// Without require_signed, unsigned releases are accepted next to signed
	// ones. A proxy whose policy requires signatures caches such a release but
	// refuses to serve it; its listing, which comes from the remote, still
	// names the version.
	if out, err := publish(signed, "example.words", "1.1.0", source("Words", "1.1.0", "Hi")); err != nil {
		t.Fatal("unsigned publication once signatures are optional", err, out)
	}
	if code := setPolicy(owner, proxy, swiftPolicy(true, acme)); code != 200 {
		t.Fatal("require signatures at the proxy", code)
	}
	if w := get(reader, proxy, "example/words/1.1.0"); w.Code != 403 || !strings.Contains(w.Body.String(), "swift_signature_policy_unsatisfied") {
		t.Fatal("a proxy requiring signatures served an unsigned release", w.Code, w.Body.String())
	}
	if w := get(reader, proxy, "example/words/1.0.0.zip"); w.Code != 200 || w.Header().Get("X-Swift-Package-Signature") == "" {
		t.Fatal("a signed release through a proxy requiring signatures", w.Code)
	}
}
