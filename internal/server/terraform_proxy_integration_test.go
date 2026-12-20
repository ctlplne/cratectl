//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// terraformOriginEdits changes what the test's remote registry answers:
// static files, module download locations and edits to provider download
// descriptions, keyed by the path under the origin.
type terraformOriginEdits struct {
	static   map[string][]byte
	location map[string]string
	edit     map[string]func(map[string]any)
}

// Stock OpenTofu installs modules and a signed provider through a Terraform
// proxy of a remote registry. The proxy fills a module version only from an
// archive that passes the publication rules and a provider version only
// when its SHA256SUMS verifies with a key the remote serves and each zip has
// the digest SHA256SUMS lists. Versions whose bytes do not verify stay
// unlisted until a later fill succeeds, cached bytes never change, listings
// follow current policy and review, and the cache serves while the remote is
// down. Writes and another tenant fail closed.
func TestTerraformProxyWithStockOpenTofuVerifiesModulesAndProvidersAcrossPolicyAndOutage(t *testing.T) {
	for _, client := range iacClients(t) {
		t.Run(client.name, func(t *testing.T) { terraformProxyJourney(t, client.path) })
	}
}

func terraformProxyJourney(t *testing.T, tofu string) {
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goTool); err != nil {
		if goTool, err = exec.LookPath("go"); err != nil {
			t.Fatal("the Go toolchain is required to build the provider plugin", err)
		}
	}
	private := t.TempDir()
	plugin := filepath.Join(private, "terraform-provider-cratectl")
	build := exec.Command(goTool, "-C", filepath.Join("..", "..", "integrations", "terraform"), "build", "-mod=readonly", "-trimpath", "-o", plugin, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-mod=readonly", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("build provider plugin", err, string(out))
	}
	executable, err := os.ReadFile(plugin)
	if err != nil {
		t.Fatal(err)
	}

	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	// The provider plugin is tens of MiB; the shared fixture caps objects at 1 MiB.
	if s.Blobs, err = blob.New(t.TempDir(), 256<<20); err != nil {
		t.Fatal(err)
	}
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy, review = "tf-origin", "tf-proxy", "tf-proxy-review"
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
	reader, credential := provision("tf-proxy-reader"), provision("tf-proxy-origin")

	// The remote is a hosted repository behind an origin path that serves
	// its own service discovery, answers without cratectl's private cache
	// headers, and can go offline or change what it answers.
	const originBase = "/origin/"
	var offline atomic.Bool
	var calls, foreignAuth atomic.Int64
	var edits atomic.Pointer[terraformOriginEdits]
	edits.Store(&terraformOriginEdits{})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		e := edits.Load()
		if body, ok := e.static[rest]; ok {
			_, _ = w.Write(body)
			return
		}
		if location, ok := e.location[rest]; ok {
			w.Header().Set("X-Terraform-Get", location)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var target string
		switch {
		case rest == ".well-known/terraform.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"modules.v1":"/origin/modules/","providers.v1":"/origin/providers/"}`))
			return
		case strings.HasPrefix(rest, "modules/"):
			target = "/terraform/" + origin + "/v1/" + rest
		case strings.HasPrefix(rest, "providers/") && strings.Count(rest, "/") >= 3:
			// The remote's namespace is the proxy's name; the origin
			// repository is its own provider namespace.
			parts := strings.SplitN(rest, "/", 3)
			target = "/terraform/" + origin + "/v1/providers/" + origin + "/" + parts[2]
		case strings.HasPrefix(rest, "_grant/"):
			target = "/terraform/" + rest
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = target
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		local := func(v string) string {
			return strings.ReplaceAll(v, server.URL+"/terraform/_grant/", server.URL+originBase+"_grant/")
		}
		for k, v := range recorded.Header() {
			switch k {
			case "Cache-Control", "Pragma", "Expires", "Content-Length":
			case "X-Terraform-Get":
				w.Header().Set(k, local(v[0]))
			default:
				w.Header()[k] = v
			}
		}
		body := recorded.Body.Bytes()
		if strings.HasPrefix(recorded.Header().Get("Content-Type"), "application/json") {
			body = []byte(local(string(body)))
			if edit, ok := e.edit[rest]; ok {
				var described map[string]any
				if json.Unmarshal(body, &described) != nil {
					t.Error("edit a description that is not JSON", rest)
				}
				edit(described)
				body, _ = json.Marshal(described)
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(body)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "tf-proxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: review, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	call := func(token, method, path string, body []byte, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, method, path, body, "application/gzip", headers...)
	}
	redeem := func(grant string) *httptest.ResponseRecorder {
		t.Helper()
		u, err := url.Parse(grant)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.Path, nil))
		return w
	}

	// The remote's modules: words 1.0.0 and 1.1.0, greeter 1.0.0 whose nested
	// words source is the proxy, and hidden 1.0.0 that nobody fetches.
	module := func(files map[string]string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		for _, name := range slices.Sorted(maps.Keys(files)) {
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(files[name]))
		}
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("module archive")
		}
		return out.Bytes()
	}
	words := func(salutation string) []byte {
		return module(map[string]string{"main.tf": "output \"salutation\" {\n  value = \"" + salutation + "\"\n}\n"})
	}
	publishModule := func(address, version string, archive []byte) {
		t.Helper()
		if w := call(owner, http.MethodPut, "/terraform/"+origin+"/v1/modules/"+address+"/"+version, archive); w.Code != 201 {
			t.Fatal("publish module", address, version, w.Code, w.Body.String())
		}
	}
	words10, words11, words12 := words("Hello"), words("Howdy"), words("Hola")
	greeter := module(map[string]string{"main.tf": "module \"words\" {\n  source  = \"" + host + "/" + proxy + "__example/words/null\"\n  version = \"~> 1.0\"\n}\n" +
		"output \"greeting\" {\n  value = \"${module.words.salutation}, proxy\"\n}\n"})
	publishModule("example/words/null", "1.0.0", words10)
	publishModule("example/words/null", "1.1.0", words11)
	publishModule("example/greeter/null", "1.0.0", greeter)
	publishModule("example/hidden/null", "1.0.0", words("Hidden"))

	// The remote's provider: cratectl 1.0.0 signed by the publisher's key.
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	seed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	publisherKey, err := crypt.NewOpenPGPEd25519Fixture(seed(3), created, "remote publisher <publisher@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := crypt.NewOpenPGPEd25519Fixture(seed(9), created, "unrelated key <other@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	hostPlatform := runtime.GOOS + "_" + runtime.GOARCH
	platformPath := strings.Replace(hostPlatform, "_", "/", 1)
	zipped := func(version string, body []byte) []byte {
		t.Helper()
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		h := &zip.FileHeader{Name: "terraform-provider-cratectl_v" + version, Method: zip.Deflate}
		h.SetMode(0o755)
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(body)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	providerZips, providerSums := map[string][]byte{}, map[string][]byte{}
	publishProvider := func(version string) {
		t.Helper()
		base := "terraform-provider-cratectl_" + version
		providerZips[version] = zipped(version, executable)
		type file struct {
			name string
			body []byte
		}
		files := []file{{base + "_" + hostPlatform + ".zip", providerZips[version]}, {base + "_manifest.json", []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)}}
		var sums strings.Builder
		for _, f := range files {
			sums.WriteString(crypt.Digest(f.body) + "  " + f.name + "\n")
		}
		providerSums[version] = []byte(sums.String())
		signature, err := publisherKey.DetachSign(providerSums[version], created)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file{base + "_SHA256SUMS", providerSums[version]}, file{base + "_SHA256SUMS.sig", signature}, file{"signing-key.asc", publisherKey.PublicKey()})
		var out bytes.Buffer
		w := tar.NewWriter(&out)
		for _, f := range files {
			if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(f.body)
		}
		_ = w.Close()
		if w := nugetHTTP(t, s, owner, http.MethodPut, "/terraform/"+origin+"/v1/providers/"+origin+"/cratectl/"+version, out.Bytes(), "application/x-tar"); w.Code != 201 {
			t.Fatal("publish provider", version, w.Code, w.Body.String())
		}
	}
	publishProvider("1.0.0")

	versions := func(token, repo, address string) []string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/"+repo+"/v1/modules/"+address+"/versions", nil)
		if w.Code == 404 {
			return nil
		}
		var out struct {
			Modules []struct {
				Versions []struct {
					Version string `json:"version"`
				} `json:"versions"`
			} `json:"modules"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Modules) != 1 {
			t.Fatalf("module versions %d %s", w.Code, w.Body.String())
		}
		var got []string
		for _, v := range out.Modules[0].Versions {
			got = append(got, v.Version)
		}
		slices.Sort(got)
		return got
	}
	providerVersions := func(token, repo string) []string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/_/providers/"+repo+"/cratectl/versions", nil)
		if w.Code == 404 {
			return nil
		}
		var out struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("provider versions %d %s", w.Code, w.Body.String())
		}
		var got []string
		for _, v := range out.Versions {
			got = append(got, v.Version)
		}
		slices.Sort(got)
		return got
	}
	force := []string{"Cache-Control", "no-cache"}

	// Stock OpenTofu installs through the proxy.
	tofurc := filepath.Join(private, "tofurc")
	if err := os.WriteFile(tofurc, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+server.URL+"/terraform/_/modules/\"\n"+
		"    \"providers.v1\" = \""+server.URL+"/terraform/_/providers/\"\n  }\n}\ncredentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// go-plugin listens on a Unix socket under TMPDIR; macOS limits socket
	// paths to 104 bytes, which a test-named temporary directory exceeds.
	sockets, err := os.MkdirTemp("", "tfp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	runTofu := func(app string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tofu, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + sockets, "TF_CLI_CONFIG_FILE=" + tofurc,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	mustTofu := func(app string, args ...string) string {
		t.Helper()
		out, err := runTofu(app, args...)
		if err != nil {
			t.Fatal("tofu", args, err, out)
		}
		return out
	}
	apps := 0
	application := func(repo, extra string) string {
		t.Helper()
		apps++
		app := filepath.Join(private, "app-"+strings.Repeat("x", apps))
		body := "terraform {\n  required_providers {\n    cratectl = {\n      source  = \"" + host + "/" + repo + "/cratectl\"\n      version = \">= 1.0.0\"\n    }\n  }\n}\n" +
			"module \"words\" {\n  source  = \"" + host + "/" + repo + "__example/words/null\"\n  version = \">= 1.0.0\"\n}\n" +
			"output \"salutation\" {\n  value = module.words.salutation\n}\n" + extra
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte(body), 0600) != nil {
			t.Fatal("configuration", err)
		}
		return app
	}
	installed := func(app string) (string, string) {
		t.Helper()
		mustTofu(app, "init", "-input=false", "-no-color")
		mustTofu(app, "apply", "-auto-approve", "-input=false", "-no-color")
		lock, err := os.ReadFile(filepath.Join(app, ".terraform.lock.hcl"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(mustTofu(app, "output", "-raw", "salutation")), string(lock)
	}
	locked := func(lock, version string) bool {
		return strings.Contains(lock, `version     = "`+version+`"`) && strings.Contains(lock, "zh:"+crypt.Digest(providerZips[version]))
	}
	t.Logf("stock %s", strings.SplitN(mustTofu(private, "version"), "\n", 2)[0])
	first := application(proxy, "module \"greeter\" {\n  source  = \""+host+"/"+proxy+"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\n"+
		"output \"greeting\" {\n  value = module.greeter.greeting\n}\n")
	salutation, lock := installed(first)
	if salutation != "Howdy" || !locked(lock, "1.0.0") {
		t.Fatal("install through the proxy", salutation, lock)
	}
	if out := strings.TrimSpace(mustTofu(first, "output", "-raw", "greeting")); out != "Howdy, proxy" {
		t.Fatal("nested module through the proxy", out)
	}
	wordsAddress, _ := tfmodule.ParseAddress("example", "words", "null")
	proxyProvider, _ := tfprovider.ParseAddress(proxy, "cratectl")
	cachedDigest := func(repo, path string) string {
		t.Helper()
		a, err := s.DB.TerraformProxyCached(ctx, admin, repo, path)
		if err != nil {
			return ""
		}
		return a.Digest
	}
	zipPath := func(version string) string {
		return tfprovider.FilePath(proxyProvider, version, tfprovider.ZipName(proxyProvider, version, runtime.GOOS, runtime.GOARCH))
	}
	if cachedDigest(proxy, tfmodule.ArchivePath(wordsAddress, "1.1.0")) != crypt.Digest(words11) || cachedDigest(proxy, zipPath("1.0.0")) != crypt.Digest(providerZips["1.0.0"]) ||
		cachedDigest(proxy, tfprovider.FilePath(proxyProvider, "1.0.0", tfprovider.SumsName(proxyProvider, "1.0.0"))) != crypt.Digest(providerSums["1.0.0"]) {
		t.Fatal("the proxy did not cache the remote's exact bytes")
	}
	if cachedDigest(proxy, tfmodule.ArchivePath(wordsAddress, "1.0.0")) != "" {
		t.Fatal("the proxy cached a version no client asked for")
	}
	var search struct {
		Modules []struct {
			ID string `json:"id"`
		} `json:"modules"`
	}
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/search?q=example", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &search) != nil ||
		len(search.Modules) != 2 || search.Modules[0].ID != "example/greeter/null/1.0.0" || search.Modules[1].ID != "example/words/null/1.1.0" {
		t.Fatal("search through the proxy lists cached modules", w.Code, w.Body.String())
	}

	// A denied cached version is withdrawn; a deleted provider zip withdraws
	// its only platform until it is restored.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	words11Path := tfmodule.ArchivePath(wordsAddress, "1.1.0")
	decide(proxy, words11Path, crypt.Digest(words11), "denied")
	if got := strings.Join(versions(reader, proxy, "example/words/null"), ","); got != "1.0.0" {
		t.Fatal("a denied version stayed listed", got)
	}
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/1.1.0/download", nil); w.Code == 204 {
		t.Fatal("a denied version was described", w.Header().Get("X-Terraform-Get"))
	}
	if salutation, _ := installed(application(proxy, "")); salutation != "Hello" {
		t.Fatal("install with the newest version denied", salutation)
	}
	decide(proxy, words11Path, crypt.Digest(words11), "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, proxy, zipPath("1.0.0"))
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+proxy+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: zipPath("1.0.0"), Digest: crypt.Digest(providerZips["1.0.0"]),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Terraform proxy lifecycle proof"}, "terraform-proxy-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got := providerVersions(reader, proxy); got != nil {
		t.Fatal("a provider version with its only zip deleted was listed", got)
	}
	if out, err := runTofu(application(proxy, ""), "init", "-input=false", "-no-color"); err == nil {
		t.Fatal("tofu installed a provider whose zip was deleted", out)
	}
	lifecycle("restore")
	if got := strings.Join(providerVersions(reader, proxy), ","); got != "1.0.0" {
		t.Fatal("provider after restore", got)
	}
	keyPath := tfprovider.FilePath(proxyProvider, "1.0.0", tfprovider.KeyFile)
	decide(proxy, keyPath, cachedDigest(proxy, keyPath), "denied")
	if got := providerVersions(reader, proxy); got != nil {
		t.Fatal("a provider version with its signing key denied was listed", got)
	}
	decide(proxy, keyPath, cachedDigest(proxy, keyPath), "allowed")

	// Bytes that do not verify: words 1.2.0's archive has no configuration
	// at its root, provider 1.1.0's signature is by a key the remote does not
	// serve and provider 1.2.0's zip is not the one SHA256SUMS lists. Each
	// fails its fill and stays unlisted.
	publishModule("example/words/null", "1.2.0", words12)
	publishProvider("1.1.0")
	publishProvider("1.2.0")
	forged, err := otherKey.DetachSign(providerSums["1.1.0"], created)
	if err != nil {
		t.Fatal(err)
	}
	description := func(version string) string {
		return "providers/" + proxy + "/cratectl/" + version + "/download/" + platformPath
	}
	edits.Store(&terraformOriginEdits{
		static: map[string][]byte{
			"files/words-1.2.0.tar.gz": module(map[string]string{"docs/README.md": "no configuration\n"}),
			"files/forged.sig":         forged,
			"files/other.zip":          zipped("1.2.0", append(slices.Clone(executable), 0)),
		},
		location: map[string]string{"modules/example/words/null/1.2.0/download": server.URL + originBase + "files/words-1.2.0.tar.gz"},
		edit: map[string]func(map[string]any){
			description("1.1.0"): func(d map[string]any) { d["shasums_signature_url"] = server.URL + originBase + "files/forged.sig" },
			description("1.2.0"): func(d map[string]any) { d["download_url"] = server.URL + originBase + "files/other.zip" },
		},
	})
	// Each install meets one of them: the module, then provider 1.2.0, then
	// 1.1.0; the fourth installs what verified. The proxy's cached version
	// lists must first go stale, or a fast first install still resolves the
	// module from a list without 1.2.0.
	time.Sleep(time.Duration(cache.FreshSeconds)*time.Second + 500*time.Millisecond)
	retried := application(proxy, "")
	var failures []string
	for attempt := 0; attempt < 5; attempt++ {
		out, err := runTofu(retried, "init", "-input=false", "-no-color")
		if err == nil {
			break
		}
		failures = append(failures, out)
	}
	if len(failures) != 3 {
		t.Fatal("installs before tofu settled on verified versions", len(failures), failures)
	}
	if salutation, lock := installed(retried); salutation != "Howdy" || !locked(lock, "1.0.0") {
		t.Fatal("install after bytes that do not verify", salutation, lock)
	}
	if got := strings.Join(versions(reader, proxy, "example/words/null"), ","); got != "1.0.0,1.1.0" {
		t.Fatal("an archive that did not verify was listed", got)
	}
	if got := strings.Join(providerVersions(reader, proxy), ","); got != "1.0.0" {
		t.Fatal("a provider version that did not verify was listed", got)
	}
	for path, want := range map[string]string{
		tfmodule.ArchivePath(wordsAddress, "1.2.0"):                                              "upstream_archive_invalid",
		tfprovider.FilePath(proxyProvider, "1.1.0", tfprovider.SumsName(proxyProvider, "1.1.0")): "upstream_integrity_failure",
		zipPath("1.2.0"): "upstream_integrity_failure",
	} {
		lease, err := s.DB.Retrieval(ctx, admin, proxy, path)
		if err != nil || lease.State != "failed" || lease.LastError != want || cachedDigest(proxy, path) != "" {
			t.Fatal("fill of", path, lease.State, lease.LastError, err)
		}
	}
	// A location that is not a plain archive URL is refused too.
	edits.Store(&terraformOriginEdits{location: map[string]string{"modules/example/words/null/1.2.0/download": "git::https://example.invalid/words.git?ref=v1.2.0"}})
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/1.2.0/download", nil, force...); w.Code == 204 {
		t.Fatal("the proxy followed a go-getter location")
	}
	if lease, _ := s.DB.Retrieval(ctx, admin, proxy, tfmodule.ArchivePath(wordsAddress, "1.2.0")); lease.LastError != "upstream_terraform_location_unsupported" {
		t.Fatal("go-getter location", lease.LastError)
	}
	// Once the remote serves the published bytes, a fresh request fills them.
	edits.Store(&terraformOriginEdits{})
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/1.2.0/download", nil, force...); w.Code != 204 {
		t.Fatal("refill after the remote recovered", w.Code, w.Body.String())
	}
	for _, version := range []string{"1.1.0", "1.2.0"} {
		if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/providers/"+proxy+"/cratectl/"+version+"/download/"+platformPath, nil, force...); w.Code != 200 {
			t.Fatal("provider refill after the remote recovered", version, w.Code, w.Body.String())
		}
	}
	if salutation, lock := installed(application(proxy, "")); salutation != "Hola" || !locked(lock, "1.2.0") {
		t.Fatal("install after refill", salutation, lock)
	}

	// Cached bytes never change: a remote that moves words 1.0.0 to other
	// valid bytes does not replace what the proxy cached.
	edits.Store(&terraformOriginEdits{
		static:   map[string][]byte{"files/words-1.0.0.tar.gz": words("Replaced")},
		location: map[string]string{"modules/example/words/null/1.0.0/download": server.URL + originBase + "files/words-1.0.0.tar.gz"},
	})
	w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/1.0.0/download", nil, force...)
	if w.Code != 204 {
		t.Fatal("download after the remote moved a cached version", w.Code, w.Body.String())
	}
	if got := redeem(w.Header().Get("X-Terraform-Get")); got.Code != 200 || !bytes.Equal(got.Body.Bytes(), words10) {
		t.Fatal("the remote replaced cached bytes", got.Code)
	}
	if cachedDigest(proxy, tfmodule.ArchivePath(wordsAddress, "1.0.0")) != crypt.Digest(words10) {
		t.Fatal("the cached archive changed")
	}
	if got := strings.Join(versions(reader, proxy, "example/words/null"), ","); got != "1.0.0,1.1.0,1.2.0" {
		t.Fatal("a cached version the remote moved was withdrawn", got)
	}
	// A location inside the remote that does not name a gzip tar archive, and
	// service discovery outside the configured upstream, are refused.
	publishModule("example/words/null", "1.3.0", words("Ciao"))
	edits.Store(&terraformOriginEdits{
		static:   map[string][]byte{"files/words-1.3.0.zip": words("Ciao")},
		location: map[string]string{"modules/example/words/null/1.3.0/download": server.URL + originBase + "files/words-1.3.0.zip"},
	})
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/1.3.0/download", nil, force...); w.Code == 204 {
		t.Fatal("the proxy filled a location that is not a gzip tar archive")
	}
	if lease, _ := s.DB.Retrieval(ctx, admin, proxy, tfmodule.ArchivePath(wordsAddress, "1.3.0")); lease.LastError != "upstream_terraform_location_unsupported" {
		t.Fatal("zip location", lease.LastError)
	}
	edits.Store(&terraformOriginEdits{static: map[string][]byte{".well-known/terraform.json": []byte(`{"modules.v1":"https://registry.invalid/v1/modules/"}`)}})
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/versions", nil, force...); w.Code == 200 {
		t.Fatal("the proxy followed service discovery outside its upstream", w.Body.String())
	}
	if lease, _ := s.DB.Retrieval(ctx, admin, proxy, store.TerraformProxyDiscoveryPath); lease.LastError != "upstream_terraform_location_unsupported" {
		t.Fatal("discovery outside the upstream", lease.LastError)
	}
	edits.Store(&terraformOriginEdits{})
	if w := call(reader, http.MethodGet, "/terraform/"+proxy+"/v1/modules/example/words/null/versions", nil, force...); w.Code != 200 {
		t.Fatal("service discovery after the remote recovered", w.Code, w.Body.String())
	}
	if got := strings.Join(versions(reader, proxy, "example/words/null"), ","); got != "1.0.0,1.1.0,1.2.0" {
		t.Fatal("versions after refused locations", got)
	}

	// Under review only cached, allowed versions are listed. A download
	// request still fills the version so it can be assessed.
	if got := versions(reader, review, "example/words/null"); got != nil {
		t.Fatal("review proxy listed uncached versions", got)
	}
	if w := call(reader, http.MethodGet, "/terraform/"+review+"/v1/modules/example/words/null/1.1.0/download", nil); w.Code == 204 {
		t.Fatal("review proxy described an unassessed archive")
	}
	if got := versions(reader, review, "example/words/null"); got != nil {
		t.Fatal("review proxy listed an unassessed archive", got)
	}
	decide(review, words11Path, crypt.Digest(words11), "allowed")
	if got := strings.Join(versions(reader, review, "example/words/null"), ","); got != "1.1.0" {
		t.Fatal("review proxy after approval", got)
	}
	if w := call(reader, http.MethodGet, "/terraform/"+review+"/v1/providers/"+review+"/cratectl/1.0.0/download/"+platformPath, nil); w.Code == 200 {
		t.Fatal("review proxy described an unassessed provider version")
	}
	if got := providerVersions(reader, review); got != nil {
		t.Fatal("review proxy listed an unassessed provider version", got)
	}
	pending, err := s.DB.Artifacts(ctx, admin, review, tfprovider.Directory, true)
	if err != nil || len(pending) != 4 {
		t.Fatal("review provider files", err, len(pending))
	}
	for _, a := range pending {
		decide(review, a.Path, a.Digest, "allowed")
	}
	if got := strings.Join(providerVersions(reader, review), ","); got != "1.0.0" {
		t.Fatal("review provider after approval", got)
	}

	// A group may list the proxy (ADR 0100). A module a hosted member holds
	// comes from it although the proxy is listed first; the greeter module
	// and the group's provider type, which no hosted member holds, come
	// through the proxy member, with grants redeemed through the group.
	const local, mix, pinned, reviewedMix = "tf-local", "tf-mix", "tf-mix-pinned", "tf-mix-reviewed"
	greeterAddress, _ := tfmodule.ParseAddress("example", "greeter", "null")
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin,
		store.Repository{Name: mix, Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy, local}}},
		store.Repository{Name: pinned, Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy, local},
			NamespaceOwners: map[string]string{store.TerraformModuleGroupKey(greeterAddress): local, store.TerraformProviderGroupKey("cratectl"): local}}},
		store.Repository{Name: reviewedMix, Format: store.TerraformFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{proxy, local}}})
	if w := call(owner, http.MethodPut, "/terraform/"+local+"/v1/modules/example/words/null/5.0.0", words("Local")); w.Code != 201 {
		t.Fatal("publish the hosted member's words", w.Code, w.Body.String())
	}
	greeted := application(mix, "module \"greeter\" {\n  source  = \""+host+"/"+mix+"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\n"+
		"output \"greeting\" {\n  value = module.greeter.greeting\n}\n")
	if salutation, lock := installed(greeted); salutation != "Local" || !locked(lock, "1.2.0") {
		t.Fatal("install through the mixed group", salutation, lock)
	}
	if out := strings.TrimSpace(mustTofu(greeted, "output", "-raw", "greeting")); out != "Hola, proxy" {
		t.Fatal("the remote's greeter through the mixed group", out)
	}
	if got := strings.Join(versions(reader, mix, "example/words/null"), ","); got != "5.0.0" {
		t.Fatal("the group listed the remote's versions of a module a hosted member holds", got)
	}
	w = call(reader, http.MethodGet, "/terraform/"+mix+"/v1/modules/example/greeter/null/1.0.0/download", nil)
	if w.Code != 204 {
		t.Fatal("greeter download through the group", w.Code, w.Body.String())
	}
	if got := redeem(w.Header().Get("X-Terraform-Get")); got.Code != 200 || !bytes.Equal(got.Body.Bytes(), greeter) {
		t.Fatal("greeter grant through the group", got.Code)
	}
	// Namespace owners pinning greeter and the provider type to the hosted
	// member confine them there: the group never falls through to the proxy.
	if got := versions(reader, pinned, "example/greeter/null"); got != nil {
		t.Fatal("a module pinned to the hosted member came through the proxy", got)
	}
	if got := providerVersions(reader, pinned); got != nil {
		t.Fatal("a provider pinned to the hosted member came through the proxy", got)
	}
	// A reviewed group lists and grants only what is allowed in the proxy.
	if got := versions(reader, reviewedMix, "example/greeter/null"); got != nil {
		t.Fatal("a reviewed group listed an unassessed proxy version", got)
	}
	if w := call(reader, http.MethodGet, "/terraform/"+reviewedMix+"/v1/modules/example/greeter/null/1.0.0/download", nil); w.Code == 204 {
		t.Fatal("a reviewed group granted an unassessed proxy version")
	}
	if got := providerVersions(reader, reviewedMix); got != nil {
		t.Fatal("a reviewed group listed an unassessed proxy provider", got)
	}
	decide(proxy, tfmodule.ArchivePath(greeterAddress, "1.0.0"), crypt.Digest(greeter), "allowed")
	if got := strings.Join(versions(reader, reviewedMix, "example/greeter/null"), ","); got != "1.0.0" {
		t.Fatal("a reviewed group after approval in the proxy", got)
	}

	// While the remote is down a fresh client installs from the cache; a
	// module never fetched is unavailable.
	offline.Store(true)
	before := calls.Load()
	time.Sleep(1100 * time.Millisecond)
	if salutation, lock := installed(application(proxy, "")); salutation != "Hola" || !locked(lock, "1.2.0") {
		t.Fatal("install while the remote is down", salutation, lock)
	}
	if calls.Load() == before {
		t.Fatal("the proxy never asked the remote")
	}
	if out, err := runTofu(application(proxy, "module \"hidden\" {\n  source  = \""+host+"/"+proxy+"__example/hidden/null\"\n  version = \"1.0.0\"\n}\n"),
		"init", "-input=false", "-no-color"); err == nil {
		t.Fatal("installed a module never cached while the remote was down", out)
	}
	offline.Store(false)

	// The proxy is read-only, and another tenant sees nothing.
	if w := call(owner, http.MethodPut, "/terraform/"+proxy+"/v1/modules/example/words/null/9.0.0", words10); w.Code != 405 {
		t.Fatal("proxy accepted a module", w.Code)
	}
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/terraform/"+proxy+"/v1/providers/"+proxy+"/cratectl/9.0.0", []byte("x"), "application/x-tar"); w.Code != 405 {
		t.Fatal("proxy accepted a provider", w.Code)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "tf-proxy-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"v1/modules/example/words/null/versions", "v1/modules/search?q=example", "v1/providers/" + proxy + "/cratectl/versions",
		"v1/modules/example/words/null/1.1.0/download", tfmodule.ArchivePath(wordsAddress, "1.1.0")} {
		if w := call(other, http.MethodGet, "/terraform/"+proxy+"/"+path, nil); w.Code == 200 || w.Code == 204 {
			t.Fatal("another tenant read the proxy", path)
		}
	}
	if foreignAuth.Load() != 0 {
		t.Fatal("the remote saw a credential other than the proxy's", foreignAuth.Load())
	}
}

// linuxIaCClients are Linux builds of stock OpenTofu 1.13.9 and Terraform
// 1.17.2 for this machine's architecture: on Linux those on PATH, elsewhere
// the pinned releases in .cache. Network mirrors need HTTPS, and only on
// Linux does a Go program trust a test CA through SSL_CERT_FILE, so the
// journey runs them in a Linux container.
func linuxIaCClients(t *testing.T) []iacClient {
	t.Helper()
	if runtime.GOOS == "linux" {
		return iacClients(t)
	}
	root, _ := filepath.Abs("../..")
	var out []iacClient
	for _, client := range []struct{ name, version string }{{"tofu", "1.13.9"}, {"terraform", "1.17.2"}} {
		path := filepath.Join(root, ".cache", "cratectl-"+client.name+"-"+client.version+"-linux-"+runtime.GOARCH, client.name)
		if _, err := os.Stat(path); err != nil {
			t.Fatal("the Linux build of stock "+client.name+" "+client.version+" ("+client.name+"_"+client.version+"_linux_"+runtime.GOARCH+
				".zip, checksum-pinned in scripts/ci/terraform_provider_evidence.py) is required at", path, err)
		}
		out = append(out, iacClient{client.name, path})
	}
	return out
}

// Stock OpenTofu and Terraform install a signed provider through a
// Terraform proxy's network mirror (ADR 0193). The proxy lists the remote's provider versions
// at index.json and, from the release's verified SHA256SUMS, each platform's
// archive and zh: hash at VERSION.json; the archive fills as a registry
// download does and is served under current policy. Each client, in a Linux
// container trusting the test CA, records the mirror's hash in its lock
// file, and installs the same provider from the hosted origin repository's
// own mirror. A denied archive is refused, as are a namespace the repository
// does not serve, a group and a caller without a credential.
func TestTerraformNetworkMirrorWithStockOpenTofuAndTerraform(t *testing.T) {
	clients := linuxIaCClients(t)
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run OpenTofu on Linux; integration never silently skips", err)
	}
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goTool); err != nil {
		if goTool, err = exec.LookPath("go"); err != nil {
			t.Fatal("the Go toolchain is required to build the provider plugin", err)
		}
	}
	private := t.TempDir()
	plugin := filepath.Join(private, "terraform-provider-cratectl")
	build := exec.Command(goTool, "-C", filepath.Join("..", "..", "integrations", "terraform"), "build", "-mod=readonly", "-trimpath", "-o", plugin, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-mod=readonly", "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("build provider plugin", err, string(out))
	}
	executable, err := os.ReadFile(plugin)
	if err != nil {
		t.Fatal(err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	if s.Blobs, err = blob.New(t.TempDir(), 256<<20); err != nil {
		t.Fatal(err)
	}
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy = "tf-mirror-origin", "tf-mirror"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "tf-mirror-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "tf-mirror-origin", "reader", credential, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The remote registry: the hosted origin repository behind an origin
	// path with its own service discovery, on plain loopback HTTP.
	const originBase = "/origin/"
	var originServer *httptest.Server
	originServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok || r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var target string
		switch {
		case rest == ".well-known/terraform.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"providers.v1":"/origin/providers/"}`))
			return
		case strings.HasPrefix(rest, "providers/") && strings.Count(rest, "/") >= 3:
			parts := strings.SplitN(rest, "/", 3)
			target = "/terraform/" + origin + "/v1/providers/" + origin + "/" + parts[2]
		case strings.HasPrefix(rest, "_grant/"):
			target = "/terraform/" + rest
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path, forwarded.RequestURI = target, ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			if k != "Cache-Control" && k != "Pragma" && k != "Expires" && k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		body := recorded.Body.Bytes()
		if strings.HasPrefix(recorded.Header().Get("Content-Type"), "application/json") {
			body = bytes.ReplaceAll(body, []byte(originServer.URL+"/terraform/_grant/"), []byte(originServer.URL+originBase+"_grant/"))
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(body)
	}))
	defer originServer.Close()
	s.PublicURL = originServer.URL
	config := upstream.Config{URL: originServer.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "tf-mirror-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}}},
		store.Repository{Name: "tf-mirror-group", Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{origin}}})
	// The remote's provider: cratectl 1.0.0 for this Linux platform, signed
	// by the publisher's key.
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	publisherKey, err := crypt.NewOpenPGPEd25519Fixture(bytes.Repeat([]byte{5}, 32), created, "remote publisher <publisher@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	platform := "linux_" + runtime.GOARCH
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	header := &zip.FileHeader{Name: "terraform-provider-cratectl_v1.0.0", Method: zip.Deflate}
	header.SetMode(0o755)
	if f, err := zw.CreateHeader(header); err != nil {
		t.Fatal(err)
	} else {
		_, _ = f.Write(executable)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipName := "terraform-provider-cratectl_1.0.0_" + platform + ".zip"
	files := [][2]string{{zipName, zipped.String()}, {"terraform-provider-cratectl_1.0.0_manifest.json", `{"version":1,"metadata":{"protocol_versions":["6.0"]}}`}}
	var sums strings.Builder
	for _, f := range files {
		sums.WriteString(crypt.Digest([]byte(f[1])) + "  " + f[0] + "\n")
	}
	signature, err := publisherKey.DetachSign([]byte(sums.String()), created)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, [2]string{"terraform-provider-cratectl_1.0.0_SHA256SUMS", sums.String()}, [2]string{"terraform-provider-cratectl_1.0.0_SHA256SUMS.sig", string(signature)},
		[2]string{"signing-key.asc", string(publisherKey.PublicKey())})
	var bundle bytes.Buffer
	tw := tar.NewWriter(&bundle)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(f[1]))
	}
	_ = tw.Close()
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/terraform/"+origin+"/v1/providers/"+origin+"/cratectl/1.0.0", bundle.Bytes(), "application/x-tar"); w.Code != 201 {
		t.Fatal("publish provider", w.Code, w.Body.String())
	}

	// The mirror over TLS on the owned port, reachable from containers.
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	mirror := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	mirror.StartTLS()
	defer mirror.Close()
	ca := filepath.Join(private, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	_, port, _ := strings.Cut(strings.TrimPrefix(mirror.URL, "https://"), ":")
	base := "/terraform/" + proxy + "/mirror/registry.example.test/" + proxy + "/cratectl/"
	get := func(token, path string) *httptest.ResponseRecorder {
		return nugetHTTP(t, s, token, http.MethodGet, path, nil, "")
	}
	if w := get("", base+"index.json"); w.Code != 401 {
		t.Fatal("a mirror answered without a credential", w.Code)
	}
	if w := get(reader, "/terraform/"+proxy+"/mirror/registry.example.test/other/cratectl/index.json"); w.Code != 404 {
		t.Fatal("a mirror served another namespace", w.Code, w.Body.String())
	}
	if w := get(reader, "/terraform/tf-mirror-group/mirror/registry.example.test/tf-mirror-group/cratectl/index.json"); w.Code != 404 || !strings.Contains(w.Body.String(), "terraform_mirror_unavailable") {
		t.Fatal("a group served a mirror", w.Code, w.Body.String())
	}
	if w := get(reader, base+"index.json"); w.Code != 200 || w.Body.String() != `{"versions":{"1.0.0":{}}}` {
		t.Fatal("index", w.Code, w.Body.String())
	}
	// The archive location is a grant relative to the version document.
	archive := func() string {
		t.Helper()
		var version struct {
			Archives map[string]struct {
				URL    string   `json:"url"`
				Hashes []string `json:"hashes"`
			} `json:"archives"`
		}
		w := get(reader, base+"1.0.0.json")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &version) != nil || len(version.Archives) != 1 ||
			!strings.HasPrefix(version.Archives[platform].URL, "../../../../../_mirror/") || !strings.HasSuffix(version.Archives[platform].URL, "/"+zipName) ||
			!slices.Equal(version.Archives[platform].Hashes, []string{"zh:" + crypt.Digest(zipped.Bytes())}) {
			t.Fatal("version", w.Code, w.Body.String())
		}
		document, _ := url.Parse(base + "1.0.0.json")
		location, _ := url.Parse(version.Archives[platform].URL)
		return document.ResolveReference(location).Path
	}
	if location := archive(); !strings.HasPrefix(location, "/terraform/_mirror/") {
		t.Fatal("archive location", location)
	}

	// Each stock client, in a Linux container that reaches the mirror as
	// example.com and trusts the test CA, installs the provider.
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(work, "ca.pem"), mustRead(t, ca), 0o644)
	for _, repo := range []string{proxy, origin} {
		os.WriteFile(filepath.Join(work, "clirc-"+repo), []byte("provider_installation {\n  network_mirror {\n    url = \"https://example.com:"+port+"/terraform/"+repo+"/mirror/\"\n  }\n}\n"+
			"credentials \"example.com:"+port+"\" {\n  token = \""+reader+"\"\n}\n"), 0o644)
	}
	if out, err := exec.Command(docker, "images", "-q", apkClientImage).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		if out, err := exec.Command(docker, "pull", apkClientImage).CombinedOutput(); err != nil {
			t.Fatal("docker pull", err, string(out))
		}
	}
	initProject := func(client iacClient, repo string) (string, string, error) {
		project := filepath.Join(work, client.name+"-"+repo)
		os.RemoveAll(project)
		if err := os.MkdirAll(project, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(project, "main.tf"), []byte("terraform {\n  required_providers {\n    cratectl = {\n      source  = \"registry.example.test/"+repo+"/cratectl\"\n      version = \"1.0.0\"\n    }\n  }\n}\n"), 0o644)
		cmd := exec.Command(docker, "run", "--rm", "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "--add-host", "example.com:host-gateway",
			"-v", work+":/work", "-v", client.path+":/opt/client:ro", "-w", "/work/"+client.name+"-"+repo,
			"-e", "HOME=/work", "-e", "TF_CLI_CONFIG_FILE=/work/clirc-"+repo, "-e", "SSL_CERT_FILE=/work/ca.pem", "-e", "TF_IN_AUTOMATION=1", "-e", "CHECKPOINT_DISABLE=1",
			apkClientImage, "/opt/client", "init", "-no-color", "-input=false")
		out, err := cmd.CombinedOutput()
		return project, string(out), err
	}
	type mirrored struct {
		repo   string
		client iacClient
	}
	var installs []mirrored
	for _, repo := range []string{proxy, origin} {
		for _, client := range clients {
			installs = append(installs, mirrored{repo, client})
		}
	}
	for _, install := range installs {
		client := install.client
		project, out, err := initProject(client, install.repo)
		if err != nil || !strings.Contains(out, "Installed registry.example.test/"+install.repo+"/cratectl v1.0.0") {
			t.Fatal(client.name, "init through the network mirror of", install.repo, err, out)
		}
		// OpenTofu records the mirror's zh: hash; Terraform records only the
		// h1: hash it computes once the archive matched the mirror's.
		lock, err := os.ReadFile(filepath.Join(project, ".terraform.lock.hcl"))
		recorded := `"zh:` + crypt.Digest(zipped.Bytes()) + `"`
		if client.name == "terraform" {
			recorded = `"h1:`
		}
		if err != nil || !strings.Contains(string(lock), recorded) {
			t.Fatal(client.name, "lock file does not record the package's hash", err, string(lock))
		}
		installed := filepath.Join(project, ".terraform", "providers", "registry.example.test", install.repo, "cratectl", "1.0.0", platform, "terraform-provider-cratectl_v1.0.0")
		if got, err := os.ReadFile(installed); err != nil || !bytes.Equal(got, executable) {
			t.Fatal(client.name, "installed provider differs", install.repo, err)
		}
		t.Log("installed through the network mirror of", install.repo, "with", client.name)
	}

	// A denied archive is withdrawn from the mirror, a grant issued before is
	// refused, and OpenTofu cannot install it.
	issued := archive()
	stored, err := s.DB.Artifact(ctx, admin, proxy, tfprovider.FilePath(tfprovider.Address{Namespace: proxy, Type: "cratectl"}, "1.0.0", zipName))
	if err != nil {
		t.Fatal(err)
	}
	decision, _ := json.Marshal(map[string]string{"path": stored.Path, "digest": stored.Digest, "decision": "denied"})
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/api/v1/repositories/"+proxy+"/decisions", decision, "application/json", "Idempotency-Key", "tf-mirror-deny"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	denied := httptest.NewRecorder()
	s.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, issued, nil))
	if denied.Code != 403 {
		t.Fatal("a denied archive was served", denied.Code)
	}
	if w := get(reader, base+"index.json"); w.Code != 404 {
		t.Fatal("the mirror still lists a version whose only archive is denied", w.Code, w.Body.String())
	}
	for _, client := range clients {
		if _, out, err := initProject(client, proxy); err == nil {
			t.Fatal(client.name, "installed a denied provider", out)
		}
	}
	// The hosted repository's mirror withdraws its own denied archive.
	hosted, err := s.DB.Artifact(ctx, admin, origin, tfprovider.FilePath(tfprovider.Address{Namespace: origin, Type: "cratectl"}, "1.0.0", zipName))
	if err != nil {
		t.Fatal(err)
	}
	decision, _ = json.Marshal(map[string]string{"path": hosted.Path, "digest": hosted.Digest, "decision": "denied"})
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/api/v1/repositories/"+origin+"/decisions", decision, "application/json", "Idempotency-Key", "tf-mirror-origin-deny"); w.Code != 200 {
		t.Fatal("deny at the origin", w.Code, w.Body.String())
	}
	if w := get(reader, "/terraform/"+origin+"/mirror/registry.example.test/"+origin+"/cratectl/index.json"); w.Code != 404 {
		t.Fatal("the hosted mirror still lists a version whose only archive is denied", w.Code, w.Body.String())
	}
	for _, client := range clients {
		if _, out, err := initProject(client, origin); err == nil {
			t.Fatal(client.name, "installed a denied provider from the hosted mirror", out)
		}
	}
}
