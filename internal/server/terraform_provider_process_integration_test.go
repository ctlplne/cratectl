//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// cratectl's own Terraform provider is published as two signed releases, one
// signed by an RSA primary key and one by an Ed25519 signing subkey. Stock
// OpenTofu discovers the registry, verifies each release's SHA256SUMS
// signature with the key the registry serves, installs the newest version
// through short-lived grants and runs the plugin. Unsigned, mis-signed,
// inconsistent and unsafe bundles, reader publication and changed bytes are
// refused; denial, delete and restore, review and another tenant fail closed.
func TestTerraformProviderRegistryWithStockOpenTofuSignaturesPolicyAndTenants(t *testing.T) {
	for _, client := range iacClients(t) {
		t.Run(client.name, func(t *testing.T) { terraformProviderRegistryJourney(t, client.path) })
	}
}

func terraformProviderRegistryJourney(t *testing.T, tofu string) {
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
	const repo, reviewRepo = "infra", "infra-review"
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
	reader := provision("provider-reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeHTTP(w, r)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	rsaKey, err := crypt.GenerateOpenPGPRSAFixture(3072, created, "cratectl RSA test publisher <rsa@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	seed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	edKey, err := crypt.NewOpenPGPEd25519Fixture(seed(7), created, "cratectl Ed25519 test publisher <ed25519@example.invalid>")
	if err != nil || edKey.AddSigningSubkey(seed(8), created) != nil {
		t.Fatal("Ed25519 publisher key", err)
	}
	other, err := crypt.NewOpenPGPEd25519Fixture(seed(9), created, "unrelated key <other@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}

	// A release: the host platform carries the real plugin; a second platform
	// carries an inert placeholder.
	host2 := "linux_amd64"
	if runtime.GOOS+"_"+runtime.GOARCH == host2 {
		host2 = "freebsd_amd64"
	}
	type file struct {
		name string
		body []byte
	}
	zipped := func(version string, body []byte, extra ...file) []byte {
		t.Helper()
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		h := &zip.FileHeader{Name: "terraform-provider-cratectl_v" + version, Method: zip.Deflate}
		h.SetMode(0o755)
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(body)
		for _, e := range extra {
			h := &zip.FileHeader{Name: e.name}
			h.SetMode(fs.ModeSymlink | 0o777)
			f, _ := w.CreateHeader(h)
			f.Write(e.body)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	type release struct {
		version string
		files   []file
		bundle  []byte
	}
	tarred := func(files []file) []byte {
		t.Helper()
		var out bytes.Buffer
		w := tar.NewWriter(&out)
		for _, f := range files {
			if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			w.Write(f.body)
		}
		w.Close()
		return out.Bytes()
	}
	// sign builds a release whose SHA256SUMS lists zips and the manifest;
	// signer signs it and key is bundled (they differ only in refusal cases).
	sign := func(version string, zips map[string][]byte, signer, key *crypt.OpenPGPFixture) release {
		t.Helper()
		base := "terraform-provider-cratectl_" + version
		manifest := []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)
		files := []file{{base + "_manifest.json", manifest}}
		for platform, body := range zips {
			files = append(files, file{base + "_" + platform + ".zip", body})
		}
		slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.name, b.name) })
		var sums strings.Builder
		for _, f := range files {
			sums.WriteString(crypt.Digest(f.body) + "  " + f.name + "\n")
		}
		signature, err := signer.DetachSign([]byte(sums.String()), created)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file{base + "_SHA256SUMS", []byte(sums.String())}, file{base + "_SHA256SUMS.sig", signature},
			file{"signing-key.asc", key.PublicKey()})
		return release{version: version, files: files, bundle: tarred(files)}
	}
	platforms := func(version string) map[string][]byte {
		return map[string][]byte{runtime.GOOS + "_" + runtime.GOARCH: zipped(version, executable), host2: zipped(version, []byte("inert placeholder\n"))}
	}
	call := func(token, method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, method, path, body, "application/x-tar")
	}
	publish := func(token, name, version string, bundle []byte) *httptest.ResponseRecorder {
		t.Helper()
		return call(token, http.MethodPut, "/terraform/"+name+"/v1/providers/"+name+"/cratectl/"+version, bundle)
	}
	v10, v11 := sign("1.0.0", platforms("1.0.0"), rsaKey, rsaKey), sign("1.1.0", platforms("1.1.0"), edKey, edKey)
	for _, r := range []release{v10, v11} {
		w := publish(owner, repo, r.version, r.bundle)
		if w.Code != 201 {
			t.Fatal("publish", r.version, w.Code, w.Body.String())
		}
	}
	if w := publish(owner, repo, "1.1.0", v11.bundle); w.Code != 201 {
		t.Fatal("identical release was not accepted again", w.Code, w.Body.String())
	}

	// Refusals use unpublished versions so each is refused on its own merits.
	unsafeZip := platforms("9.4.0")
	unsafeZip[host2] = zipped("9.4.0", []byte("x"), file{"escape", []byte("/etc/passwd")})
	changedAfterSigning := sign("9.2.0", platforms("9.2.0"), edKey, edKey)
	changedAfterSigning.files[0].body = zipped("9.2.0", []byte("replaced after signing"))
	for name, c := range map[string]struct {
		token, version string
		bundle         []byte
		code           int
		error          string
	}{
		"signed by a key that is not bundled": {owner, "9.1.0", sign("9.1.0", platforms("9.1.0"), other, edKey).bundle, 422, "invalid_terraform_provider_signature"},
		"zip changed after signing":           {owner, "9.2.0", tarred(changedAfterSigning.files), 422, "invalid_terraform_provider"},
		"unsigned":                            {owner, "9.3.0", tarred(sign("9.3.0", platforms("9.3.0"), edKey, edKey).files[:4]), 422, "invalid_terraform_provider"},
		"linked zip member":                   {owner, "9.4.0", sign("9.4.0", unsafeZip, edKey, edKey).bundle, 422, "invalid_terraform_provider"},
		"reader publication":                  {reader, "9.5.0", sign("9.5.0", platforms("9.5.0"), edKey, edKey).bundle, 403, ""},
		"changed bytes for a version":         {owner, "1.1.0", sign("1.1.0", platforms("1.1.0"), rsaKey, rsaKey).bundle, 409, ""},
		"leading v":                           {owner, "v9.6.0", sign("v9.6.0", platforms("v9.6.0"), edKey, edKey).bundle, 400, ""},
	} {
		if w := publish(c.token, repo, c.version, c.bundle); w.Code != c.code || !strings.Contains(w.Body.String(), c.error) {
			t.Fatal(name, w.Code, w.Body.String())
		}
	}

	if w := call(owner, http.MethodPut, "/terraform/"+repo+"/v1/providers/example/cratectl/9.7.0", sign("9.7.0", platforms("9.7.0"), edKey, edKey).bundle); w.Code != 400 {
		t.Fatal("namespace other than the repository accepted", w.Code, w.Body.String())
	}

	// Registry protocol reads.
	versions := func(token, name string) map[string][]string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/_/providers/"+strings.ToUpper(name)+"/cratectl/versions", nil)
		if w.Code == 404 {
			return nil
		}
		var out struct {
			Versions []struct {
				Version   string   `json:"version"`
				Protocols []string `json:"protocols"`
				Platforms []struct {
					OS   string `json:"os"`
					Arch string `json:"arch"`
				} `json:"platforms"`
			} `json:"versions"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("versions %d %s", w.Code, w.Body.String())
		}
		got := map[string][]string{}
		for _, v := range out.Versions {
			if strings.Join(v.Protocols, ",") != "6.0" {
				t.Fatal("protocols", v.Protocols)
			}
			for _, p := range v.Platforms {
				got[v.Version] = append(got[v.Version], p.OS+"_"+p.Arch)
			}
			slices.Sort(got[v.Version])
		}
		return got
	}
	both := []string{runtime.GOOS + "_" + runtime.GOARCH, host2}
	slices.Sort(both)
	if got := versions(reader, repo); len(got) != 2 || !slices.Equal(got["1.0.0"], both) || !slices.Equal(got["1.1.0"], both) {
		t.Fatal("version list", got)
	}
	type download struct {
		Protocols   []string `json:"protocols"`
		Filename    string   `json:"filename"`
		URL         string   `json:"download_url"`
		Sums        string   `json:"shasums_url"`
		Signature   string   `json:"shasums_signature_url"`
		Shasum      string   `json:"shasum"`
		SigningKeys struct {
			Keys []struct {
				KeyID string `json:"key_id"`
				Armor string `json:"ascii_armor"`
			} `json:"gpg_public_keys"`
		} `json:"signing_keys"`
	}
	locate := func(token, version, platform string, want int) download {
		t.Helper()
		os, arch, _ := strings.Cut(platform, "_")
		w := call(token, http.MethodGet, "/terraform/"+repo+"/v1/providers/"+repo+"/cratectl/"+version+"/download/"+os+"/"+arch, nil)
		var d download
		if w.Code != want || want == 200 && json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatalf("download %s %s: %d %s", version, platform, w.Code, w.Body.String())
		}
		return d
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
	hostPlatform := runtime.GOOS + "_" + runtime.GOARCH
	d := locate(reader, "1.1.0", hostPlatform, 200)
	hostZip := platforms("1.1.0")[hostPlatform]
	if d.Filename != "terraform-provider-cratectl_1.1.0_"+hostPlatform+".zip" || d.Shasum != crypt.Digest(hostZip) || len(d.SigningKeys.Keys) != 1 ||
		d.SigningKeys.Keys[0].KeyID != edKey.KeyID() || d.SigningKeys.Keys[0].Armor != string(edKey.PublicKey()) || strings.Contains(d.URL+d.Sums+d.Signature, reader) {
		t.Fatalf("download description %+v", d)
	}
	for grant, want := range map[string][]byte{d.URL: hostZip, d.Sums: v11.files[3].body, d.Signature: v11.files[4].body} {
		if !strings.HasPrefix(grant, server.URL+"/terraform/_grant/g1.") {
			t.Fatal("grant location", grant)
		}
		if w := redeem(grant); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), want) {
			t.Fatal("grant redemption", grant, w.Code)
		}
	}
	if w := redeem(strings.Replace(d.URL, "/g1.", "/g1.A", 1)); w.Code != 404 {
		t.Fatal("tampered grant", w.Code)
	}
	if w := call(reader, http.MethodGet, "/terraform/"+repo+"/providers/"+repo+"/cratectl/1.0.0/signing-key.asc", nil); w.Code != 200 ||
		!bytes.Equal(w.Body.Bytes(), rsaKey.PublicKey()) {
		t.Fatal("direct key read", w.Code)
	}

	// Stock OpenTofu verifies, installs and runs the newest release.
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"providers.v1\" = \""+server.URL+"/terraform/_/providers/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(private, "app")
	if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte("terraform {\n  required_providers {\n    cratectl = {\n"+
		"      source  = \""+host+"/"+repo+"/cratectl\"\n      version = \"~> 1.0\"\n    }\n  }\n}\n"), 0600) != nil {
		t.Fatal("configuration", err)
	}
	// go-plugin listens on a Unix socket under TMPDIR; macOS limits socket
	// paths to 104 bytes, which a test-named temporary directory exceeds.
	sockets, err := os.MkdirTemp("", "tfp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	runTofu := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tofu, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + sockets, "TF_CLI_CONFIG_FILE=" + config,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	mustTofu := func(args ...string) string {
		t.Helper()
		out, err := runTofu(args...)
		if err != nil {
			t.Fatal("tofu", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.SplitN(mustTofu("version"), "\n", 2)[0])
	locked := func() string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(app, ".terraform.lock.hcl"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	out := mustTofu("init", "-input=false", "-no-color")
	if !strings.Contains(out, "v1.1.0") || !strings.Contains(strings.ToLower(out), "signed") {
		t.Fatal("install output", out)
	}
	lock := locked()
	if !strings.Contains(lock, `version     = "1.1.0"`) || !strings.Contains(lock, "zh:"+crypt.Digest(hostZip)) || !strings.Contains(lock, "zh:"+crypt.Digest(platforms("1.1.0")[host2])) {
		t.Fatal("lock file", lock)
	}
	if schema := mustTofu("providers", "schema", "-json"); !strings.Contains(schema, `"cratectl_hosted_repository"`) {
		t.Fatal("installed plugin did not run", schema)
	}

	// Policy: denial withdraws a version and issued grants; delete, restore.
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	prefix := "providers/" + repo + "/cratectl/"
	sums11 := prefix + "1.1.0/" + v11.files[3].name
	issued := locate(reader, "1.1.0", hostPlatform, 200)
	decide(repo, sums11, crypt.Digest(v11.files[3].body), "denied")
	if w := redeem(issued.Sums); w.Code != 403 {
		t.Fatal("grant issued before denial still redeemed", w.Code)
	}
	if got := versions(reader, repo); len(got) != 1 || got["1.0.0"] == nil {
		t.Fatal("version with denied SHA256SUMS listed", got)
	}
	locate(reader, "1.1.0", hostPlatform, 404)
	out = mustTofu("init", "-upgrade", "-input=false", "-no-color")
	if !strings.Contains(out, "v1.0.0") || !strings.Contains(locked(), `version     = "1.0.0"`) {
		t.Fatal("upgrade while the newest version is denied", out, locked())
	}
	mustTofu("providers", "schema", "-json")
	decide(repo, sums11, crypt.Digest(v11.files[3].body), "allowed")
	other11 := prefix + "1.1.0/terraform-provider-cratectl_1.1.0_" + host2 + ".zip"
	decide(repo, other11, crypt.Digest(platforms("1.1.0")[host2]), "denied")
	if got := versions(reader, repo); strings.Join(got["1.1.0"], ",") != hostPlatform {
		t.Fatal("denied platform listed", got)
	}
	locate(reader, "1.1.0", host2, 404)
	decide(repo, other11, crypt.Digest(platforms("1.1.0")[host2]), "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(path, digest, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Terraform provider lifecycle proof"}, "provider-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	hostZip11 := prefix + "1.1.0/terraform-provider-cratectl_1.1.0_" + hostPlatform + ".zip"
	beforeDelete := locate(reader, "1.1.0", hostPlatform, 200)
	lifecycle(hostZip11, crypt.Digest(hostZip), "delete")
	locate(reader, "1.1.0", hostPlatform, 404)
	if w := redeem(beforeDelete.URL); w.Code != 404 {
		t.Fatal("grant for a deleted zip redeemed", w.Code)
	}
	if w := publish(owner, repo, "1.1.0", v11.bundle); w.Code == 201 {
		t.Fatal("release with a deleted file republished")
	}
	lifecycle(hostZip11, crypt.Digest(hostZip), "restore")
	if w := redeem(locate(reader, "1.1.0", hostPlatform, 200).URL); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), hostZip) {
		t.Fatal("restored zip", w.Code)
	}
	out = mustTofu("init", "-upgrade", "-input=false", "-no-color")
	if !strings.Contains(locked(), `version     = "1.1.0"`) {
		t.Fatal("upgrade after restore", out)
	}

	// Review: a version is offered only after every one of its files is allowed.
	if w := publish(owner, reviewRepo, "1.0.0", v10.bundle); w.Code != 201 {
		t.Fatal("publish under review", w.Code, w.Body.String())
	}
	if got := versions(reader, reviewRepo); got != nil {
		t.Fatal("unreviewed version listed", got)
	}
	for n, f := range v10.files {
		if got := versions(reader, reviewRepo); got != nil {
			t.Fatal("partly reviewed version listed", n, got)
		}
		decide(reviewRepo, "providers/"+reviewRepo+"/cratectl/1.0.0/"+f.name, crypt.Digest(f.body), "allowed")
	}
	if got := versions(reader, reviewRepo); !slices.Equal(got["1.0.0"], both) {
		t.Fatal("approved version", got)
	}

	// Another tenant's equal address is its own provider.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "provider-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, otherToken)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"})
	if got := versions(otherToken, repo); got != nil {
		t.Fatal("another tenant saw this tenant's provider", got)
	}
	locate(otherToken, "1.1.0", hostPlatform, 404)
}
