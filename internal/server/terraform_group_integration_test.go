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
	"maps"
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
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/jackc/pgx/v5"
)

// Two hosted members publish their own versions of one module and one
// provider type, and stock OpenTofu installs through ordered Terraform
// groups. The first member holding a module or provider type owns every
// version of it, explicit namespace owners override order, a group is its
// own provider namespace, and version lists, search, download descriptions
// and grants all come from the owner. A denied owner version is never
// replaced by a lower member's, even through a grant already issued. Review,
// a restricted member, another tenant and publication to the group fail
// closed.
func TestTerraformGroupWithStockOpenTofuOwnsModulesAndProvidersAcrossPolicyAndTenants(t *testing.T) {
	for _, client := range iacClients(t) {
		t.Run(client.name, func(t *testing.T) { terraformGroupJourney(t, client.path) })
	}
}

func terraformGroupJourney(t *testing.T, tofu string) {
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
	const team, shared, secret = "tf-team", "tf-shared", "tf-secret"
	const all, sharedFirst, explicit, review, guarded = "tf-all", "tf-shared-first", "tf-explicit", "tf-review", "tf-guarded"
	members := []string{team, shared}
	wordsAddress, _ := tfmodule.ParseAddress("example", "words", "null")
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.TerraformFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: all, Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: sharedFirst, Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: explicit, Format: store.TerraformFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{
				store.TerraformModuleGroupKey(wordsAddress): shared, store.TerraformProviderGroupKey("cratectl"): shared}}},
		store.Repository{Name: review, Format: store.TerraformFormat, Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: guarded, Format: store.TerraformFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{secret}}})
	mavenRepositories(t, s, admin, store.Repository{Name: "tf-gems", Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	for label, refused := range map[string][]string{"a group of groups": {team, all}, "a member of another format": {team, "tf-gems"}} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			return store.CreateRepository(ctx, tx, admin, store.Repository{Name: "tf-invalid", Format: store.TerraformFormat, Mode: "group",
				Access: "tenant", Settings: store.RepositorySettings{Members: refused}})
		}); err == nil {
			t.Fatal("accepted", label)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "tf-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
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
	call := func(token, method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, method, path, body, "application/gzip")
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

	// Modules: team holds words 1.0.0; shared holds words 1.0.0 and 1.1.0
	// with other bytes and greeter 1.0.0, whose nested words source is the
	// team-first group.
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
	publishModule := func(repo, address, version string, archive []byte) {
		t.Helper()
		if w := call(owner, http.MethodPut, "/terraform/"+repo+"/v1/modules/"+address+"/"+version, archive); w.Code != 201 {
			t.Fatal("publish module", repo, address, version, w.Code, w.Body.String())
		}
	}
	teamWords, sharedWords10, sharedWords11 := words("Hello"), words("Howdy"), words("Howdy!")
	greeter := module(map[string]string{"main.tf": "module \"words\" {\n  source  = \"" + host + "/" + all + "__example/words/null\"\n  version = \"~> 1.0\"\n}\n" +
		"output \"greeting\" {\n  value = \"${module.words.salutation}, group\"\n}\n"})
	publishModule(team, "example/words/null", "1.0.0", teamWords)
	publishModule(shared, "example/words/null", "1.0.0", sharedWords10)
	publishModule(shared, "example/words/null", "1.1.0", sharedWords11)
	publishModule(shared, "example/greeter/null", "1.0.0", greeter)
	hidden := words("Secret")
	publishModule(secret, "example/hidden/null", "1.0.0", hidden)

	// Providers: team signs cratectl 1.0.0 and shared signs 1.1.0 with
	// another key; each lives in its member's own provider namespace.
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	seed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	teamKey, err := crypt.NewOpenPGPEd25519Fixture(seed(3), created, "team publisher <team@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	sharedKey, err := crypt.NewOpenPGPEd25519Fixture(seed(4), created, "shared publisher <shared@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	hostPlatform := runtime.GOOS + "_" + runtime.GOARCH
	type file struct {
		name string
		body []byte
	}
	zipped := func(version string) []byte {
		t.Helper()
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		h := &zip.FileHeader{Name: "terraform-provider-cratectl_v" + version, Method: zip.Deflate}
		h.SetMode(0o755)
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(executable)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	providerZips := map[string][]byte{}
	release := func(version string, key *crypt.OpenPGPFixture) []byte {
		t.Helper()
		base := "terraform-provider-cratectl_" + version
		providerZips[version] = zipped(version)
		files := []file{{base + "_" + hostPlatform + ".zip", providerZips[version]}, {base + "_manifest.json", []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)}}
		var sums strings.Builder
		for _, f := range files {
			sums.WriteString(crypt.Digest(f.body) + "  " + f.name + "\n")
		}
		signature, err := key.DetachSign([]byte(sums.String()), created)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file{base + "_SHA256SUMS", []byte(sums.String())}, file{base + "_SHA256SUMS.sig", signature}, file{"signing-key.asc", key.PublicKey()})
		var out bytes.Buffer
		w := tar.NewWriter(&out)
		for _, f := range files {
			if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(f.body)
		}
		_ = w.Close()
		return out.Bytes()
	}
	publishProvider := func(repo, version string, key *crypt.OpenPGPFixture) {
		t.Helper()
		w := nugetHTTP(t, s, owner, http.MethodPut, "/terraform/"+repo+"/v1/providers/"+repo+"/cratectl/"+version, release(version, key), "application/x-tar")
		if w.Code != 201 {
			t.Fatal("publish provider", repo, version, w.Code, w.Body.String())
		}
	}
	publishProvider(team, "1.0.0", teamKey)
	publishProvider(shared, "1.1.0", sharedKey)

	// Registry reads through the groups come only from the owner.
	versions := func(token, group, address string) []string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/"+group+"/v1/modules/"+address+"/versions", nil)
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
	providerVersions := func(token, group string) []string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/_/providers/"+group+"/cratectl/versions", nil)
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
		return got
	}
	for group, want := range map[string][2]string{all: {"1.0.0", "1.0.0"}, sharedFirst: {"1.0.0,1.1.0", "1.1.0"}, explicit: {"1.0.0,1.1.0", "1.1.0"}} {
		if got := strings.Join(versions(reader, group, "example/words/null"), ","); got != want[0] {
			t.Fatal("words versions through", group, got)
		}
		if got := strings.Join(providerVersions(reader, group), ","); got != want[1] {
			t.Fatal("provider versions through", group, got)
		}
	}
	location := func(token, group, address, version string) string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/"+group+"/v1/modules/"+address+"/"+version+"/download", nil)
		if w.Code != 204 {
			t.Fatal("module download", group, address, version, w.Code, w.Body.String())
		}
		return w.Header().Get("X-Terraform-Get")
	}
	if w := redeem(location(reader, all, "example/words/null", "1.0.0")); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), teamWords) {
		t.Fatal("owner archive through the group grant", w.Code)
	}
	if w := redeem(location(reader, sharedFirst, "example/words/null", "1.0.0")); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), sharedWords10) {
		t.Fatal("owner archive through the reordered group grant", w.Code)
	}
	for path, want := range map[string]int{
		"v1/modules/example/words/null/1.1.0/download":                                                   404,
		"modules/example/words/null/1.1.0.tar.gz":                                                        404,
		"modules/example/words/null/1.0.0.tar.gz":                                                        200,
		"v1/modules/example/hidden/null/versions":                                                        404,
		"v1/providers/" + all + "/cratectl/1.1.0/download/" + strings.Replace(hostPlatform, "_", "/", 1): 404,
		"providers/" + shared + "/cratectl/1.1.0/signing-key.asc":                                        404,
		"providers/" + team + "/cratectl/1.0.0/signing-key.asc":                                          200,
	} {
		if w := call(reader, http.MethodGet, "/terraform/"+all+"/"+path, nil); w.Code != want {
			t.Fatal("group path", path, w.Code, want, w.Body.String())
		}
	}
	var described struct {
		URL     string `json:"download_url"`
		Shasum  string `json:"shasum"`
		Signing struct {
			Keys []struct {
				KeyID string `json:"key_id"`
			} `json:"gpg_public_keys"`
		} `json:"signing_keys"`
	}
	if w := call(reader, http.MethodGet, "/terraform/"+all+"/v1/providers/"+all+"/cratectl/1.0.0/download/"+strings.Replace(hostPlatform, "_", "/", 1), nil); w.Code != 200 ||
		json.Unmarshal(w.Body.Bytes(), &described) != nil || described.Shasum != crypt.Digest(providerZips["1.0.0"]) ||
		len(described.Signing.Keys) != 1 || described.Signing.Keys[0].KeyID != teamKey.KeyID() {
		t.Fatal("provider download description through the group", w.Code, w.Body.String())
	}
	if w := redeem(described.URL); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), providerZips["1.0.0"]) {
		t.Fatal("provider grant through the group", w.Code)
	}
	var search struct {
		Modules []struct {
			ID string `json:"id"`
		} `json:"modules"`
	}
	if w := call(reader, http.MethodGet, "/terraform/"+all+"/v1/modules/search?q=example", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &search) != nil ||
		len(search.Modules) != 2 || search.Modules[0].ID != "example/greeter/null/1.0.0" || search.Modules[1].ID != "example/words/null/1.0.0" {
		t.Fatal("search through the group", w.Code, w.Body.String())
	}
	// A group is read-only.
	if w := call(owner, http.MethodPut, "/terraform/"+all+"/v1/modules/example/words/null/2.0.0", teamWords); w.Code != 405 {
		t.Fatal("group accepted a module", w.Code)
	}
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/terraform/"+all+"/v1/providers/"+all+"/cratectl/2.0.0", release("2.0.0", teamKey), "application/x-tar"); w.Code != 405 {
		t.Fatal("group accepted a provider", w.Code)
	}

	// Stock OpenTofu installs the owner's module graph and provider.
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+server.URL+"/terraform/_/modules/\"\n"+
		"    \"providers.v1\" = \""+server.URL+"/terraform/_/providers/\"\n  }\n}\ncredentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// go-plugin listens on a Unix socket under TMPDIR; macOS limits socket
	// paths to 104 bytes, which a test-named temporary directory exceeds.
	sockets, err := os.MkdirTemp("", "tfg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	runTofu := func(app string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tofu, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + sockets, "TF_CLI_CONFIG_FILE=" + config,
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
	application := func(name, group, extra string) string {
		t.Helper()
		app := filepath.Join(private, "app-"+name)
		body := "terraform {\n  required_providers {\n    cratectl = {\n      source  = \"" + host + "/" + group + "/cratectl\"\n      version = \">= 1.0.0\"\n    }\n  }\n}\n" +
			"module \"words\" {\n  source  = \"" + host + "/" + group + "__example/words/null\"\n  version = \">= 1.0.0\"\n}\n" +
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
	t.Logf("stock %s", strings.SplitN(mustTofu(private, "version"), "\n", 2)[0])
	teamApp := application("all", all, "module \"greeter\" {\n  source  = \""+host+"/"+all+"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\n"+
		"output \"greeting\" {\n  value = module.greeter.greeting\n}\n")
	salutation, lock := installed(teamApp)
	if salutation != "Hello" || !strings.Contains(lock, `version     = "1.0.0"`) || !strings.Contains(lock, "zh:"+crypt.Digest(providerZips["1.0.0"])) {
		t.Fatal("install through the team-first group", salutation, lock)
	}
	if out := strings.TrimSpace(mustTofu(teamApp, "output", "-raw", "greeting")); out != "Hello, group" {
		t.Fatal("nested module through the group", out)
	}
	for name, group := range map[string]string{"shared-first": sharedFirst, "explicit": explicit} {
		salutation, lock := installed(application(name, group, ""))
		if salutation != "Howdy!" || !strings.Contains(lock, `version     = "1.1.0"`) || !strings.Contains(lock, "zh:"+crypt.Digest(providerZips["1.1.0"])) {
			t.Fatal("install through", group, salutation, lock)
		}
	}

	// A denied owner version withdraws the module or provider instead of
	// falling through, including through a grant issued before the denial.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	early := location(reader, all, "example/words/null", "1.0.0")
	teamWordsPath := tfmodule.ArchivePath(wordsAddress, "1.0.0")
	decide(team, teamWordsPath, crypt.Digest(teamWords), "denied")
	if got := versions(reader, all, "example/words/null"); got != nil {
		t.Fatal("denied owner module fell through to a lower member", got)
	}
	if w := redeem(early); w.Code == 200 {
		t.Fatal("grant issued before denial still redeemed", w.Code)
	}
	teamAddress, _ := tfprovider.ParseAddress(team, "cratectl")
	teamZipPath := tfprovider.FilePath(teamAddress, "1.0.0", "terraform-provider-cratectl_1.0.0_"+hostPlatform+".zip")
	earlyZip := described.URL
	decide(team, teamZipPath, crypt.Digest(providerZips["1.0.0"]), "denied")
	if got := providerVersions(reader, all); got != nil {
		t.Fatal("denied owner provider fell through to a lower member", got)
	}
	if w := redeem(earlyZip); w.Code == 200 {
		t.Fatal("provider grant issued before denial still redeemed", w.Code)
	}
	deniedApp := application("denied", all, "")
	if out, err := runTofu(deniedApp, "init", "-input=false", "-no-color"); err == nil {
		t.Fatal("tofu installed through the group while the owner's versions were denied", out)
	}
	decide(team, teamWordsPath, crypt.Digest(teamWords), "allowed")
	decide(team, teamZipPath, crypt.Digest(providerZips["1.0.0"]), "allowed")
	if salutation, _ := installed(deniedApp); salutation != "Hello" {
		t.Fatal("install after allowing the owner's versions", salutation)
	}

	// A group under review lists only allowed owner versions.
	if got := versions(reader, review, "example/greeter/null"); got != nil {
		t.Fatal("review group listed an unassessed module", got)
	}
	if got := strings.Join(versions(reader, review, "example/words/null"), ","); got != "1.0.0" {
		t.Fatal("review group lists the explicitly allowed module", got)
	}
	if got := providerVersions(reader, review); got != nil {
		t.Fatal("review group listed a partly assessed provider version", got)
	}
	var reviewed struct {
		Modules []struct{ ID string } `json:"modules"`
	}
	if w := call(reader, http.MethodGet, "/terraform/"+review+"/v1/modules/search?q=example", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reviewed) != nil ||
		len(reviewed.Modules) != 1 || reviewed.Modules[0].ID != "example/words/null/1.0.0" {
		t.Fatal("review group search listed an unassessed module", w.Code, w.Body.String())
	}
	greeterPath := tfmodule.ArchivePath(tfmodule.Address{Namespace: "example", Name: "greeter", System: "null"}, "1.0.0")
	if w := call(reader, http.MethodGet, "/terraform/"+review+"/"+greeterPath, nil); w.Code == 200 {
		t.Fatal("review group served an unassessed archive")
	}
	if w := call(reader, http.MethodGet, "/terraform/"+review+"/v1/modules/example/greeter/null/1.0.0/download", nil); w.Code == 204 {
		t.Fatal("review group described an unassessed archive", w.Header().Get("X-Terraform-Get"))
	}
	decide(shared, greeterPath, crypt.Digest(greeter), "allowed")
	if got := strings.Join(versions(reader, review, "example/greeter/null"), ","); got != "1.0.0" {
		t.Fatal("review group after approval", got)
	}
	pending, err := s.DB.Artifacts(ctx, admin, team, tfprovider.Directory, true)
	if err != nil || len(pending) != 5 {
		t.Fatal("provider files", err, len(pending))
	}
	for _, a := range pending {
		decide(team, a.Path, a.Digest, "allowed")
	}
	if got := strings.Join(providerVersions(reader, review), ","); got != "1.0.0" {
		t.Fatal("review group provider after approval", got)
	}
	// Every owner provider file denied still holds the type: a lower member
	// with other versions does not take it over.
	for _, a := range pending {
		decide(team, a.Path, a.Digest, "denied")
	}
	if got := providerVersions(reader, all); got != nil {
		t.Fatal("wholly denied owner provider fell through to a lower member", got)
	}
	for _, a := range pending {
		decide(team, a.Path, a.Digest, "allowed")
	}
	if got := strings.Join(providerVersions(reader, all), ","); got != "1.0.0" {
		t.Fatal("owner provider after allowing it again", got)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := call(reader, http.MethodGet, "/terraform/"+guarded+"/v1/modules/example/hidden/null/versions", nil); w.Code != 403 {
		t.Fatal("group widened access to a restricted member", w.Code)
	}
	if got := versions(owner, guarded, "example/hidden/null"); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("administrator could not read the restricted member through the group", got)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "tf-group-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"v1/modules/example/words/null/versions", "v1/modules/search?q=example", "v1/providers/" + all + "/cratectl/versions"} {
		if w := call(other, http.MethodGet, "/terraform/"+all+"/"+path, nil); w.Code == 200 {
			t.Fatal("another tenant read the group", path)
		}
	}
}
