//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Two versions of a module and of a module that depends on it through the
// registry are published; stock OpenTofu resolves the nested registry graph
// through REPOSITORY__NAMESPACE addressing, downloads both archives through
// short-lived grants and applies the configuration. Reader publication,
// changed bytes, unsafe archives, tampered and revoked grants, denial after a
// grant was issued, delete and restore, review and another tenant's equal
// address all fail closed.
func TestTerraformModuleRegistryWithStockOpenTofuAcrossPolicyLifecycleAndTenants(t *testing.T) {
	for _, client := range iacClients(t) {
		t.Run(client.name, func(t *testing.T) { terraformModuleRegistryJourney(t, client.path) })
	}
}

func terraformModuleRegistryJourney(t *testing.T, tofu string) {
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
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
	reader := provision("terraform-reader")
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

	module := func(files map[string]string, extra ...*tar.Header) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		for _, name := range []string{"main.tf", "outputs.tf", "README.md", "modules/inner/main.tf"} {
			body, ok := files[name]
			if !ok {
				continue
			}
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		for _, header := range extra {
			if err := w.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if header.Size > 0 {
				_, _ = w.Write(bytes.Repeat([]byte("x"), int(header.Size)))
			}
		}
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("module archive")
		}
		return out.Bytes()
	}
	words := func(salutation string) []byte {
		return module(map[string]string{"main.tf": "output \"salutation\" {\n  value = \"" + salutation + "\"\n}\n", "README.md": "# words\n"})
	}
	greeter := func(suffix string) []byte {
		return module(map[string]string{
			"main.tf": "module \"words\" {\n  source  = \"" + host + "/" + repo + "__example/words/null\"\n  version = \"~> 1.0\"\n}\n",
			"outputs.tf": "variable \"name\" {\n  type    = string\n  default = \"registry\"\n}\noutput \"greeting\" {\n  value = \"${module.words.salutation}, ${var.name}" +
				suffix + "\"\n}\n",
		})
	}
	call := func(token, method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, method, path, body, "application/gzip")
	}
	publish := func(token, name, address, version string, archive []byte) *httptest.ResponseRecorder {
		t.Helper()
		return call(token, http.MethodPut, "/terraform/"+name+"/v1/modules/"+address+"/"+version, archive)
	}
	words10, words11, greeter10, greeter11 := words("Hello"), words("Hello"), greeter("!"), greeter("!!")
	for _, release := range []struct {
		address, version string
		archive          []byte
	}{{"example/words/null", "1.0.0", words10}, {"example/words/null", "1.1.0", words11}, {"Example/Greeter/null", "1.0.0", greeter10},
		{"example/greeter/null", "1.1.0", greeter11}} {
		if w := publish(owner, repo, release.address, release.version, release.archive); w.Code != 201 {
			t.Fatal("publish", release.address, release.version, w.Code, w.Body.String())
		}
	}
	if w := publish(owner, repo, "example/greeter/null", "1.1.0", greeter11); w.Code != 201 {
		t.Fatal("identical bytes were not accepted again", w.Code, w.Body.String())
	}

	// Registry protocol reads.
	discovery := httptest.NewRecorder()
	s.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/terraform.json", nil))
	if discovery.Code != 200 || discovery.Body.String() != `{"modules.v1":"/terraform/_/modules/","providers.v1":"/terraform/_/providers/"}` {
		t.Fatal("service discovery", discovery.Code, discovery.Body.String())
	}
	versions := func(token, name, address string) []string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/_/modules/"+name+"__"+address+"/versions", nil)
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
			t.Fatalf("versions %d %s", w.Code, w.Body.String())
		}
		var got []string
		for _, version := range out.Modules[0].Versions {
			got = append(got, version.Version)
		}
		return got
	}
	if got := versions(reader, repo, "EXAMPLE/greeter/NULL"); strings.Join(got, ",") != "1.1.0,1.0.0" {
		t.Fatal("case-insensitive version list", got)
	}
	location := func(token, name, address, version string, want int) string {
		t.Helper()
		w := call(token, http.MethodGet, "/terraform/"+name+"/v1/modules/"+address+"/"+version+"/download", nil)
		if w.Code != want {
			t.Fatalf("download %s %s: %d %s", address, version, w.Code, w.Body.String())
		}
		return w.Header().Get("X-Terraform-Get")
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
	grant := location(reader, repo, "example/greeter/null", "1.1.0", 204)
	if !strings.HasPrefix(grant, server.URL+"/terraform/_grant/g1.") || !strings.HasSuffix(grant, "/greeter-1.1.0.tar.gz") || strings.Contains(grant, reader) {
		t.Fatal("grant location", grant)
	}
	if w := redeem(grant); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), greeter11) {
		t.Fatal("grant redemption", w.Code)
	}
	if w := redeem(strings.Replace(grant, "/g1.", "/g1.A", 1)); w.Code != 404 {
		t.Fatal("tampered grant", w.Code)
	}
	revoked := provision("terraform-reader-revoked")
	early := location(revoked, repo, "example/words/null", "1.0.0", 204)
	if err := store.Revoke(ctx, database.OwnerDSN, revoked); err != nil {
		t.Fatal(err)
	}
	if w := redeem(early); w.Code != 401 {
		t.Fatal("revoked credential's grant redeemed", w.Code)
	}
	if !bytes.Equal(call(reader, http.MethodGet, "/terraform/"+repo+"/modules/example/greeter/null/1.1.0.tar.gz", nil).Body.Bytes(), greeter11) {
		t.Fatal("direct archive read")
	}
	var search struct {
		Modules []struct {
			ID string `json:"id"`
		} `json:"modules"`
	}
	if w := call(reader, http.MethodGet, "/terraform/"+repo+"/v1/modules/search?q=greet", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &search) != nil ||
		len(search.Modules) != 1 || search.Modules[0].ID != "example/greeter/null/1.1.0" {
		t.Fatal("search", w.Code, w.Body.String())
	}

	// Stock OpenTofu resolves, downloads and applies the nested graph.
	private := t.TempDir()
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+server.URL+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(private, "app")
	if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte("module \"greeter\" {\n  source  = \""+host+"/"+repo+
		"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\noutput \"greeting\" {\n  value = module.greeter.greeting\n}\n"), 0600) != nil {
		t.Fatal("configuration", err)
	}
	runTofu := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tofu, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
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
	installed := func() map[string]string {
		t.Helper()
		var manifest struct {
			Modules []struct {
				Key, Source, Version string
			} `json:"Modules"`
		}
		raw, err := os.ReadFile(filepath.Join(app, ".terraform", "modules", "modules.json"))
		if err != nil || json.Unmarshal(raw, &manifest) != nil {
			t.Fatal("modules manifest", err, string(raw))
		}
		out := map[string]string{}
		for _, m := range manifest.Modules {
			if m.Key != "" {
				out[m.Key] = m.Version + " " + m.Source
			}
		}
		return out
	}
	mustTofu("init", "-input=false", "-no-color")
	if got := installed(); got["greeter"] != "1.1.0 "+host+"/"+repo+"__example/greeter/null" || got["greeter.words"] != "1.1.0 "+host+"/"+repo+"__example/words/null" {
		t.Fatal("installed graph", got)
	}
	mustTofu("apply", "-auto-approve", "-input=false", "-no-color")
	if out := mustTofu("output", "-raw", "greeting"); out != "Hello, registry!!" {
		t.Fatal("applied output", out)
	}

	// Publication failures.
	if w := publish(reader, repo, "example/greeter/null", "1.2.0", greeter("?")); w.Code != 403 {
		t.Fatal("reader publication", w.Code)
	}
	if w := publish(owner, repo, "example/greeter/null", "1.1.0", greeter("?!")); w.Code != 409 {
		t.Fatal("changed bytes for a published version", w.Code, w.Body.String())
	}
	for label, archive := range map[string][]byte{
		"link":          module(map[string]string{"main.tf": "#"}, &tar.Header{Name: "secret", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777}),
		"escape":        module(map[string]string{"main.tf": "#"}, &tar.Header{Name: "../outside.tf", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}),
		"no root files": module(map[string]string{"modules/inner/main.tf": "#", "README.md": "#"}),
	} {
		if w := publish(owner, repo, "example/unsafe/null", "1.0.0", archive); w.Code != 422 {
			t.Fatal(label, "accepted", w.Code, w.Body.String())
		}
	}
	if w := publish(owner, repo, "example/greeter/null", "v1.3.0", greeter("?")); w.Code != 400 {
		t.Fatal("leading v version accepted", w.Code)
	}

	// Policy: a denial withdraws even an issued grant; delete, restore, review.
	path := "modules/example/greeter/null/1.1.0.tar.gz"
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	issued := location(reader, repo, "example/greeter/null", "1.1.0", 204)
	decide(repo, path, crypt.Digest(greeter11), "denied")
	if w := redeem(issued); w.Code != 403 {
		t.Fatal("grant issued before denial still redeemed", w.Code)
	}
	if got := versions(reader, repo, "example/greeter/null"); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("denied version listed", got)
	}
	location(reader, repo, "example/greeter/null", "1.1.0", 403)
	mustTofu("init", "-upgrade", "-input=false", "-no-color")
	if got := installed(); !strings.HasPrefix(got["greeter"], "1.0.0 ") {
		t.Fatal("upgrade while the newest version is denied", got)
	}
	mustTofu("apply", "-auto-approve", "-input=false", "-no-color")
	if out := mustTofu("output", "-raw", "greeting"); out != "Hello, registry!" {
		t.Fatal("applied output after denial", out)
	}
	decide(repo, path, crypt.Digest(greeter11), "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(greeter11),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Terraform module lifecycle proof"}, "terraform-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got := versions(reader, repo, "example/greeter/null"); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("deleted version listed", got)
	}
	location(reader, repo, "example/greeter/null", "1.1.0", 404)
	if w := publish(owner, repo, "example/greeter/null", "1.1.0", greeter11); w.Code == 201 {
		t.Fatal("deleted version republished")
	}
	lifecycle("restore")
	if w := redeem(location(reader, repo, "example/greeter/null", "1.1.0", 204)); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), greeter11) {
		t.Fatal("restored version", w.Code)
	}
	if w := publish(owner, reviewRepo, "example/words/null", "1.0.0", words10); w.Code != 201 {
		t.Fatal("publish under review", w.Code, w.Body.String())
	}
	if got := versions(reader, reviewRepo, "example/words/null"); got != nil {
		t.Fatal("unreviewed version listed", got)
	}
	location(reader, reviewRepo, "example/words/null", "1.0.0", 403)
	decide(reviewRepo, "modules/example/words/null/1.0.0.tar.gz", crypt.Digest(words10), "allowed")
	if got := versions(reader, reviewRepo, "example/words/null"); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("approved version", got)
	}

	// Retention keeps each module's newest version (ADR 0155): stock
	// OpenTofu cannot install a retired version until it is restored.
	const retainedRepo = "modules-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"})
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		if w := publish(owner, retainedRepo, "example/words/null", version, words("Retained "+version)); w.Code != 201 {
			t.Fatal("publish", version, w.Code, w.Body.String())
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	retained := func(version string) store.RetentionItem {
		for path, item := range items {
			if strings.Contains(path, version) {
				return item
			}
		}
		t.Fatal("no retention item for", version, items)
		return store.RetentionItem{}
	}
	if progress["retired"] != int64(2) || retained("2.0.0").Status != "newest" {
		t.Fatal("module retention", progress, items)
	}
	retainedApps := 0
	initVersion := func(constraint string) (string, error) {
		t.Helper()
		retainedApps++
		dir := filepath.Join(private, "retained-"+strconv.Itoa(retainedApps))
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "main.tf"), []byte("module \"words\" {\n  source  = \""+host+"/"+retainedRepo+
			"__example/words/null\"\n  version = \""+constraint+"\"\n}\n"), 0600) != nil {
			t.Fatal("configuration", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(tofu, "init", "-input=false", "-no-color")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := initVersion("2.0.0"); err != nil {
		t.Fatal("the newest module after retention", err, out)
	}
	if out, err := initVersion("~> 1.0"); err == nil {
		t.Fatal("stock OpenTofu installed a retired version", out)
	}
	restoreRetired(t, s, owner, retainedRepo, retained("1.1.0"))
	if out, err := initVersion("~> 1.0"); err != nil {
		t.Fatal("a restored module", err, out)
	}

	// Another tenant's equal address is its own module.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "terraform-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"})
	if got := versions(other, repo, "example/greeter/null"); got != nil {
		t.Fatal("another tenant saw this tenant's module", got)
	}
	location(other, repo, "example/greeter/null", "1.1.0", 404)
}

// iacClient is a stock client of the Terraform registry protocols.
type iacClient struct{ name, path string }

// iacClients finds stock OpenTofu and HashiCorp Terraform on PATH. A journey
// runs with each one found and fails when neither is installed; a missing
// client is not a skip and is never reported as a pass.
func iacClients(t *testing.T) []iacClient {
	t.Helper()
	var out []iacClient
	for _, name := range []string{"tofu", "terraform"} {
		if path, err := exec.LookPath(name); err == nil {
			out = append(out, iacClient{name, path})
		}
	}
	if len(out) == 0 {
		t.Fatal("stock tofu or terraform is required; integration never silently skips")
	}
	return out
}
