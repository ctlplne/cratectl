//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// An actor without a grant on a restricted repository is given one package of
// it by a selector. Its stock client then reads that package, and with a
// writable selector publishes it, through the repository and through a group,
// and nothing else: no other package, listing or search. A group member that
// the actor may not read at all still closes the group. The selector holds
// across a kill and ends when it is withdrawn.
func TestSelectorsScopeGoCargoAndNuGetPackagesWithStockClients(t *testing.T) {
	selectorJourneys(t, []selectorFormat{
		{name: "go", ours: "example.test/acme/Words", theirs: "example.test/acmeother/words", selector: "example.test/acme/", client: goAccessClient,
			open:   []string{"example.test/acme/!words/@v/list", "example.test/acme/!words/@latest", "example.test/acme/!words/@v/v1.0.0.mod"},
			closed: []string{"example.test/acmeother/words/@v/list", "example.test/acmeother/words/@v/v1.0.0.zip", "sumdb/sum.golang.org/latest"}},
		{name: "cargo", ours: "Acme-words", theirs: "acme-wordsmith", selector: "acme-words/", client: cargoAccessClient,
			open:   []string{"index/config.json", "index/ac/me/acme-words", "download/Acme-words/1.0.0"},
			closed: []string{"index/ac/me/acme-wordsmith", "download/acme-wordsmith/1.0.0", "api/v1/crates?q=acme", "api/v1/crates/Acme-words/owners", "index.git/info/refs?service=git-upload-pack"}},
		{name: "nuget", ours: "Acme.Words", theirs: "Acme.WordSmith", selector: "acme.words/", loopback: true, client: nugetAccessClient,
			open:   []string{"index.json", "flat/acme.words/index.json", "registration/acme.words/index.json"},
			closed: []string{"flat/acme.wordsmith/index.json", "flat/acme.wordsmith/1.0.0/acme.wordsmith.1.0.0.nupkg", "registration/acme.wordsmith/index.json", "query?q=acme"}},
	})
}

// The same for Composer, Conan, Hugging Face and Terraform. A Terraform
// client fetches archives through sealed links without its credential, so
// this also shows that a link ends with the selection.
func TestSelectorsScopeComposerConanHubAndTerraformPackagesWithStockClients(t *testing.T) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	selectorJourneys(t, []selectorFormat{
		{name: "composer", ours: "acme/words", theirs: "acme/wordsmith", selector: "acme/words/", client: composerAccessClient,
			open:   []string{"packages.json", "p2/acme/words.json", "dist/acme/words/1.0.0.zip"},
			closed: []string{"p2/acme/wordsmith.json", "dist/acme/wordsmith/1.0.0.zip", "search.json?q=words", "list.json"}},
		{name: "conan", ours: "words", theirs: "wordsmith", selector: "words/", loopback: true, client: conanAccessClient,
			open:   []string{"v1/ping", "v2/users/check_credentials", "v2/conans/words/1.0.0/_/_/latest", "v2/conans/words/1.0.0/_/_/revisions"},
			closed: []string{"v2/conans/wordsmith/1.0.0/_/_/latest", "v2/conans/wordsmith/1.0.0/_/_/revisions", "v2/conans/search?q=words*"}},
		{name: "huggingface", ours: "acme/words", theirs: "acme/wordsmith", selector: "models/acme/words/", loopback: true, client: hubAccessClient,
			open:   []string{"api/whoami-v2", "api/models/acme/words", "api/models/acme/words/tree/main", "acme/words/resolve/main/words.txt"},
			closed: []string{"api/models/acme/wordsmith", "acme/wordsmith/resolve/main/words.txt", "api/datasets/acme/words", "api/models?search=words"}},
		{name: "terraform modules", format: "terraform", ours: "acme/words/null", theirs: "acme/wordsmith/null", selector: "modules/acme/words/", loopback: true, client: terraformModuleAccessClient, link: "v1/modules/acme/words/null/1.0.0/download",
			open:   []string{"v1/modules/acme/words/null/versions", "modules/acme/words/null/1.0.0.tar.gz"},
			closed: []string{"v1/modules/acme/wordsmith/null/versions", "modules/acme/wordsmith/null/1.0.0.tar.gz", "v1/modules/search?q=words"}},
		{name: "terraform providers", format: "terraform", ours: "words", theirs: "wordsmith", selector: "providers/words/", loopback: true, client: terraformProviderAccessClient, link: "v1/providers/vault/words/1.0.0/download/" + platform,
			open:   []string{"v1/providers/vault/words/versions", "v1/providers/vault/words/1.0.0/download/" + platform, "mirror/registry.example.test/vault/words/index.json"},
			closed: []string{"v1/providers/vault/wordsmith/versions", "v1/providers/vault/wordsmith/1.0.0/download/" + platform, "mirror/registry.example.test/vault/wordsmith/index.json", "v1/modules/search?q=words"}},
	})
}

type selectorFormat struct {
	// format is the repository's, if it differs from the name of the case.
	name, format, ours, theirs, selector string
	loopback                             bool
	client                               func(*testing.T, *reclaimProcesses) accessClient
	// open names requests for our package, and closed others that a selected
	// reader must not get.
	open, closed []string
	// link names a request that is answered with a sealed link, if any.
	link string
}

var sealedLink = regexp.MustCompile(`https?://[^"\s]+/terraform/_grant/[^"\s]+`)

func selectorJourneys(t *testing.T, formats []selectorFormat) {
	for _, format := range formats {
		if format.format == "" {
			format.format = format.name
		}
		t.Run(format.name, func(t *testing.T) {
			tenant := strings.ReplaceAll(format.name, " ", "-") + "-selectors"
			f := newReclaimProcesses(t, tenant)
			start := func(label string) func() {
				daemon := f.serveTLS
				if format.loopback {
					daemon = f.serve
				}
				process := daemon(label)
				return func() { stopProcess(t, process) }
			}
			kill := start("cratectld-selectors")
			client := format.client(t, f)
			for _, repo := range []store.Repository{{Name: "vault", Mode: "hosted", Access: "restricted"}, {Name: "closed", Mode: "hosted", Access: "restricted"},
				{Name: "all", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"vault"}}},
				{Name: "behind", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"closed", "vault"}}}} {
				repo.Format = format.format
				if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
					t.Fatal("create", repo.Name, string(out))
				}
			}
			reader := grantActor(t, f.database.OwnerDSN, tenant, "selected-reader", "reader")
			writer := grantActor(t, f.database.OwnerDSN, tenant, "selected-writer", "writer")
			changes := 0
			choose := func(actor string, selectors ...store.PathSelector) {
				t.Helper()
				changes++
				if selectors == nil {
					selectors = []store.PathSelector{}
				}
				if code, out := f.request("PUT", "/api/v1/repositories/vault/selectors", actor+"-selectors-"+string(rune('a'+changes)), map[string]any{"actor": actor, "selectors": selectors}); code != 0 {
					t.Fatal("selectors", string(out))
				}
			}
			status := func(token, repo, path string) int {
				t.Helper()
				r, err := http.NewRequestWithContext(t.Context(), "GET", f.url()+"/"+format.format+"/"+repo+"/"+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+token)
				if format.format == "cargo" {
					r.Header.Set("Authorization", token)
				}
				w, err := f.client(30 * time.Second).Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer w.Body.Close()
				_, _ = io.Copy(io.Discard, io.LimitReader(w.Body, 1<<20))
				return w.StatusCode
			}
			expect := func(stage, token, endpoint, name, want string) {
				t.Helper()
				if got, out := client.fetch(token, endpoint, name); got != want {
					t.Fatalf("%s: %s through %s gave %q, want %q\n%s", stage, name, endpoint, got, want, out)
				}
			}
			if out, err := client.publish(writer, "vault", format.ours, "too early"); err == nil {
				t.Fatal("published without a selector", out)
			}
			choose("selected-writer", store.PathSelector{Selector: format.selector, Write: true})
			choose("selected-reader", store.PathSelector{Selector: format.selector})
			const ours, theirs = "our words", "their words"
			for who, token := range map[string]string{"a reading selector": reader} {
				if out, err := client.publish(token, "vault", format.ours, "intruder"); err == nil {
					t.Fatal(who, "published", out)
				}
			}
			if out, err := client.publish(writer, "vault", format.theirs, "intruder"); err == nil {
				t.Fatal("a selected writer published another package", out)
			}
			if out, err := client.publish(writer, "vault", format.ours, ours); err != nil {
				t.Fatal("a selected writer", err, out)
			}
			if out, err := client.publish(f.admin, "vault", format.theirs, theirs); err != nil {
				t.Fatal("publish the other package", err, out)
			}
			check := func(stage string) {
				t.Helper()
				for _, endpoint := range []string{"vault", "all"} {
					expect(stage, reader, endpoint, format.ours, ours)
					expect(stage, reader, endpoint, format.theirs, "")
				}
				expect(stage, reader, "behind", format.ours, "")
			}
			check("selected")
			expect("the administrator", f.admin, "all", format.theirs, theirs)
			for _, path := range format.open {
				if got := status(reader, "vault", path); got != 200 {
					t.Error("a selected reader did not get", path, got)
				}
			}
			for _, path := range format.closed {
				if got := status(reader, "vault", path); got < 400 || got >= 500 {
					t.Error("a selected reader got", path, got)
				}
			}
			for _, path := range []string{"/api/v1/repositories/vault/artifacts?limit=10", "/api/v1/repositories/vault"} {
				r, _ := http.NewRequestWithContext(t.Context(), "GET", f.url()+path, nil)
				r.Header.Set("Authorization", "Bearer "+reader)
				w, err := f.client(30 * time.Second).Do(r)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(io.LimitReader(w.Body, 1<<20))
				w.Body.Close()
				if w.StatusCode < 400 || strings.Contains(strings.ToLower(string(body)), "wordsmith") {
					t.Error("a selected reader read", path, w.StatusCode)
				}
			}
			kill()
			start("cratectld-selectors-again")
			check("after a kill")
			redeem := func(string) int { return 0 }
			if format.link != "" {
				r, _ := http.NewRequestWithContext(t.Context(), "GET", f.url()+"/"+format.format+"/vault/"+format.link, nil)
				r.Header.Set("Authorization", "Bearer "+reader)
				w, err := f.client(30 * time.Second).Do(r)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(io.LimitReader(w.Body, 1<<20))
				w.Body.Close()
				link := sealedLink.FindString(w.Header.Get("X-Terraform-Get") + " " + string(body))
				redeem = func(stage string) int {
					w, err := f.client(30 * time.Second).Get(link)
					if err != nil {
						t.Fatal(stage, "link", err)
					}
					w.Body.Close()
					return w.StatusCode
				}
				if got := redeem("selected"); got != 200 {
					t.Fatal("a selected reader's link", got)
				}
			}
			choose("selected-reader")
			if got := redeem("withdrawn"); got == 200 {
				t.Fatal("a link outlived its selection")
			}
			for _, endpoint := range []string{"vault", "all"} {
				expect("withdrawn", reader, endpoint, format.ours, "")
			}
			if got := status(reader, "vault", format.open[0]); got < 400 {
				t.Fatal("a withdrawn reader still read", format.open[0], got)
			}
		})
	}
}
