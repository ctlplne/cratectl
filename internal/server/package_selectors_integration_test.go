//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"io"
	"net/http"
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
	for _, format := range []struct {
		name, ours, theirs, selector string
		loopback                     bool
		client                       func(*testing.T, *reclaimProcesses) accessClient
		// open names requests for our package, and closed others that a
		// selected reader must not get.
		open, closed []string
	}{
		{name: "go", ours: "example.test/acme/Words", theirs: "example.test/acmeother/words", selector: "example.test/acme/", client: goAccessClient,
			open:   []string{"example.test/acme/!words/@v/list", "example.test/acme/!words/@latest", "example.test/acme/!words/@v/v1.0.0.mod"},
			closed: []string{"example.test/acmeother/words/@v/list", "example.test/acmeother/words/@v/v1.0.0.zip", "sumdb/sum.golang.org/latest"}},
		{name: "cargo", ours: "Acme-words", theirs: "acme-wordsmith", selector: "acme-words/", client: cargoAccessClient,
			open:   []string{"index/config.json", "index/ac/me/acme-words", "download/Acme-words/1.0.0"},
			closed: []string{"index/ac/me/acme-wordsmith", "download/acme-wordsmith/1.0.0", "api/v1/crates?q=acme", "api/v1/crates/Acme-words/owners", "index.git/info/refs?service=git-upload-pack"}},
		{name: "nuget", ours: "Acme.Words", theirs: "Acme.WordSmith", selector: "acme.words/", loopback: true, client: nugetAccessClient,
			open:   []string{"index.json", "flat/acme.words/index.json", "registration/acme.words/index.json"},
			closed: []string{"flat/acme.wordsmith/index.json", "flat/acme.wordsmith/1.0.0/acme.wordsmith.1.0.0.nupkg", "registration/acme.wordsmith/index.json", "query?q=acme"}},
	} {
		t.Run(format.name, func(t *testing.T) {
			tenant := format.name + "-selectors"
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
				repo.Format = format.name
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
				r, err := http.NewRequestWithContext(t.Context(), "GET", f.url()+"/"+format.name+"/"+repo+"/"+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+token)
				if format.name == "cargo" {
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
			choose("selected-reader")
			for _, endpoint := range []string{"vault", "all"} {
				expect("withdrawn", reader, endpoint, format.ours, "")
			}
			if got := status(reader, "vault", format.open[0]); got < 400 {
				t.Fatal("a withdrawn reader still read", format.open[0], got)
			}
		})
	}
}
