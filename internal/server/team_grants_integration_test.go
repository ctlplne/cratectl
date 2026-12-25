//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// An identity provider keeps two people in a group through SCIM, and the group
// has access to restricted repositories of seven formats and to groups of them.
// Both people read, list and search what the group may read, one who also has the
// role writes where the group may write, and a third person sees nothing. Whoever
// leaves the group loses the access with the next request and keeps a grant of
// their own, and an account that is switched off has none. An owner sees who has access.
func TestTeamsOfTheIdentityProviderHaveGrants(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	changes := 0
	send := func(want int, token, method, path, body string) string {
		t.Helper()
		changes++
		w := mavenHTTP(t, s, token, method, path, body, "Content-Type", "application/scim+json", "Idempotency-Key", fmt.Sprintf("team-grants-%d", changes))
		if w.Code != want {
			t.Fatal(method, path, body, w.Code, "want", want, w.Body.String())
		}
		return w.Body.String()
	}
	scim := func(kind, body string) string {
		t.Helper()
		var made struct{ ID string }
		if err := json.Unmarshal([]byte(send(201, admin, "POST", "/scim/v2/"+kind, body)), &made); err != nil || made.ID == "" {
			t.Fatal(kind, err)
		}
		return made.ID
	}
	ids, tokens := map[string]string{}, map[string]string{}
	for actor, role := range map[string]string{"ada": "writer", "ben": "reader", "cleo": "writer"} {
		ids[actor] = scim("Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"`+actor+`","active":true}`)
		tokens[actor] = grantActor(t, d.OwnerDSN, identity.Tenant, actor, role)
	}
	// This group gives everybody the role that their credentials have.
	send(200, admin, "PUT", "/api/v1/scim/roles", `{"mappings":{"Staff":"writer"}}`)
	scim("Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Staff","members":[{"value":"`+ids["ada"]+`"},{"value":"`+ids["ben"]+`"},{"value":"`+ids["cleo"]+`"}]}`)
	team := scim("Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Data Platform","members":[{"value":"`+ids["ada"]+`"},{"value":"`+ids["ben"]+`"}]}`)

	formats := []string{"generic", "maven", "npm", "pypi", "nuget", "composer", "oci"}
	files := map[string]string{}
	for _, format := range formats {
		mavenRepositories(t, s, identity, store.Repository{Name: format, Format: format, Mode: "hosted", Access: "restricted"},
			store.Repository{Name: "all-" + format, Format: format, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{format}}})
	}
	for _, format := range []string{"generic", "maven", "npm", "pypi"} {
		path, _, w := publishNativeLifecycleFixture(t, s, admin, format, format)
		if w.Code >= 300 {
			t.Fatal("publish", format, w.Code, w.Body.String())
		}
		files[format] = map[string]string{"generic": "/r/generic/" + path, "maven": "/r/maven/" + path, "npm": "/npm/npm/lifecycle-pkg/-/lifecycle-pkg-1.0.0.tgz", "pypi": "/pypi/pypi/files/" + path}[format]
	}
	body, kind := nugetMultipart(t, nugetPackage(t, "Words", "1.0.0", "", "words"), 0)
	if w := nugetHTTP(t, s, admin, "PUT", "/nuget/nuget/api/v2/package", body, kind); w.Code != 201 {
		t.Fatal("a NuGet package", w.Code, w.Body.String())
	}
	files["nuget"] = "/nuget/nuget/flat/words/1.0.0/words.1.0.0.nupkg"
	files["composer"] = "/composer/composer/dist/cratectl/words/1.0.0.zip"
	send(201, admin, "PUT", files["composer"], string(composerArchive(t, "cratectl/words", "1.0.0", "", "words")))
	files["oci"] = "/v2/oci/app/manifests/sha256:" + lifecyclePublish(t, s, admin, "oci", "a picture")

	grant := func(want int, token, repo, body string) string {
		t.Helper()
		return send(want, token, "PUT", "/api/v1/repositories/"+repo+"/grants", body)
	}
	var visible struct {
		Items []struct{ Name, Repository string }
	}
	list := func(token, path string) []string {
		t.Helper()
		visible.Items = nil
		if err := json.Unmarshal([]byte(send(200, token, "GET", path, "")), &visible); err != nil {
			t.Fatal(path, err)
		}
		out := []string{}
		for _, item := range visible.Items {
			out = append(out, item.Name+item.Repository)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	// sees checks everything that one person may read.
	sees := func(actor string, may bool) {
		t.Helper()
		want, repositories, found := 403, []string{}, []string{}
		if may {
			want = 200
			for _, format := range formats {
				repositories, found = append(repositories, "all-"+format, format), append(found, format)
			}
		}
		slices.Sort(repositories)
		slices.Sort(found)
		for format, path := range files {
			w := mavenHTTP(t, s, tokens[actor], "GET", path, "")
			if w.Code != want {
				t.Error(actor, "reads", format, path, w.Code, "want", want, w.Body.String())
			}
		}
		if got := list(tokens[actor], "/api/v1/repositories?limit=100"); !slices.Equal(got, repositories) {
			t.Error(actor, "lists repositories", got, "want", repositories)
		}
		got := []string{}
		for _, query := range []string{"owned", "lifecycle", "words", "py3", "app/manifests"} {
			got = append(got, list(tokens[actor], "/api/v1/search?limit=100&q="+query)...)
		}
		slices.Sort(got)
		if got = slices.Compact(got); !slices.Equal(got, found) {
			t.Error(actor, "finds files in", got, "want", found)
		}
		for path, text := range map[string]string{"/npm/all-npm/-/v1/search?text=lifecycle": "lifecycle-pkg", "/composer/all-composer/search.json?q=words": "cratectl/words", "/v2/_catalog": "all-oci/app",
			"/api/v1/repositories/all-generic/artifacts?limit=10": "owned"} {
			w := mavenHTTP(t, s, tokens[actor], "GET", path, "")
			if strings.Contains(w.Body.String(), text) != may {
				t.Error(actor, path, w.Code, w.Body.String(), "want", text, may)
			}
		}
	}
	for actor := range tokens {
		sees(actor, false)
	}
	for _, bad := range []string{`{"read":true,"write":false}`, `{"actor":"ada","team":"Data Platform","read":true,"write":false}`, `{"team":"Data Platform","read":false,"write":true}`, `{"actor":"@data platform","read":true,"write":false}`, `{"team":"","read":true,"write":false}`} {
		grant(400, admin, "npm", bad)
	}
	for _, format := range formats {
		// The name of a team is the same in any case.
		for _, repo := range []string{format, "all-" + format} {
			if got := grant(200, admin, repo, `{"team":"DATA platform","read":true,"write":false}`); !strings.Contains(got, `"team":"data platform"`) || strings.Contains(got, "actor") {
				t.Fatal("a grant to a team", got)
			}
		}
	}
	sees("ada", true)
	sees("ben", true)
	sees("cleo", false)

	// Write access needs the role as well.
	put := func(want int, actor, name string) {
		t.Helper()
		send(want, tokens[actor], "PUT", "/r/generic/owned/"+name, name)
	}
	put(403, "ada", "early.txt")
	grant(200, admin, "generic", `{"team":"Data Platform","read":true,"write":true}`)
	put(201, "ada", "late.txt")
	put(403, "ben", "reader.txt")
	put(403, "cleo", "stranger.txt")

	// A grant of one's own beside that of the team.
	grant(200, admin, "npm", `{"actor":"ben","read":true,"write":false}`)
	grant(200, admin, "npm", `{"actor":"cleo","read":false,"write":false}`)
	send(200, admin, "PUT", "/api/v1/repositories/npm/owners", `{"owners":["cleo"]}`)
	who := func(token, query string) (out []store.Grant, next string) {
		t.Helper()
		var page struct {
			Repository string
			Items      []store.Grant
			Next       string
		}
		if err := json.Unmarshal([]byte(send(200, token, "GET", "/api/v1/repositories/npm/grants"+query, "")), &page); err != nil || page.Repository != "npm" {
			t.Fatal(err, page)
		}
		return page.Items, page.Next
	}
	want := []store.Grant{{Actor: "ben", Read: true}, {Team: "data platform", Read: true}}
	if got, next := who(tokens["cleo"], ""); !slices.Equal(got, want) || next != "" {
		t.Fatal("the owner sees", got, next)
	}
	first, next := who(admin, "?limit=1")
	rest, last := who(admin, "?limit=1&cursor="+next)
	if !slices.Equal(append(first, rest...), want) || next != "ben" || last != "" {
		t.Fatal("page by page", first, next, rest, last)
	}
	send(403, tokens["ben"], "GET", "/api/v1/repositories/npm/grants", "")
	send(404, admin, "GET", "/api/v1/repositories/absent/grants", "")
	for _, query := range []string{"?limit=0", "?limit=1001", "?limit=ten", "?name=ben", "?limit=1&limit=2"} {
		send(400, admin, "GET", "/api/v1/repositories/npm/grants"+query, "")
	}

	// Leaving the group, and an account that is switched off.
	send(200, admin, "PATCH", "/scim/v2/Groups/"+team, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"`+ids["ben"]+`\"]"}]}`)
	send(403, tokens["ben"], "GET", files["pypi"], "")
	send(200, tokens["ben"], "GET", files["npm"], "")
	grant(200, admin, "npm", `{"actor":"ben","read":false,"write":false}`)
	sees("ben", false)
	sees("ada", true)
	send(200, admin, "PATCH", "/scim/v2/Users/"+ids["ada"], `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	for _, path := range files {
		send(401, tokens["ada"], "GET", path, "")
	}
	if got, _ := who(admin, ""); !slices.Equal(got, want[1:]) {
		t.Fatal("grants at the end", got)
	}
	grant(200, admin, "npm", `{"team":"data platform","read":false,"write":false}`)
	if got, _ := who(admin, ""); len(got) != 0 {
		t.Fatal("a grant that was taken away", got)
	}
}
