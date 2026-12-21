// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/nuget"
)

func TestNuGetRegistrationDocumentsShareOneBudget(t *testing.T) {
	doc := `{"items":[]}`
	response := func() *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(doc))}
	}
	remaining := int64(2*len(doc) - 1)
	raw, err := readNuGetDocument(response(), remaining)
	if err != nil || !validNuGetRegistrationJSON(raw) {
		t.Fatal("first document rejected", err)
	}
	if _, err := readNuGetDocument(response(), remaining-int64(len(raw))); err == nil {
		t.Fatal("second document over budget was admitted")
	}
	for _, bad := range []string{
		`{"name":"\u0000"}`,
		"{\"name\":\"\xff\"}",
		strings.Repeat("[", 65) + strings.Repeat("]", 65),
		"[" + strings.Repeat("[],", 1<<19) + "[]]",
	} {
		if validNuGetRegistrationJSON([]byte(bad)) {
			t.Fatal("accepted an unsupported document of length", len(bad))
		}
	}
}

func TestParseNuGetRegistrationAcceptsOnlyCanonicalPaths(t *testing.T) {
	for path, want := range map[string]nugetRegistrationRequest{
		"registration/fixture.words/index.json":          {id: "fixture.words"},
		"registration/fixture.words/1.0.0.json":          {id: "fixture.words", version: "1.0.0"},
		"registration/fixture.words/1.0.0/catalog.json":  {id: "fixture.words", version: "1.0.0", catalog: true},
		"registration/fixture.words/2.0.0-beta.1.json":   {id: "fixture.words", version: "2.0.0-beta.1"},
		"registration/fixture.words/2.0.0/catalog.json/": {},
	} {
		got, ok := parseNuGetRegistration(path)
		if ok != (want.id != "") || got != want {
			t.Fatalf("%s parsed as %+v %v", path, got, ok)
		}
	}
	for _, path := range []string{"registration/Fixture.Words/index.json", "registration/fixture.words/1.0.json", "registration/fixture.words/1.0.0",
		"registration/fixture.words/1.0.0/other.json", "registration/fixture.words", "registration/fixture.words/a/b/c"} {
		if got, ok := parseNuGetRegistration(path); ok {
			t.Fatalf("%s accepted as %+v", path, got)
		}
	}
}

func TestNuGetProxyEntryNamesTheServingRepositoryAndBindsTheRemote(t *testing.T) {
	const root = "https://registry.example/nuget/proxy/"
	var c nuget.RemoteCatalog
	if err := json.Unmarshal([]byte(`{"id":"Fixture.Words","version":"1.0.0","listed":false,"published":"1900-01-01T00:00:00+00:00",
		"authors":["First","Second"],"tags":"a b","description":"words","projectUrl":"https://example.com/p","iconUrl":"javascript:alert(1)",
		"licenseExpression":"MIT","dependencyGroups":[{"targetFramework":"net10.0","dependencies":[{"id":"Fixture.Base","range":"*"},{"id":"Fixture.Other"}]},{}]}`), &c); err != nil {
		t.Fatal(err)
	}
	catalog, entry, ok := nugetProxyEntry(root, "fixture.words", "1.0.0", c)
	if !ok {
		t.Fatal("a valid remote entry was refused")
	}
	encoded, _ := json.Marshal(entry)
	for _, want := range []string{`"@id":"` + root + `registration/fixture.words/1.0.0.json"`, `"packageContent":"` + root + `flat/fixture.words/1.0.0/fixture.words.1.0.0.nupkg"`,
		`"registration":"` + root + `registration/fixture.words/index.json"`, `"listed":false`, `"authors":"First, Second"`, `"tags":"a b"`, `"licenseExpression":"MIT"`,
		`"projectUrl":"https://example.com/p"`, `{"id":"Fixture.Base","range":"[0.0.0, )","registration":"` + root + `registration/fixture.base/index.json"}`,
		`{"id":"Fixture.Other","range":"[0.0.0, )","registration":"` + root + `registration/fixture.other/index.json"}`, `{"dependencies":[]}`} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("entry lacks %s: %s", want, encoded)
		}
	}
	if strings.Contains(string(encoded), "javascript") || catalog["@id"] != root+"registration/fixture.words/1.0.0/catalog.json" {
		t.Fatal("an unsafe URL or the remote's own address passed through", string(encoded))
	}
	for name, mutate := range map[string]func(*nuget.RemoteCatalog){
		"another package":       func(c *nuget.RemoteCatalog) { c.ID = "Fixture.Other" },
		"an invalid ID":         func(c *nuget.RemoteCatalog) { c.ID = "bad id" },
		"a newline in a range":  func(c *nuget.RemoteCatalog) { c.DependencyGroups[0].Dependencies[0].Range = "[1.0.0,\n)" },
		"an invalid dependency": func(c *nuget.RemoteCatalog) { c.DependencyGroups[0].Dependencies[0].ID = "" },
		"too many groups": func(c *nuget.RemoteCatalog) {
			c.DependencyGroups = append(c.DependencyGroups, make([]struct {
				TargetFramework string `json:"targetFramework"`
				Dependencies    []struct {
					ID    string `json:"id"`
					Range string `json:"range"`
				} `json:"dependencies"`
			}, 64)...)
		},
	} {
		changed := c
		changed.DependencyGroups = append(changed.DependencyGroups[:0:0], c.DependencyGroups...)
		changed.DependencyGroups[0].Dependencies = append(changed.DependencyGroups[0].Dependencies[:0:0], c.DependencyGroups[0].Dependencies...)
		mutate(&changed)
		if _, _, ok := nugetProxyEntry(root, "fixture.words", "1.0.0", changed); ok {
			t.Fatal("a remote entry with", name, "was accepted")
		}
	}
	c.Published = "not a time"
	if catalog, _, _ := nugetProxyEntry(root, "fixture.words", "1.0.0", c); catalog["published"] != "1900-01-01T00:00:00Z" {
		t.Fatal("an unparseable publication time passed through", catalog["published"])
	}
}
