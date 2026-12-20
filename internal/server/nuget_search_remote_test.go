// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"testing"
)

func TestNuGetSearchResultLinksOnlyServedRegistrations(t *testing.T) {
	const root = "https://registry.example/nuget/proxy/"
	hit := nugetSearchHit{idKey: "fixture.words", values: map[string]string{"id": "Fixture.Words", "description": "words", "iconurl": "ftp://example.com/icon"},
		versions: []string{"1.0.0", "2.0.0-Beta"}}
	with, _ := json.Marshal(nugetSearchResult(root, hit, true))
	if string(with) != `{"description":"words","id":"Fixture.Words","registration":"`+root+`registration/fixture.words/index.json","version":"2.0.0-Beta",`+
		`"versions":[{"@id":"`+root+`registration/fixture.words/1.0.0.json","downloads":0,"version":"1.0.0"},`+
		`{"@id":"`+root+`registration/fixture.words/2.0.0-beta.json","downloads":0,"version":"2.0.0-Beta"}]}` {
		t.Fatal("result with registrations", string(with))
	}
	without, _ := json.Marshal(nugetSearchResult(root, hit, false))
	if string(without) != `{"description":"words","id":"Fixture.Words","version":"2.0.0-Beta","versions":[{"downloads":0,"version":"1.0.0"},{"downloads":0,"version":"2.0.0-Beta"}]}` {
		t.Fatal("a result linked registrations its repository does not serve", string(without))
	}
}

func TestNuGetTextListReadsAStringOrAList(t *testing.T) {
	for raw, want := range map[string]string{`"one"`: "one", `["a","b"]`: "a, b", `[]`: "", `7`: "", `null`: "", `{"a":1}`: ""} {
		if got := nugetTextList(json.RawMessage(raw), ", "); got != want {
			t.Fatalf("%s read as %q", raw, got)
		}
	}
}
