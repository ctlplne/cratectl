// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"strings"
	"testing"
	"time"
)

func TestGalleryQueryByNameAndUpdateID(t *testing.T) {
	item := func(id, version string, day int, preview bool) Entry {
		publisher, name, _ := strings.Cut(id, ".")
		return Entry{Extension: Extension{Coordinate: Coordinate{id, version}, Publisher: publisher, Name: name, Engine: "^1.80.0", PreRelease: preview, Tags: []string{"Editor"}, Categories: []string{"Snippets"}}, Created: time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC)}
	}
	entries := []Entry{item("team.pack", "1.9.0", 2, false), item("team.base", "1.0.0", 1, false), item("team.pack", "1.10.0", 4, false), item("team.pack", "1.11.0", 5, true)}
	read := func(body string, total int, want ...string) {
		t.Helper()
		q, err := ParseQuery([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		got, count, err := q.Select(t.Context(), entries)
		if err != nil || len(got) != 1 || count != total || len(got[0].Versions) != len(want) {
			t.Fatal(count, len(got), err)
		}
		for i, v := range got[0].Versions {
			if v.ID+"@"+v.Version != want[i] {
				t.Fatal(i, v.ID, v.Version)
			}
		}
	}
	read(`{"filters":[{"criteria":[{"filterType":8,"value":"Microsoft.VisualStudio.Code"},{"filterType":7,"value":"TEAM.pack"},{"filterType":12,"value":"4096"}],"pageNumber":1,"pageSize":50}],"assetTypes":[],"flags":65536}`, 1, "team.pack@1.11.0", "team.pack@1.10.0")
	id := GalleryID("extension", "Team.Pack")
	read(`{"filters":[{"criteria":[{"filterType":4,"value":"`+id+`"}]}],"flags":1}`, 1, "team.pack@1.11.0", "team.pack@1.10.0", "team.pack@1.9.0")
	read(`{"filters":[{"criteria":[{"filterType":10,"value":"team."},{"filterType":5,"value":"snippets"},{"filterType":1,"value":"editor"}],"pageNumber":2,"pageSize":1,"sortBy":1}],"flags":512}`, 2, "team.base@1.0.0")
	read(`{"filters":[{"criteria":[{"filterType":10,"value":"PACK"}]}],"flags":512}`, 1, "team.pack@1.11.0")
}

func TestRejectUnsupportedGalleryFilters(t *testing.T) {
	for _, bad := range []string{`{}`, `{"filters":[{},{}]}`, `{"filters":[{"pageSize":201}]}`, `{"filters":[{"pageNumber":-1}]}`, `{"filters":[{"criteria":[{"filterType":7,"value":"."}]}]}`, `{"filters":[{"criteria":[{"filterType":8,"value":"other"}]}]}`, `{"filters":[{"criteria":[{"filterType":99}]}]}`, `{"filters":[{"sortBy":1,"sortBy":3}]}`, `{"filters":[{}],"typo":true}`, strings.Repeat(" ", MaxQueryBytes) + `{"filters":[{}]}`} {
		if _, err := ParseQuery([]byte(bad)); err == nil {
			t.Fatal("invalid query admitted")
		}
	}
}
