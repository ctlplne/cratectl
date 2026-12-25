// SPDX-License-Identifier: BUSL-1.1
package management

import (
	"encoding/json"
	"strings"
	"testing"
)

func value(t *testing.T, text string) any {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var v any
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(text, err)
	}
	return v
}

// A manifest is refused as a whole when it names something that does not exist,
// names something twice, or asks for what the API cannot do.
func TestAManifestSaysOnlyWhatCanBeDone(t *testing.T) {
	const head = `{"version":2,"tenant":"team"`
	repository := func(part string) string {
		return head + `,"repositories":{"apps":{"format":"npm",` + part + `}}}`
	}
	m, err := ParseManifest([]byte(head + `,"repositories":{"apps":{"format":"npm","grants":[{"team":"Data Platform","read":true},{"actor":"ci","read":true,"write":true}],"owners":{"teams":["Leads"],"actors":["b","a"]},"selectors":{"x":[]}}},"templates":{"old":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m.Repositories["apps"])
	if string(raw) != `{"access":"tenant","format":"npm","grants":[{"actor":"ci","read":true,"write":true},{"read":true,"team":"data platform","write":false}],"mode":"hosted","owners":{"actors":["a","b"],"teams":["leads"]},"selectors":{}}` {
		t.Fatal(string(raw))
	}
	for what, text := range map[string]string{
		"nothing": "", "a list": "[]", "null": "null", "no version": `{"tenant":"team"}`, "version 1": `{"version":1,"tenant":"team"}`, "no tenant": `{"version":2}`, "more after it": head + `} {}`,
		"an unknown field": head + `,"repository":{}}`, "a name twice": head + `,"tenant":"other"}`, "a repository twice": head + `,"repositories":{"a":{"format":"npm"},"a":{"format":"oci"}}}`,
		"a label twice": repository(`"labels":{"a":"1","a":"2"}`), "a bad name": head + `,"repositories":{"A B":{"format":"npm"}}}`, "no format": head + `,"repositories":{"a":{}}}`,
		"removal of a repository": head + `,"repositories":{"a":null}}`, "an unknown part": repository(`"label":{}`), "a number as a label": repository(`"labels":{"a":1}`), "a policy inside the settings": repository(`"settings":{"quota":{}}`),
		"two grants for one team": repository(`"grants":[{"team":"X","read":true},{"team":"x","read":true}]`), "a grant without read": repository(`"grants":[{"actor":"a","write":true}]`), "a grant for nobody": repository(`"grants":[{"read":true}]`),
		"an owner twice": repository(`"owners":{"actors":["a","a"]}`), "a selector without a path": repository(`"selectors":{"a":[{"write":true}]}`), "removal of a retention policy": repository(`"retention_policies":{"old":null}`),
		"an unknown field of a stage": head + `,"release_stages":{"live":{"place":1}}}`, "removal of a stage": head + `,"release_stages":{"live":null}}`, "removal of the directory": head + `,"directory":null}`, "a review that is a word": repository(`"require_review":"yes"`),
	} {
		if _, err := ParseManifest([]byte(text)); err == nil {
			t.Error("accepted", what)
		}
	}
}

// What the API leaves out because it is not set is no difference. Everything else
// is, also in large numbers.
func TestAMissingFieldIsAnEmptyOne(t *testing.T) {
	for _, pair := range [][2]string{
		{`null`, `{}`}, {`{"a":0,"b":"","c":[],"d":{"e":false}}`, `{}`}, {`{"a":1}`, `{"a":1,"b":null}`}, {`7`, `7.0`}, {`[1,{"a":"x"}]`, `[1,{"a":"x","b":false}]`}, {`1152921504606846976`, `1152921504606846976`},
	} {
		if !same(value(t, pair[0]), value(t, pair[1])) || !same(value(t, pair[1]), value(t, pair[0])) {
			t.Error("different:", pair)
		}
	}
	for _, pair := range [][2]string{
		{`null`, `{"a":1}`}, {`{"a":1}`, `{"a":2}`}, {`{"a":1}`, `{"a":1,"b":true}`}, {`[1,2]`, `[2,1]`}, {`[1]`, `[1,2]`}, {`"1"`, `1`}, {`true`, `"true"`}, {`{"a":[]}`, `{"a":["x"]}`}, {`1152921504606846976`, `1152921504606846977`}, {`{"a":1}`, `[1]`},
	} {
		if same(value(t, pair[0]), value(t, pair[1])) || same(value(t, pair[1]), value(t, pair[0])) {
			t.Error("the same:", pair)
		}
	}
}

func FuzzManifest(f *testing.F) {
	f.Add([]byte(`{"version":2,"tenant":"team","repositories":{"apps":{"format":"npm","mode":"group","settings":{"members":["a"]},"grants":[{"actor":"ci","read":true}],"selectors":{"x":[{"selector":"a/","write":true}]},"owners":{"actors":["a"]},"quota":{"max_bytes":1},"retention_policies":{"old":{"keep_last":3}},"purge_schedule":{"enabled":true}}},"templates":{"t":{"definition":{"format":"oci"}}},"queues":{"events":{"capacity":1}},"oidc":{"enabled":false}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := ParseManifest(raw)
		if err != nil {
			return
		}
		for name, repository := range m.Repositories {
			if !ValidRepositoryName(name) || !same(repository, repository) {
				t.Fatal(name, repository)
			}
			for _, part := range repositoryParts {
				if after, ok := repository[part.name]; ok {
					again, err := part.normal(after)
					if err != nil || !same(again, after) {
						t.Fatal(part.name, after, again, err)
					}
				}
			}
		}
	})
}
