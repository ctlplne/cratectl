// SPDX-License-Identifier: BUSL-1.1
package api

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestMethodsFollowTheDescription(t *testing.T) {
	for path, want := range map[string][]string{
		"/api/v1/repositories":                       {"GET", "POST"},
		"/api/v1/repositories/files/labels":          {"GET", "PUT"},
		"/api/v1/releases/tool/1.0.0/promote":        {"POST"},
		"/api/v1/releases/tool/1.0.0%2F../promote":   {"POST"},
		"/api/v1/releases/tool//promote":             {},
		"/api/v1/releases/tool/1.0.0/promote/":       {},
		"/api/v1/releases/tool/1.0.0/promote/please": {},
		"/api/v1/nothing":                            {},
		"/":                                          {},
	} {
		if got := Methods(path); !slices.Equal(got, want) {
			t.Error(path, got, want)
		}
	}
}

// Generated clients name their functions after the operations.
func TestEveryOperationHasANameOfItsOwn(t *testing.T) {
	var document struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(Document, &document); err != nil {
		t.Fatal(err)
	}
	seen, name := map[string]string{}, regexp.MustCompile(`^[a-z][A-Za-z0-9]{2,63}$`)
	for path, item := range document.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue
			}
			var operation struct {
				ID          string               `yaml:"operationId"`
				Summary     string               `yaml:"summary"`
				Description string               `yaml:"description"`
				Responses   map[string]yaml.Node `yaml:"responses"`
			}
			if err := node.Decode(&operation); err != nil {
				t.Fatal(method, path, err)
			}
			at := strings.ToUpper(method) + " " + path
			if !name.MatchString(operation.ID) || seen[operation.ID] != "" || operation.Summary+operation.Description == "" || len(operation.Responses) == 0 {
				t.Errorf("%s: name %q, also of %q, %d responses", at, operation.ID, seen[operation.ID], len(operation.Responses))
			}
			seen[operation.ID] = at
		}
	}
	if len(seen) < 211 {
		t.Error("only", len(seen), "operations")
	}
}

func BenchmarkMethods(b *testing.B) {
	for b.Loop() {
		Methods("/api/v1/repositories/files/artifacts/lifecycle")
	}
}
