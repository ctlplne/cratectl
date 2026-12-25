// SPDX-License-Identifier: BUSL-1.1

// Package api carries the description of the management API. The server only
// serves operations that it describes, so the description is complete.
package api

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// Document is the OpenAPI description of this version's management API.
//
//go:embed openapi.yaml
var Document []byte

type path struct {
	segments []string
	methods  []string
}

var paths = sync.OnceValue(func() []path {
	var document struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(Document, &document); err != nil {
		panic("the embedded API description: " + err.Error())
	}
	out := make([]path, 0, len(document.Paths))
	for template, item := range document.Paths {
		p := path{segments: strings.Split(template, "/")}
		for method := range item {
			if method != "parameters" {
				p.methods = append(p.methods, strings.ToUpper(method))
			}
		}
		out = append(out, p)
	}
	return out
})

// Methods lists the methods that the description gives an escaped request
// path, in order. It is empty for a path that it does not describe.
func Methods(escaped string) []string {
	segments, out := strings.Split(escaped, "/"), []string{}
	for _, p := range paths() {
		if p.matches(segments) {
			out = append(out, p.methods...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (p path) matches(segments []string) bool {
	if len(segments) != len(p.segments) {
		return false
	}
	for n, segment := range p.segments {
		if strings.HasPrefix(segment, "{") {
			if segments[n] == "" {
				return false
			}
		} else if segments[n] != segment {
			return false
		}
	}
	return true
}
