// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"regexp"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

func TestScoreVulnerabilitiesCountsEachOutcome(t *testing.T) {
	cases := []corpusCase{
		{ID: "tp", Advisory: "GHSA-a", Ecosystem: "PyPI", Package: "Foo_Bar", Version: "1.0", Expect: "present"},
		{ID: "fn", Advisory: "GHSA-b", Aliases: []string{"CVE-2"}, Ecosystem: "npm", Package: "b", Version: "1.0", Expect: "present"},
		{ID: "fp", Advisory: "GHSA-c", Ecosystem: "Go", Package: "example.com/c", Version: "v2.0.0", Expect: "absent"},
		{ID: "tn", Advisory: "GHSA-d", Ecosystem: "npm", Package: "d", Version: "2.0", Expect: "absent"},
	}
	findings := []store.Finding{
		{ID: "PYSEC-1", Aliases: []string{"GHSA-a"}, Package: "foo-bar", Version: "1.0"},
		{ID: "GHSA-b", Package: "b", Version: "2.0"},
		{ID: "GO-2025-1", Aliases: []string{"GHSA-c"}, Package: "example.com/c", Version: "2.0.0"},
		{ID: "GHSA-other", Package: "d", Version: "2.0"},
	}
	tally, outcomes := scoreVulnerabilities(cases, findings)
	tally.rates()
	if tally.TruePositive != 1 || tally.FalseNegative != 1 || tally.FalsePositive != 1 || tally.TrueNegative != 1 || tally.Precision != 0.5 || tally.Recall != 0.5 {
		t.Fatalf("%+v", tally)
	}
	if len(outcomes) != 2 || outcomes[0].ID != "fn" || outcomes[1].ID != "fp" {
		t.Fatalf("%+v", outcomes)
	}
}

func TestExpandTemplateGeneratesEachField(t *testing.T) {
	got := expandTemplate("ghp_{{base62:36}} {{dash:5}}X{{dash:5}} {{upper32:4}} {{nothing:3}}")
	if !regexp.MustCompile(`^ghp_[A-Za-z0-9]{36} -----X----- [A-Z2-7]{4} \{\{nothing:3\}\}$`).MatchString(got) {
		t.Fatal(got)
	}
	if expandTemplate("{{hex:8}}") == expandTemplate("{{hex:8}}") && expandTemplate("{{hex:8}}") == expandTemplate("{{hex:8}}") {
		t.Fatal("templates are not random")
	}
}
