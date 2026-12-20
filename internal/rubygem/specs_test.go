// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestVersionsSpecsAppliesYanksWithholdingAndKinds(t *testing.T) {
	index := "created_at: 2026-12-20T00:00:00Z\n---\n" +
		"words 1.0.0,1.1.0,2.0.0.pre1 0123456789abcdef0123456789abcdef\n" +
		"nokogiri 1.0.0,1.0.0-x86_64-linux,1.2.0-x86_64-linux 0123456789abcdef0123456789abcdef\n" +
		"bad-version not!a!version,1.0.0-RUBY 0123456789abcdef0123456789abcdef\n" +
		"words -1.0.0,1.2.0 0123456789abcdef0123456789abcdef\n" +
		"alpha 0.1.0 0123456789abcdef0123456789abcdef\n"
	withheld := map[string]map[string]bool{"nokogiri": {"1.2.0-x86_64-linux": true}}
	got := func(kind string) []NameTuple {
		t.Helper()
		tuples, err := VersionsSpecs(strings.NewReader(index), kind, withheld)
		if err != nil {
			t.Fatal(kind, err)
		}
		return tuples
	}
	if specs := got("specs"); !reflect.DeepEqual(specs, []NameTuple{{"alpha", "0.1.0", ""}, {"nokogiri", "1.0.0", ""}, {"nokogiri", "1.0.0", "x86_64-linux"},
		{"words", "1.1.0", ""}, {"words", "1.2.0", ""}}) {
		t.Fatal("specs", specs)
	}
	if prerelease := got("prerelease_specs"); !reflect.DeepEqual(prerelease, []NameTuple{{"words", "2.0.0.pre1", ""}}) {
		t.Fatal("prerelease_specs", prerelease)
	}
	if latest := got("latest_specs"); !reflect.DeepEqual(latest, []NameTuple{{"alpha", "0.1.0", ""}, {"nokogiri", "1.0.0", ""}, {"nokogiri", "1.0.0", "x86_64-linux"},
		{"words", "1.2.0", ""}}) {
		t.Fatal("latest_specs", latest)
	}
	if _, err := VersionsSpecs(strings.NewReader(index), "full_specs", nil); !errors.Is(err, ErrPackage) {
		t.Fatal("an unknown kind was accepted", err)
	}
	if _, err := VersionsSpecs(strings.NewReader("words 1.0.0 0123456789abcdef0123456789abcdef\n"), "specs", nil); !errors.Is(err, ErrPackage) {
		t.Fatal("an index without its header was accepted", err)
	}
}

func TestVersionsSpecsBoundsItsReleases(t *testing.T) {
	defer func(budget int) { specsReleaseBudget = budget }(specsReleaseBudget)
	specsReleaseBudget = 4
	index := "---\nwords 1.0.0,1.1.0 0123456789abcdef0123456789abcdef\nother 1.0.0,1.1.0 0123456789abcdef0123456789abcdef\n"
	if tuples, err := VersionsSpecs(strings.NewReader(index), "specs", nil); err != nil || len(tuples) != 4 {
		t.Fatal("an index within the budget", tuples, err)
	}
	if _, err := VersionsSpecs(strings.NewReader(index+"third 1.0.0 0123456789abcdef0123456789abcdef\n"), "specs", nil); !errors.Is(err, ErrSpecsBudget) {
		t.Fatal("an index beyond the release budget was accepted", err)
	}
	// A yank frees its release's place in the budget.
	if tuples, err := VersionsSpecs(strings.NewReader(index+"words -1.0.0 0123456789abcdef0123456789abcdef\nthird 1.0.0 0123456789abcdef0123456789abcdef\n"), "specs", nil); err != nil || len(tuples) != 4 {
		t.Fatal("an index whose yank kept it within the budget", tuples, err)
	}
}
