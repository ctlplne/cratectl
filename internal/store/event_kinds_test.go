// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every kind that the source journals is listed, so an endpoint can receive it
// and a misspelled one is refused.
func TestEventKindsNameEveryJournaledChange(t *testing.T) {
	if !slices.IsSorted(EventKinds) || len(slices.Compact(slices.Clone(EventKinds))) != len(EventKinds) {
		t.Error("the list is not sorted, or names a kind twice")
	}
	calls := regexp.MustCompile(`(?:Mutate|mutateIntent|mutateIntentChecked|MutateRepository|appendEvent|appendEventIntent|jobAudit)\w*\(`)
	// Some kinds are chosen before the call.
	chosen := regexp.MustCompile(`(?:\bkind|\bevent)(?: :?=|:) "([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+)"`)
	kind := regexp.MustCompile(`"([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.?)"( ?\+)?`)
	found := map[string]string{}
	for _, directory := range []string{".", "../server"} {
		files, err := filepath.Glob(filepath.Join(directory, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal(directory, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			source := string(raw)
			for _, at := range calls.FindAllStringIndex(source, -1) {
				arguments := source[at[1]:min(len(source), at[1]+260)]
				for _, end := range []string{"func(", "map[", "\n"} {
					arguments, _, _ = strings.Cut(arguments, end)
				}
				for _, m := range kind.FindAllStringSubmatch(arguments, -1) {
					if strings.Contains(m[1], ".") {
						found[m[1]] = file
						break
					}
				}
			}
			for _, m := range chosen.FindAllStringSubmatch(source, -1) {
				found[m[1]] = file
			}
		}
	}
	if len(found) < 150 {
		t.Fatal("only", len(found), "kinds found in the source")
	}
	for name, file := range found {
		if !strings.HasPrefix(name, "job.") && !strings.HasPrefix(name, "notification.") && !slices.ContainsFunc(EventKinds, func(k string) bool {
			return k == name || strings.HasSuffix(k, ".") && strings.HasPrefix(name, k) || strings.HasSuffix(name, ".") && strings.HasPrefix(k, name)
		}) {
			t.Errorf("%s in %s is not listed", name, file)
		}
	}
}
