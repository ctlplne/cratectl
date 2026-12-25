// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every table of a tenant is either in an export or left out for a reason that
// people can read. A new table has to be put on one side.
func TestAnExportNamesEveryTable(t *testing.T) {
	kinds := tenantExportKinds()
	if len(kinds)+len(tenantExportLeftOut) != len(schemaTablesV23) || !slices.IsSorted(kinds) {
		t.Fatal(len(kinds), "kinds and", len(tenantExportLeftOut), "left out of", len(schemaTablesV23), "tables")
	}
	for table, reason := range tenantExportLeftOut {
		if !slices.Contains(schemaTablesV23, table) || slices.Contains(kinds, table) || strings.TrimSpace(reason) == "" {
			t.Error(table, reason)
		}
	}
	// The guide names every kind, some of them with a star.
	guide, err := os.ReadFile("../../docs/operator/export.md")
	if err != nil {
		t.Fatal(err)
	}
	named := []string{}
	for _, name := range regexp.MustCompile("`([a-z_]+[*]?)`[,| ]").FindAllStringSubmatch(string(guide), -1) {
		named = append(named, name[1])
	}
	for _, kind := range kinds {
		if !slices.ContainsFunc(named, func(name string) bool {
			prefix, many := strings.CutSuffix(name, "*")
			return name == kind || many && strings.HasPrefix(kind, prefix)
		}) {
			t.Error("docs/operator/export.md does not name", kind)
		}
	}
	for _, needed := range []string{"repositories", "artifacts", "artifact_properties", "repository_grants", "repository_path_grants", "content_decisions", "retention_policies", "artifact_hold_cases", "releases", "release_approvals",
		"release_bundle_signatures", "builds", "build_artifacts", "artifact_sboms", "artifact_scans", "artifact_vex", "vulnerability_waivers", "intelligence_feeds", "scim_resources", "tags", "npm_tags"} {
		if !slices.Contains(kinds, needed) {
			t.Error("an export lacks", needed)
		}
	}
}
