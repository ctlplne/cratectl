// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// osv-scanner groups become findings with aliases, scores and bare purls;
// unscored groups keep a negative score.
func TestParseOSVOutput(t *testing.T) {
	raw := `{"results":[{"packages":[{"package":{"name":"lodash","version":"4.17.20","ecosystem":"npm","purl":"pkg:npm/lodash@4.17.20?source=x"},
 "vulnerabilities":[{"id":"OSV-1","summary":"bad"}],"groups":[{"ids":["OSV-1"],"aliases":["OSV-1","CVE-1"],"max_severity":"9.8"},{"ids":["OSV-2"],"aliases":[],"max_severity":""}]}]}]}`
	findings, err := parseOSVOutput([]byte(raw))
	if err != nil || len(findings) != 2 || findings[0].CVSS != 9.8 || findings[0].PURL != "pkg:npm/lodash@4.17.20" || len(findings[0].Aliases) != 1 || findings[0].Aliases[0] != "CVE-1" || findings[0].Summary != "bad" || findings[1].CVSS != -1 {
		t.Fatal(findings, err)
	}
	if _, err := parseOSVOutput([]byte(`not json`)); err == nil {
		t.Fatal("accepted malformed output")
	}
}

// The agent refuses incomplete configuration and unpinned scanners.
func TestScanAgentRequiresPinnedScanner(t *testing.T) {
	for _, args := range [][]string{{}, {"--config", "c.json", "--repository", "apps", "--osv-scanner", "relative/osv"}, {"--config", "c.json", "--repository", "Bad Name", "--osv-scanner", "/bin/ls"}} {
		if err := runScanAgent(args, io.Discard); err == nil {
			t.Fatal("accepted", args)
		}
	}
	if err := runScanAgent([]string{"--config", "c.json", "--repository", "apps", "--osv-scanner", "/bin/ls", "--osv-scanner-sha256", "00"}, io.Discard); err == nil {
		t.Fatal("ran an unpinned scanner")
	}
}

// The Go standard library's version is scanned as its purl states it, in
// CycloneDX (nested components too) and SPDX; other components, other
// versions and unreadable documents are left alone.
func TestNormalizeGoStdlibVersions(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","components":[{"name":"stdlib","version":"go1.27.5","purl":"pkg:golang/stdlib@1.27.5"},` +
		`{"name":"golang.org/x/text","version":"v0.3.7","purl":"pkg:golang/golang.org/x/text@v0.3.7"},` +
		`{"name":"app","components":[{"name":"stdlib","version":"go1.26.1","purl":"pkg:golang/stdlib@1.26.1?type=module"}]},` +
		`{"name":"stdlib","version":"go1.25.0","purl":"pkg:golang/stdlib@1.24.0"}]}`
	var got struct {
		Components []struct {
			Name, Version string
			Components    []struct{ Version string }
		}
	}
	if err := json.Unmarshal(normalizeGoStdlib([]byte(cdx)), &got); err != nil {
		t.Fatal(err)
	}
	if got.Components[0].Version != "1.27.5" || got.Components[1].Version != "v0.3.7" || got.Components[2].Components[0].Version != "1.26.1" || got.Components[3].Version != "go1.25.0" {
		t.Fatalf("CycloneDX %+v", got.Components)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"name":"stdlib","versionInfo":"go1.27.5","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.27.5"}]}]}`
	if !strings.Contains(string(normalizeGoStdlib([]byte(spdx))), `"versionInfo":"1.27.5"`) {
		t.Fatal("SPDX", string(normalizeGoStdlib([]byte(spdx))))
	}
	for _, unchanged := range []string{`{"components":[{"name":"x","version":"1.0","purl":"pkg:npm/x@1.0"}]}`, `not json`} {
		if string(normalizeGoStdlib([]byte(unchanged))) != unchanged {
			t.Fatal("changed", unchanged)
		}
	}
}
