// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"io"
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
