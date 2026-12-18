// SPDX-License-Identifier: BUSL-1.1
package store

import "testing"

// A policy names the languages its code analysis covers only when it
// analyzes code, and only languages an agent can analyze, once each.
func TestVulnerabilityPolicyCodeLanguages(t *testing.T) {
	base := VulnerabilityPolicy{Feed: "osv", MaxCVSS: 9.9, ScannerActors: []string{"scan-bot"}, AnalyzeCode: true, DenyCodeSeverity: "high"}
	for name, languages := range map[string][]string{"default": nil, "python": {"python"}, "javascript": {"javascript"}, "both": {"python", "javascript"}, "all": {"python", "javascript", "jvm", "go"}} {
		p := base
		p.CodeLanguages = languages
		if !p.valid() {
			t.Fatal("refused", name)
		}
	}
	for name, change := range map[string]func(*VulnerabilityPolicy){
		"without analysis": func(p *VulnerabilityPolicy) {
			p.AnalyzeCode, p.DenyCodeSeverity, p.CodeLanguages = false, "", []string{"python"}
		},
		"unknown":    func(p *VulnerabilityPolicy) { p.CodeLanguages = []string{"ruby"} },
		"duplicate":  func(p *VulnerabilityPolicy) { p.CodeLanguages = []string{"python", "python"} },
		"empty name": func(p *VulnerabilityPolicy) { p.CodeLanguages = []string{""} },
		"too many": func(p *VulnerabilityPolicy) {
			p.CodeLanguages = []string{"python", "javascript", "jvm", "go", "python"}
		},
	} {
		p := base
		change(&p)
		if p.valid() {
			t.Fatal("accepted", name)
		}
	}
}
