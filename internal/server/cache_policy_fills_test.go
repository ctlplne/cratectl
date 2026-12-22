// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// staleWindowDiscard matches a cachePolicy call whose stale window result is
// discarded while its freshness is kept.
var staleWindowDiscard = regexp.MustCompile(`(\w|\.)+, _, (\w+ )?:?= cachePolicy\(([^,]+), (\w+),`)

// TestProxyFillsKeepTheStaleWindow keeps every successful proxy fill from
// dropping the stale window cachePolicy returns: a fill that records none
// never serves the copy stale, whatever stale window the operator set.
// Negative results have no stale window. Composer, CRAN, Conda and VSIX
// catalogs are never served stale (needsFreshCatalog); vsix_proxy.go fetches
// only the catalog, and editor_proxy.go keeps the window of its archives.
// Hex registry records are admitted by their signature and fetched by a fill
// that sets its own window. Their fills are exempt.
func TestProxyFillsKeepTheStaleWindow(t *testing.T) {
	exempt := map[string]bool{"composer_proxy.go": true, "conda_proxy.go": true, "cran_proxy.go": true, "hex_proxy.go": true, "vsix_proxy.go": true}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("source files", err)
	}
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || exempt[file] {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(data), "\n")
		for n, line := range lines {
			if strings.Contains(line, "cachePolicy(") {
				checked++
			}
			match := staleWindowDiscard.FindStringSubmatch(line)
			if match == nil || strings.HasPrefix(match[0], "_, ") {
				// A call that discards freshness too only checks the policy.
				continue
			}
			status := line[strings.Index(line, "cachePolicy("):]
			negative := strings.Contains(status, "http.StatusNotFound") || strings.Contains(status, ", 404)") ||
				match[4] == "negative" || match[4] == "negativeRepo" ||
				n > 0 && strings.Contains(lines[n-1], "FreshSeconds = repo.Settings.Cache.NegativeSeconds")
			if !negative {
				t.Errorf("%s:%d drops the stale window of a successful fill: %s", file, n+1, strings.TrimSpace(line))
			}
		}
	}
	if checked < 40 {
		t.Fatal("too few cachePolicy calls found; the check no longer sees the fills", checked)
	}
}
