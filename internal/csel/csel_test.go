// SPDX-License-Identifier: BUSL-1.1
package csel

import (
	"errors"
	"strings"
	"testing"
)

var attributes = map[string]bool{"format": true, "path": true, "coordinate.groupId": true, "coordinate.artifactId": true, "coordinate.version": true}

func TestExpressionsMatchContentAttributes(t *testing.T) {
	app := map[string]string{"format": "maven", "path": "/com/acme/app/1.0/app-1.0.jar", "coordinate.groupId": "com.acme", "coordinate.artifactId": "app", "coordinate.version": "1.0"}
	readme := map[string]string{"format": "maven", "path": "/readme.txt"}
	for expr, want := range map[string][2]bool{
		`format == "maven" and coordinate.groupId == "com.acme"`:                                   {true, false},
		`format == "maven" && coordinate.groupId =^ "com."`:                                        {true, false},
		`coordinate.groupId != "com.other"`:                                                        {true, false}, // absent attributes never match
		`path =^ "/com/acme/" or path == "/readme.txt"`:                                            {true, true},
		`path =~ "/com/[a-z]+/app/.*\\.jar"`:                                                       {true, false},
		`path =~ "/com/acme"`:                                                                      {false, false}, // the whole value must match
		`(coordinate.artifactId == 'app' || coordinate.artifactId == 'lib') and format == "maven"`: {true, false},
		`format == "npm"`: {false, false},
	} {
		e, err := Parse(expr, attributes)
		if err != nil {
			t.Fatal(expr, err)
		}
		if got := [2]bool{e.Match(app), e.Match(readme)}; got != want {
			t.Fatal(expr, got, want)
		}
	}
	for name, expr := range map[string]string{
		"empty":               ``,
		"unknown attribute":   `coordinate.packageScope == "acme"`,
		"bare word":           `format`,
		"unquoted value":      `format == maven`,
		"unbalanced":          `(format == "maven"`,
		"trailing operator":   `format == "maven" and`,
		"bad regex":           `path =~ "("`,
		"unterminated string": `format == "maven`,
		"bad escape":          `format == "ma\ven"`,
		"too deep":            strings.Repeat("(", MaxDepth+1) + `format == "maven"` + strings.Repeat(")", MaxDepth+1),
		"too many":            strings.TrimSuffix(strings.Repeat(`format == "maven" or `, MaxComparisons+1), " or "),
		"too long":            `path == "` + strings.Repeat("a", MaxLength) + `"`,
		"single equals":       `format = "maven"`,
	} {
		if _, err := Parse(expr, attributes); !errors.Is(err, ErrExpression) {
			t.Fatal("parsed an expression with", name, err)
		}
	}
}
