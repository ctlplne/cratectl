// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"maps"
	"testing"
)

func TestExpressionSelectorsReadMavenCoordinates(t *testing.T) {
	for p, want := range map[string]map[string]string{
		"com/acme/app/1.0/app-1.0.jar":                            {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app", "coordinate.version": "1.0"},
		"com/acme/app/1.0/app-1.0.pom.sha1":                       {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app", "coordinate.version": "1.0"},
		"com/acme/app/1.1-SNAPSHOT/app-1.1-20261218.101500-3.jar": {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app", "coordinate.version": "1.1-SNAPSHOT"},
		"com/acme/app/1.1-SNAPSHOT/maven-metadata.xml":            {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app", "coordinate.version": "1.1-SNAPSHOT"},
		"com/acme/app/maven-metadata.xml":                         {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app"},
		"com/acme/app/maven-metadata.xml.sha256":                  {"coordinate.groupId": "com.acme", "coordinate.artifactId": "app"},
		"readme.txt":                                              {},
		"com/acme/app/1.0/notes.txt":                              {},
	} {
		got := contentAttributes("maven", p)
		if got["format"] != "maven" || got["path"] != "/"+p {
			t.Fatal(p, got)
		}
		delete(got, "format")
		delete(got, "path")
		if !maps.Equal(got, want) {
			t.Fatal(p, got, want)
		}
	}
	if got := contentAttributes("generic", "com/acme/app/1.0/app-1.0.jar"); len(got) != 2 {
		t.Fatal("generic content has only its format and path", got)
	}
	if !selectorMatches("maven", `csel:format == "maven" and coordinate.groupId == "com.acme"`, "com/acme/app/1.0/app-1.0.jar") ||
		selectorMatches("maven", `csel:format == "maven" and coordinate.groupId == "com.acme"`, "com/acmeish/app/1.0/app-1.0.jar") ||
		selectorMatches("maven", `csel:coordinate.groupId != "com.other"`, "readme.txt") {
		t.Fatal("expression selectors")
	}
	if ValidSelector(`csel:coordinate.packageScope == "acme"`) || !ValidSelector(`csel:path =^ "/com/acme/"`) || !ValidSelector("com/acme/") {
		t.Fatal("selector validation")
	}
}
