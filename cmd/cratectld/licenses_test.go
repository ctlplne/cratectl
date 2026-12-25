// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

// The program prints its own license first. Every module that is linked into it
// is named in the notices that follow, and so are the runtime and the libraries
// of the console.
func TestLicensesNameEveryLinkedModule(t *testing.T) {
	var out bytes.Buffer
	if err := writeLicenses(&out); err != nil {
		t.Fatal(err)
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || len(info.Deps) < 10 {
		t.Fatal("the test program does not list its modules")
	}
	text := out.String()
	if !strings.HasPrefix(text, "SCOPE OF THIS LICENSE\n") || !strings.Contains(text, "\nBusiness Source License 1.1\n\nParameters\n\nLicensor:             certctl LLC\n") || !strings.Contains(text, "\nMozilla Public License Version 2.0\n") {
		t.Error("the program does not print its own license")
	}
	for _, module := range info.Deps {
		if !strings.Contains(text, "\n  "+module.Path+" "+module.Version+"\n") {
			t.Error("no notice for", module.Path, module.Version)
		}
	}
	for _, want := range []string{"Go standard library and runtime", "Unicode data tables", "--- react ", "Permission is hereby granted"} {
		if !strings.Contains(text, want) {
			t.Error("the notices lack", want)
		}
	}
}
