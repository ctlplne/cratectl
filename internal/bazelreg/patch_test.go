// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"errors"
	"strings"
	"testing"
)

func TestInspectPatchAcceptsUnifiedDiffsThatLeaveMODULEBazelAlone(t *testing.T) {
	good := "diff --git a/greeting.txt b/greeting.txt\nindex 1..2 100644\n--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1,2 @@\n-Hello\n+Hello, patched\n+-- a removed SQL comment looks like a header here\n" +
		"--- a/BUILD.bazel\t2026-12-20 00:00:00\n+++ b/BUILD.bazel\t2026-12-20 00:00:00\n@@ -1,2 +1,2 @@\n exports_files([\"greeting.txt\"])\n--- old line\n+++ new line\n\\ No newline at end of file\n"
	if err := InspectPatch([]byte(good)); err != nil {
		t.Fatal("a unified diff", err)
	}
	if err := InspectPatch([]byte("--- greeting.txt\n+++ greeting.txt\n@@ -0,0 +1 @@\n+new file\n")); err != nil {
		t.Fatal("a diff adding a line to an empty file", err)
	}
	// git format-patch output: a message, a diffstat, the diff and a signature.
	formatted := "From 1 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] Greet louder\n\n- shout\n---\n greeting.txt | 2 +-\n\n" +
		"diff --git a/greeting.txt b/greeting.txt\n--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-Hello\n+HELLO\n-- \n2.47.0\n"
	if err := InspectPatch([]byte(formatted)); err != nil {
		t.Fatal("git format-patch output", err)
	}
	// A MODULE.bazel header after other text is still a header.
	if err := InspectPatch([]byte(formatted + "--- a/MODULE.bazel\n+++ b/MODULE.bazel\n@@ -1 +1 @@\n-a\n+b\n")); !errors.Is(err, ErrPatch) {
		t.Fatal("a MODULE.bazel file after a signature", err)
	}
	for name, body := range map[string]string{
		"empty":             "",
		"not a diff":        "Hello\n",
		"no hunk":           "--- a/x\n+++ b/x\n",
		"hunk without file": "@@ -1 +1 @@\n-a\n+b\n",
		"short hunk":        "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-a\n+b\n",
		"stray line":        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n*b\n",
		"MODULE.bazel":      "--- a/MODULE.bazel\n+++ b/MODULE.bazel\n@@ -1 +1 @@\n-module()\n+module(name = \"x\")\n",
		"nested MODULE":     "--- a/sub/MODULE.bazel\n+++ b/sub/MODULE.bazel\n@@ -1 +1 @@\n-a\n+b\n",
		"NUL byte":          "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\x00\n+b\n",
		"not UTF-8":         "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-\xff\n+b\n",
		"oversized":         "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+" + strings.Repeat("b", MaxPatchBytes) + "\n",
		"empty hunk":        "--- a/x\n+++ b/x\n@@ -0,0 +0,0 @@\n",
		"unnamed file":      "--- \n+++ \n@@ -1 +1 @@\n-a\n+b\n",
	} {
		if err := InspectPatch([]byte(body)); !errors.Is(err, ErrPatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPatchPaths(t *testing.T) {
	c := Coordinate{Name: "greet", Version: "1.0.0"}
	p := PatchPath(c, "fix.patch")
	if got, name, ok := ParsePatchPath(p); !ok || got != c || name != "fix.patch" || p != "modules/greet/1.0.0/patches/fix.patch" {
		t.Fatal(p, got, name, ok)
	}
	for _, bad := range []string{"modules/greet/1.0.0/patches/..", "modules/greet/1.0.0/patches/a/b", "modules/Greet!/1.0.0/patches/x", "modules/greet/1.0.0/overlay/x", "archives/greet/1.0.0/patches/x"} {
		if _, _, ok := ParsePatchPath(bad); ok {
			t.Fatal("parsed", bad)
		}
	}
}
