// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractPythonKeepsOnlySafeSources(t *testing.T) {
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tw := tar.NewWriter(gz)
	add := func(h *tar.Header, body string) {
		h.Size = int64(len(body))
		tw.WriteHeader(h)
		tw.Write([]byte(body))
	}
	add(&tar.Header{Name: "pkg-1.0/pkg/tool.py", Typeflag: tar.TypeReg, Mode: 0644}, "import os\n")
	add(&tar.Header{Name: "pkg-1.0/README.md", Typeflag: tar.TypeReg, Mode: 0644}, "readme")
	add(&tar.Header{Name: "../escape.py", Typeflag: tar.TypeReg, Mode: 0644}, "x = 1\n")
	add(&tar.Header{Name: "/abs.py", Typeflag: tar.TypeReg, Mode: 0644}, "x = 1\n")
	tw.WriteHeader(&tar.Header{Name: "pkg-1.0/link.py", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.Close()
	gz.Close()
	target := t.TempDir()
	n, err := extractPython(buffer.Bytes(), "pkg-1.0.tar.gz", target)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(filepath.Join(target, "pkg-1.0", "pkg", "tool.py")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "abs.py")); err == nil {
		t.Fatal("an absolute member was extracted")
	}
	if _, err := os.Lstat(filepath.Join(target, "pkg-1.0", "link.py")); err == nil {
		t.Fatal("a link was extracted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(target), "escape.py")); err == nil {
		t.Fatal("a member escaped the target")
	}
	var wheel bytes.Buffer
	z := zip.NewWriter(&wheel)
	w, _ := z.Create("pkg/__init__.py")
	w.Write([]byte("VALUE = 1\n"))
	z.Close()
	if n, err := extractPython(wheel.Bytes(), "pkg-1.0-py3-none-any.whl", t.TempDir()); err != nil || n != 1 {
		t.Fatal("wheel", n, err)
	}
	if n, err := extractPython([]byte("console.log(1)\n"), "index.js", t.TempDir()); err != nil || n != 0 {
		t.Fatal("non-Python", n, err)
	}
	huge := bytes.Repeat([]byte("#"), codeFileLimit+1)
	if _, err := extractPython(huge, "big.py", t.TempDir()); err == nil {
		t.Fatal("an oversized file was accepted")
	}
}

func TestParseBanditMapsFindingsAndRefusesPartialAnalysis(t *testing.T) {
	findings, err := parseBandit([]byte(`{"errors":[],"results":[{"test_id":"B602","test_name":"subprocess_popen_with_shell_equals_true","issue_severity":"HIGH","issue_confidence":"HIGH","issue_cwe":{"id":78},"filename":"src/pkg/tool.py","line_number":5,"issue_text":"subprocess call with shell=True identified, security issue."}]}`))
	if err != nil || len(findings) != 1 {
		t.Fatal(findings, err)
	}
	f := findings[0]
	if f.Kind != "code" || f.ID != "CODE:bandit-B602" || f.Package != "pkg/tool.py" || f.Version != "5" || f.Severity != "high" || f.Confidence != "high" || f.Aliases[0] != "CWE-78" || f.CVSS != -1 {
		t.Fatalf("%+v", f)
	}
	if _, err := parseBandit([]byte(`{"errors":[{"filename":"src/old.py","reason":"syntax error"}],"results":[]}`)); err == nil || !strings.Contains(err.Error(), "old.py") {
		t.Fatal("a partial analysis was accepted", err)
	}
}
