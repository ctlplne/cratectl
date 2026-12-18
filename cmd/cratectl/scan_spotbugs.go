// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// JVM bytecode analysis (ADR 0194): SpotBugs with the find-sec-bugs plugin,
// both maintained, analyze the class files of a package's jars without
// loading or running them. The agent accepts only the SpotBugs release and
// plugin whose digests it carries, reports only their security category,
// and fails the scan when SpotBugs could not analyze the package. SpotBugs
// honors annotations a publisher adds to suppress its warnings, so the agent
// analyzes a staged copy of the package's classes in which those annotation
// types are renamed.

const (
	spotbugsVersion    = "4.10.5"
	findSecBugsVersion = "1.14.0"
	// spotbugsLibDigest is the SHA-256 of one "SHA256  PATH" line per
	// regular file under a SpotBugs 4.10.5 release's lib and plugin
	// directories, which hold what SpotBugs loads, in path order;
	// findSecBugsJarSHA256 is the plugin jar's digest.
	spotbugsLibDigest    = "cb578f3414cbe4806421a59a52b143d5a048b26c48edb788a1ff3554ff470e55"
	findSecBugsJarSHA256 = "6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8"
	jvmClassLimit        = 50000
	jvmArchiveLimit      = 512 << 20
	jvmClassFileLimit    = 32 << 20
	jvmNestedLimit       = 64 << 20
)

// spotbugsHighCWEs are weaknesses that let input run code, reach files or
// hosts, or read data, which cratectl rates high whatever SpotBugs's rank.
var spotbugsHighCWEs = []string{"22", "77", "78", "88", "89", "90", "91", "94", "95", "502", "611", "643", "917", "918"}

// spotbugsLibraryDigest digests an installation's lib and plugin
// directories as spotbugsLibDigest records them.
func spotbugsLibraryDigest(dir string) (string, error) {
	var lines []string
	for _, sub := range []string{"lib", "plugin"} {
		err := filepath.WalkDir(filepath.Join(dir, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if !d.Type().IsRegular() {
				return errors.New("the SpotBugs installation holds a link or special file")
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			lines = append(lines, crypt.Digest(raw)+"  "+filepath.ToSlash(rel)+"\n")
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[66:], b[66:]) })
	return crypt.Digest([]byte(strings.Join(lines, ""))), nil
}

// checkSpotBugs verifies a pinned Java runtime, the SpotBugs release and the
// find-sec-bugs plugin, and names them for the scan's evidence.
func checkSpotBugs(java, javaSHA, spotbugs, findSecBugs string) (string, error) {
	raw, err := os.ReadFile(java)
	if !filepath.IsAbs(java) || err != nil || crypt.Digest(raw) != javaSHA {
		return "", errors.New("the policy analyzes JVM bytecode: supply an absolute java path matching java-sha256")
	}
	if digest, err := spotbugsLibraryDigest(spotbugs); !filepath.IsAbs(spotbugs) || err != nil || digest != spotbugsLibDigest {
		return "", errors.New("the policy analyzes JVM bytecode: supply the absolute directory of the SpotBugs " + spotbugsVersion + " release")
	}
	plugin, err := os.ReadFile(findSecBugs)
	if !filepath.IsAbs(findSecBugs) || err != nil || crypt.Digest(plugin) != findSecBugsJarSHA256 {
		return "", errors.New("the policy analyzes JVM bytecode: supply the absolute path of the find-sec-bugs " + findSecBugsVersion + " plugin jar")
	}
	cmd := exec.Command(java, "-version")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	// The first line names the version in quotes: openjdk version "21.0.13".
	_, version, _ := strings.Cut(strings.SplitN(string(out), "\n", 2)[0], "\"")
	version, _, quoted := strings.Cut(version, "\"")
	if err != nil || !quoted || version == "" || len(version) > 32 {
		return "", errors.New("cannot read the java version")
	}
	return "spotbugs " + spotbugsVersion + " with find-sec-bugs " + findSecBugsVersion + " on java " + version, nil
}

// errClassFile marks a class file the agent could not read, which fails the
// analysis rather than leaving the class unanalyzed.
var errClassFile = errors.New("the package holds a class file that could not be read")

// neutralizeSuppressions renames, in place and at the same length, every
// type in a class file's constant pool whose name SpotBugs honors as a
// warning suppression: one ending in SuppressWarnings or SuppressFBWarnings.
// Annotations of the renamed types no longer suppress anything.
func neutralizeSuppressions(class []byte) error {
	if len(class) < 10 || binary.BigEndian.Uint32(class) != 0xCAFEBABE {
		return errClassFile
	}
	count, at := int(binary.BigEndian.Uint16(class[8:])), 10
	for i := 1; i < count; i++ {
		if at >= len(class) {
			return errClassFile
		}
		size := 0
		switch class[at] {
		case 1:
			if at+3 > len(class) {
				return errClassFile
			}
			size = 2 + int(binary.BigEndian.Uint16(class[at+1:]))
			if at+1+size > len(class) {
				return errClassFile
			}
			if value := class[at+3 : at+1+size]; bytes.HasSuffix(value, []byte("SuppressWarnings;")) || bytes.HasSuffix(value, []byte("SuppressFBWarnings;")) {
				value[len(value)-2] = '_'
			}
		case 3, 4, 9, 10, 11, 12, 17, 18:
			size = 4
		case 5, 6:
			size, i = 8, i+1
		case 7, 8, 16, 19, 20:
			size = 2
		case 15:
			size = 3
		default:
			return errClassFile
		}
		if at += 1 + size; at > len(class) {
			return errClassFile
		}
	}
	return nil
}

// nestedArchive reports whether SpotBugs analyzes an archive entry as a
// nested archive.
func nestedArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".zip", ".ear", ".sar":
		return true
	}
	return false
}

// jvmStage copies what SpotBugs analyzes, class files and archives nested
// one level deep, into w with suppressions neutralized, within the
// code-analysis limits. It counts the classes and the bytes it read.
type jvmStage struct {
	work           string
	classes, files int
	read           int64
}

func (s *jvmStage) copy(r *zip.Reader, w *zip.Writer, nested bool) error {
	for _, f := range r.File {
		if s.files++; s.files > 4*jvmClassLimit {
			return errors.New("the package exceeds the code-analysis limits")
		}
		switch {
		case strings.HasSuffix(strings.ToLower(f.Name), ".class"):
			if s.classes++; s.classes > jvmClassLimit {
				return errors.New("the package exceeds the code-analysis limits")
			}
			class, err := s.entry(f, jvmClassFileLimit)
			if err != nil {
				return err
			}
			if err := neutralizeSuppressions(class); err != nil {
				return err
			}
			out, err := w.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Deflate})
			if err != nil {
				return err
			}
			if _, err := out.Write(class); err != nil {
				return err
			}
		case nestedArchive(f.Name) && !f.FileInfo().IsDir():
			if nested {
				return errors.New("the package nests archives more than one level deep")
			}
			if err := s.nested(f, w); err != nil {
				return err
			}
		}
	}
	return nil
}

// entry reads one archive entry, counting it against the limits.
func (s *jvmStage) entry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, errors.New("the archive could not be read")
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, errors.New("the archive could not be read")
	}
	if s.read += int64(len(raw)); int64(len(raw)) > limit || s.read > jvmArchiveLimit {
		return nil, errors.New("the package exceeds the code-analysis limits")
	}
	return raw, nil
}

// nested stages a nested archive through files in the work directory.
func (s *jvmStage) nested(f *zip.File, w *zip.Writer) error {
	raw, err := s.entry(f, jvmNestedLimit)
	if err != nil {
		return err
	}
	inner, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return errors.New("the package holds a nested archive that could not be read")
	}
	staged, err := os.CreateTemp(s.work, "nested-")
	if err != nil {
		return err
	}
	defer staged.Close()
	zw := zip.NewWriter(staged)
	if err := s.copy(inner, zw, true); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}
	out, err := w.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Store})
	if err != nil {
		return err
	}
	_, err = io.Copy(out, staged)
	return err
}

// stageJVM writes the staged copy of a jar or war to input. It reports
// false, writing nothing useful, when the package holds no classes.
func stageJVM(content []byte, artifactPath, work, input string) (bool, error) {
	if ext := path.Ext(artifactPath); ext != ".jar" && ext != ".war" || !bytes.HasPrefix(content, []byte("PK\x03\x04")) {
		return false, nil
	}
	r, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return false, errors.New("the archive could not be read")
	}
	file, err := os.OpenFile(input, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	defer file.Close()
	stage := &jvmStage{work: work}
	w := zip.NewWriter(file)
	if err := stage.copy(r, w, false); err != nil {
		return false, err
	}
	if err := w.Close(); err != nil {
		return false, err
	}
	return stage.classes > 0, file.Sync()
}

// analyzeJVM runs the pinned SpotBugs over a jar or war's bytecode. It
// returns no findings and false when the package holds no classes.
func analyzeJVM(ctx context.Context, java, spotbugs, findSecBugs, dir, artifactPath string, content []byte) ([]store.Finding, bool, error) {
	if ext := path.Ext(artifactPath); ext != ".jar" && ext != ".war" {
		return nil, false, nil
	}
	work, err := os.MkdirTemp(dir, "jvm-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(work)
	input, filter, report := filepath.Join(work, "input.jar"), filepath.Join(work, "security.xml"), filepath.Join(work, "report.xml")
	if os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil ||
		os.WriteFile(filter, []byte(`<FindBugsFilter><Match><Bug category="SECURITY"/></Match></FindBugsFilter>`+"\n"), 0600) != nil {
		return nil, false, errors.New("cannot create the code-analysis directory")
	}
	if ok, err := stageJVM(content, artifactPath, work, input); err != nil || !ok {
		return nil, false, err
	}
	// The runtime's whole installation is read, not only its bin directory.
	resolved, err := filepath.EvalSymlinks(java)
	if err != nil {
		return nil, false, err
	}
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := scannerCommand(run, java, []string{dir, spotbugs, filepath.Dir(findSecBugs), filepath.Dir(filepath.Dir(resolved))}, work,
		"-Xmx1g", "-XX:-UsePerfData", "-Djava.awt.headless=true", "-Djava.io.tmpdir="+filepath.Join(work, "tmp"), "-jar", filepath.Join(spotbugs, "lib", "spotbugs.jar"),
		"-textui", "-quiet", "-low", "-effort:max", "-nested:true", "-pluginList", findSecBugs, "-include", filter, "-xml:withMessages", "-output", report, input)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin"}
	stderr := &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = io.Discard, stderr
	err = cmd.Run()
	switch {
	case run.Err() != nil:
		return nil, true, errors.New("spotbugs exceeded its time limit")
	case err != nil:
		return nil, true, errors.New("spotbugs failed")
	}
	raw, err := os.ReadFile(report)
	if err != nil || len(raw) > agentOutputLimit {
		return nil, true, errors.New("the spotbugs report could not be read")
	}
	findings, err := parseSpotBugs(raw)
	return findings, true, err
}

// parseSpotBugs turns a SpotBugs XML report into code findings, one per
// file and bug type with the first line and a count. A class SpotBugs could
// not analyze is missing evidence, not a clean result.
func parseSpotBugs(raw []byte) ([]store.Finding, error) {
	type sourceLine struct {
		SourcePath string `xml:"sourcepath,attr"`
		ClassName  string `xml:"classname,attr"`
		Start      string `xml:"start,attr"`
	}
	var report struct {
		XMLName xml.Name `xml:"BugCollection"`
		Bugs    []struct {
			Type     string       `xml:"type,attr"`
			Priority string       `xml:"priority,attr"`
			Rank     string       `xml:"rank,attr"`
			Category string       `xml:"category,attr"`
			Message  string       `xml:"LongMessage"`
			Lines    []sourceLine `xml:"SourceLine"`
			Class    struct {
				Name string       `xml:"classname,attr"`
				Line []sourceLine `xml:"SourceLine"`
			} `xml:"Class"`
		} `xml:"BugInstance"`
		Patterns []struct {
			Type  string `xml:"type,attr"`
			CWE   string `xml:"cweid,attr"`
			Short string `xml:"ShortDescription"`
		} `xml:"BugPattern"`
		Errors struct {
			Errors int `xml:"errors,attr"`
		} `xml:"Errors"`
	}
	if err := xml.Unmarshal(raw, &report); err != nil {
		return nil, errors.New("the spotbugs report could not be read")
	}
	if report.Errors.Errors > 0 {
		return nil, fmt.Errorf("spotbugs could not analyze the package (%d errors)", report.Errors.Errors)
	}
	cwes, short := map[string]string{}, map[string]string{}
	for _, p := range report.Patterns {
		cwes[p.Type], short[p.Type] = p.CWE, p.Short
	}
	type key struct{ file, kind string }
	counts, index := map[key]int{}, map[key]int{}
	findings := []store.Finding{}
	for _, b := range report.Bugs {
		if b.Category != "SECURITY" {
			continue
		}
		file, line := strings.ReplaceAll(b.Class.Name, ".", "/")+".class", ""
		for _, at := range slices.Concat(b.Lines, b.Class.Line) {
			if at.SourcePath != "" {
				file, line = at.SourcePath, at.Start
				break
			}
		}
		k := key{truncate(file, 512), b.Type}
		if counts[k]++; counts[k] > 1 {
			continue
		}
		rank, _ := strconv.Atoi(b.Rank)
		severity := "low"
		switch {
		case slices.Contains(spotbugsHighCWEs, cwes[b.Type]) || rank >= 1 && rank <= 9:
			severity = "high"
		case rank <= 14:
			severity = "medium"
		}
		confidence := map[string]string{"1": "high", "2": "medium"}[b.Priority]
		if confidence == "" {
			confidence = "low"
		}
		summary := short[b.Type]
		if b.Message != "" {
			summary = b.Message
		}
		f := store.Finding{Kind: "code", ID: "CODE:spotbugs-" + b.Type, Package: k.file, Version: line, CVSS: -1, Summary: truncate(b.Type+": "+summary, 512),
			Severity: severity, Confidence: confidence}
		if cwes[b.Type] != "" && cwes[b.Type] != "0" {
			f.Aliases = []string{"CWE-" + cwes[b.Type]}
		}
		index[k] = len(findings)
		findings = append(findings, f)
		if len(findings) > store.MaxScanFindings {
			return nil, errors.New("too many code-analysis findings")
		}
	}
	for k, n := range counts {
		if n > 1 {
			findings[index[k]].Summary = truncate(findings[index[k]].Summary, 460) + " (" + strconv.Itoa(n) + " occurrences in this file)"
		}
	}
	return findings, nil
}
