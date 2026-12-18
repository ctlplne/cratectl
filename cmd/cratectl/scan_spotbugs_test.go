// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const spotbugsReport = `<?xml version="1.0" encoding="UTF-8"?>
<BugCollection version="4.10.5">
 <BugInstance type="COMMAND_INJECTION" priority="2" rank="12" category="SECURITY">
  <LongMessage>This usage of java/lang/Runtime.exec(Ljava/lang/String;)Ljava/lang/Process; can be vulnerable to Command Injection</LongMessage>
  <Class classname="com.example.Runner"><SourceLine classname="com.example.Runner" sourcepath="com/example/Runner.java"/></Class>
  <SourceLine classname="com.example.Runner" start="7" end="7" sourcepath="com/example/Runner.java"/>
 </BugInstance>
 <BugInstance type="COMMAND_INJECTION" priority="2" rank="12" category="SECURITY">
  <Class classname="com.example.Runner"/>
  <SourceLine classname="com.example.Runner" start="19" end="19" sourcepath="com/example/Runner.java"/>
 </BugInstance>
 <BugInstance type="WEAK_MESSAGE_DIGEST_MD5" priority="1" rank="10" category="SECURITY">
  <Class classname="com.example.Hasher"/>
  <SourceLine classname="com.example.Hasher" start="11" end="11" sourcepath="com/example/Hasher.java"/>
 </BugInstance>
 <BugInstance type="PREDICTABLE_RANDOM" priority="3" rank="17" category="SECURITY">
  <Class classname="com.example.Dice"/>
 </BugInstance>
 <BugInstance type="THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION" priority="3" rank="19" category="BAD_PRACTICE">
  <Class classname="com.example.Runner"/>
 </BugInstance>
 <BugPattern type="COMMAND_INJECTION" category="SECURITY" cweid="78"><ShortDescription>Potential Command Injection</ShortDescription></BugPattern>
 <BugPattern type="WEAK_MESSAGE_DIGEST_MD5" category="SECURITY" cweid="328"><ShortDescription>MD5 is a weak hash function</ShortDescription></BugPattern>
 <BugPattern type="PREDICTABLE_RANDOM" category="SECURITY" cweid="330"><ShortDescription>Predictable pseudorandom number generator</ShortDescription></BugPattern>
 <Errors errors="0" missingClasses="2"><MissingClass>org.example.Absent</MissingClass></Errors>
</BugCollection>`

func TestParseSpotBugsMapsSecurityFindings(t *testing.T) {
	findings, err := parseSpotBugs([]byte(spotbugsReport))
	if err != nil || len(findings) != 3 {
		t.Fatal("findings", findings, err)
	}
	command, digest, random := findings[0], findings[1], findings[2]
	if command.ID != "CODE:spotbugs-COMMAND_INJECTION" || command.Kind != "code" || command.Package != "com/example/Runner.java" || command.Version != "7" ||
		command.Severity != "high" || command.Confidence != "medium" || len(command.Aliases) != 1 || command.Aliases[0] != "CWE-78" ||
		!strings.Contains(command.Summary, "Command Injection") || !strings.HasSuffix(command.Summary, "(2 occurrences in this file)") {
		t.Fatal("command injection", command)
	}
	if digest.Severity != "medium" || digest.Confidence != "high" || digest.Aliases[0] != "CWE-328" || digest.Summary != "WEAK_MESSAGE_DIGEST_MD5: MD5 is a weak hash function" {
		t.Fatal("weak digest", digest)
	}
	if random.Package != "com/example/Dice.class" || random.Version != "" || random.Severity != "low" || random.Confidence != "low" {
		t.Fatal("a finding without a source line", random)
	}
}

func TestParseSpotBugsRefusesFailedAnalyses(t *testing.T) {
	failed := strings.Replace(spotbugsReport, `<Errors errors="0"`, `<Errors errors="2"`, 1)
	if _, err := parseSpotBugs([]byte(failed)); err == nil || !strings.Contains(err.Error(), "could not analyze") {
		t.Fatal("accepted an analysis with errors", err)
	}
	for _, raw := range []string{"", "<html/>", "not xml"} {
		if _, err := parseSpotBugs([]byte(raw)); err == nil {
			t.Fatal("accepted an unreadable report", raw)
		}
	}
}

// classFile is a class file's header and constant pool, which is all the
// suppression neutralizer reads.
func classFile(entries ...[]byte) []byte {
	out := []byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65, 0, 0}
	slots := 1
	for _, e := range entries {
		out = append(out, e...)
		if slots++; e[0] == 5 || e[0] == 6 {
			slots++
		}
	}
	binary.BigEndian.PutUint16(out[8:], uint16(slots))
	return append(out, 0, 0x21, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func utf8Constant(value string) []byte {
	return append([]byte{1, byte(len(value) >> 8), byte(len(value))}, value...)
}

func TestNeutralizeSuppressionsRenamesSuppressionTypes(t *testing.T) {
	class := classFile(utf8Constant("com/example/Quiet"), []byte{7, 0, 1}, []byte{5, 0, 0, 0, 0, 0, 0, 0, 1}, []byte{15, 6, 0, 2},
		utf8Constant("Ledu/umd/cs/findbugs/annotations/SuppressFBWarnings;"), utf8Constant("Lcom/example/SuppressWarnings;"),
		utf8Constant("(Ledu/umd/cs/findbugs/annotations/SuppressFBWarnings;)V"), utf8Constant("SuppressFBWarnings"), []byte{18, 0, 1, 0, 2})
	before := len(class)
	if err := neutralizeSuppressions(class); err != nil || len(class) != before {
		t.Fatal(err, len(class))
	}
	for _, want := range []string{"Ledu/umd/cs/findbugs/annotations/SuppressFBWarning_;", "Lcom/example/SuppressWarning_;",
		"(Ledu/umd/cs/findbugs/annotations/SuppressFBWarnings;)V", "\x00\x12SuppressFBWarnings", "com/example/Quiet"} {
		if !bytes.Contains(class, []byte(want)) {
			t.Fatal("constant pool", want, string(class))
		}
	}
	if bytes.Contains(class, []byte("SuppressFBWarnings;\x01")) || bytes.Contains(class, []byte("SuppressWarnings;\x01")) {
		t.Fatal("a suppression type survived", string(class))
	}
	for name, broken := range map[string][]byte{
		"not a class":      []byte("PK\x03\x04 an archive"),
		"truncated pool":   classFile(utf8Constant("com/example/Quiet"))[:14],
		"overlong utf8":    classFile([]byte{1, 0x40, 0, 'x'}),
		"unknown constant": classFile([]byte{2, 0, 0}),
		"pool past end":    classFile(utf8Constant("x"))[:11],
	} {
		if err := neutralizeSuppressions(broken); err == nil {
			t.Fatal("read a broken class file", name)
		}
	}
}

func TestStageJVMCopiesClassesAndNestedArchives(t *testing.T) {
	quiet := classFile(utf8Constant("Ledu/umd/cs/findbugs/annotations/SuppressFBWarnings;"))
	archive := func(entries map[string][]byte) []byte {
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		for name, body := range entries {
			f, _ := w.Create(name)
			f.Write(body)
		}
		w.Close()
		return buf.Bytes()
	}
	stage := func(content []byte, artifactPath string) (bool, map[string][]byte, error) {
		work := t.TempDir()
		input := filepath.Join(work, "input.jar")
		ok, err := stageJVM(content, artifactPath, work, input)
		if err != nil || !ok {
			return ok, nil, err
		}
		r, err := zip.OpenReader(input)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		out := map[string][]byte{}
		for _, f := range r.File {
			rc, _ := f.Open()
			out[f.Name], _ = io.ReadAll(rc)
			rc.Close()
		}
		return true, out, nil
	}
	library := archive(map[string][]byte{"com/example/Lib.class": quiet, "META-INF/MANIFEST.MF": []byte("Class-Path: ../../outside.jar\n")})
	ok, staged, err := stage(archive(map[string][]byte{"WEB-INF/classes/com/example/A.class": quiet, "WEB-INF/lib/lib.jar": library, "WEB-INF/web.xml": []byte("<web-app/>")}), "app-1.0.war")
	if err != nil || !ok || len(staged) != 2 || !bytes.Contains(staged["WEB-INF/classes/com/example/A.class"], []byte("SuppressFBWarning_;")) {
		t.Fatal("war", ok, err, len(staged))
	}
	inner, err := zip.NewReader(bytes.NewReader(staged["WEB-INF/lib/lib.jar"]), int64(len(staged["WEB-INF/lib/lib.jar"])))
	if err != nil || len(inner.File) != 1 || inner.File[0].Name != "com/example/Lib.class" {
		t.Fatal("nested archive", err)
	}
	if rc, _ := inner.File[0].Open(); rc != nil {
		raw, _ := io.ReadAll(rc)
		if !bytes.Contains(raw, []byte("SuppressFBWarning_;")) {
			t.Fatal("a nested class kept its suppression")
		}
	}
	for name, c := range map[string]struct {
		content []byte
		path    string
	}{
		"no classes":     {archive(map[string][]byte{"README.txt": []byte("docs")}), "docs-1.0-javadoc.jar"},
		"not an archive": {[]byte("plain text"), "notes-1.0.jar"},
		"another type":   {archive(map[string][]byte{"com/example/A.class": quiet}), "bundle-1.0.zip"},
	} {
		if ok, _, err := stage(c.content, c.path); ok || err != nil {
			t.Fatal(name, ok, err)
		}
	}
	for name, c := range map[string]struct {
		content []byte
		want    string
	}{
		"broken class":  {archive(map[string][]byte{"com/example/Broken.class": []byte("not a class")}), "class file that could not be read"},
		"deep nesting":  {archive(map[string][]byte{"lib/outer.jar": archive(map[string][]byte{"lib/inner.jar": library})}), "more than one level deep"},
		"broken nested": {archive(map[string][]byte{"lib/broken.jar": []byte("PK\x03\x04 not really")}), "nested archive that could not be read"},
		"unreadable":    {[]byte("PK\x03\x04 not really"), "archive could not be read"},
		"huge class":    {archive(map[string][]byte{"com/example/Huge.class": make([]byte, jvmClassFileLimit+1)}), "code-analysis limits"},
	} {
		if _, _, err := stage(c.content, "lib-1.0.jar"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatal(name, err)
		}
	}
}

func TestCheckSpotBugsRefusesUnpinnedInstallations(t *testing.T) {
	dir := t.TempDir()
	java := filepath.Join(dir, "java")
	os.WriteFile(java, []byte("not java"), 0700)
	raw, _ := os.ReadFile(java)
	digest := crypt.Digest(raw)
	if _, err := checkSpotBugs(java, "00", dir, dir); err == nil || !strings.Contains(err.Error(), "java-sha256") {
		t.Fatal("accepted an unpinned java", err)
	}
	installation := filepath.Join(dir, "spotbugs")
	os.MkdirAll(filepath.Join(installation, "lib"), 0700)
	os.WriteFile(filepath.Join(installation, "lib", "spotbugs.jar"), []byte("another release"), 0600)
	if _, err := checkSpotBugs(java, digest, installation, dir); err == nil || !strings.Contains(err.Error(), "SpotBugs "+spotbugsVersion) {
		t.Fatal("accepted another SpotBugs release", err)
	}
	os.MkdirAll(filepath.Join(installation, "plugin"), 0700)
	plain, err := spotbugsLibraryDigest(installation)
	if err != nil || plain == spotbugsLibDigest || len(plain) != 64 {
		t.Fatal("library digest", plain, err)
	}
	os.WriteFile(filepath.Join(installation, "plugin", "extra.jar"), []byte("an unpinned plugin"), 0600)
	if got, err := spotbugsLibraryDigest(installation); err != nil || got == plain {
		t.Fatal("a plugin left the digest unchanged", got, err)
	}
	os.Symlink(java, filepath.Join(installation, "lib", "linked.jar"))
	if _, err := spotbugsLibraryDigest(installation); err == nil {
		t.Fatal("digested a library holding a link")
	}
}
