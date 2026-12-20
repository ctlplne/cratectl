// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"strings"
	"testing"
)

var sumA = strings.Repeat("a", 64)
var sumB = strings.Repeat("b", 64)

func TestParseInfoKeepsOnlyWellFormedReleases(t *testing.T) {
	data := "---\n" +
		"1.0.0 |checksum:" + sumA + "\n" +
		"1.1.0 words:~> 1.0&>= 1.0.2,other:>= 0|checksum:" + sumB + ",ruby:>= 2.7,rubygems:>= 3.0\n" +
		"1.1.0-x86_64-linux |checksum:" + sumA + "\n" +
		"1.1.0 |checksum:" + sumA + "\n" + // duplicate release
		"1.2.0 |checksum:ABC\n" + // not a SHA-256
		"1.3.0 |checksum:" + sumA + ",yanked:true\n" + // unknown attribute
		"1.4.0 bad name:>= 0|checksum:" + sumA + "\n" +
		"1.5.0 words:1.0|checksum:" + sumA + "\n" + // requirement without operator
		"1.6.0-ruby |checksum:" + sumA + "\n" +
		"not-a-version |checksum:" + sumA + "\n"
	entries, err := ParseInfo([]byte(data), 100)
	if err != nil || len(entries) != 3 {
		t.Fatal(entries, err)
	}
	second := entries[1]
	if second.Version != "1.1.0" || second.Platform != "" || len(second.Dependencies) != 2 || second.Checksum != sumB ||
		second.Dependencies[0].Requirement.join("&") != "~> 1.0&>= 1.0.2" || second.RequiredRuby.String() != ">= 2.7" {
		t.Fatal(second)
	}
	if entries[0].RequiredRuby != nil || entries[2].Platform != "x86_64-linux" {
		t.Fatal(entries)
	}
	if line := second.Spec("greeter").CompactInfoLine(second.Checksum); line != "1.1.0 words:~> 1.0&>= 1.0.2,other:>= 0|checksum:"+sumB+",ruby:>= 2.7,rubygems:>= 3.0\n" {
		t.Fatal(line)
	}
	if _, err := ParseInfo([]byte(data), 2); err == nil {
		t.Fatal("more releases than the limit were accepted")
	}
	if _, err := ParseInfo([]byte("---\n1.0.0 |checksum:"+sumA+"\x00\n"), 10); err == nil {
		t.Fatal("a NUL byte was accepted")
	}
}

func TestInfoEntryBindsTheInspectedSpecification(t *testing.T) {
	entries, err := ParseInfo([]byte("---\n1.1.0 words:>= 1.0.2&~> 1.0|checksum:"+sumA+",ruby:>= 2.7\n"), 10)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	spec := Spec{Name: "greeter", Version: "1.1.0", RequiredRubyVersion: Requirement{{">=", "2.7"}}, Dependencies: []Dependency{
		{Name: "words", Type: "runtime", Requirement: Requirement{{"~>", "1.0"}, {">=", "1.0.2"}}},
		{Name: "rake", Type: "development", Requirement: Requirement{{">=", "0"}}}}}
	if !entries[0].Binds(spec, "greeter") {
		t.Fatal("the advertised release did not bind its own specification")
	}
	for label, change := range map[string]func(*Spec){
		"name":     func(s *Spec) { s.Name = "other" },
		"version":  func(s *Spec) { s.Version = "1.1.1" },
		"platform": func(s *Spec) { s.Platform = "java" },
		"ruby":     func(s *Spec) { s.RequiredRubyVersion = nil },
		"rubygems": func(s *Spec) { s.RequiredRubyGemsVersion = Requirement{{">=", "3.0"}} },
		"dependency": func(s *Spec) {
			s.Dependencies = []Dependency{{Name: "words", Type: "runtime", Requirement: Requirement{{"~>", "2.0"}}}}
		},
		"extra dependency": func(s *Spec) {
			s.Dependencies = append(s.Dependencies, Dependency{Name: "more", Type: "runtime", Requirement: Requirement{{">=", "0"}}})
		},
	} {
		changed := spec
		changed.Dependencies = append([]Dependency(nil), spec.Dependencies...)
		change(&changed)
		if entries[0].Binds(changed, "greeter") {
			t.Fatal("a changed specification bound:", label)
		}
	}
}

func TestInfoFileHasAPreambleAndRendersEntries(t *testing.T) {
	entries, _ := ParseInfo([]byte("---\n1.0.0 |checksum:"+sumA+"\n"), 10)
	body := InfoFile("words", "cratectl: abc", entries)
	if body != "cratectl: abc\n---\n1.0.0 |checksum:"+sumA+"\n" {
		t.Fatal(body)
	}
	if again, err := ParseInfo([]byte(body), 10); err != nil || len(again) != 1 || again[0].Checksum != sumA {
		t.Fatal(again, err)
	}
}

func TestCheckVersionsIndex(t *testing.T) {
	good := "created_at: 2026-12-04T00:00:00Z\n---\ngreeter 1.0.0,1.1.0 " + strings.Repeat("0", 32) + "\nwords 1.0.0-java " + strings.Repeat("1", 32) + "\n"
	if count, err := CheckVersionsIndex(strings.NewReader(good)); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	for label, bad := range map[string]string{
		"no header":      "greeter 1.0.0 " + strings.Repeat("0", 32) + "\n",
		"short checksum": "---\ngreeter 1.0.0 abc\n",
		"extra field":    "---\ngreeter 1.0.0 " + strings.Repeat("0", 32) + " x\n",
		"carriage":       "---\r\ngreeter 1.0.0 " + strings.Repeat("0", 32) + "\n",
		"invalid utf8":   "---\ngreeter \xff " + strings.Repeat("0", 32) + "\n",
	} {
		if _, err := CheckVersionsIndex(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted", label)
		}
	}
}

func TestArchiveCandidatesAndPinnedPaths(t *testing.T) {
	candidates := ArchiveCandidates("net-http-2-0.1.0-x86_64-linux.gem")
	found := false
	for _, candidate := range candidates {
		if candidate == (NameTuple{Name: "net-http-2", Version: "0.1.0", Platform: "x86_64-linux"}) {
			found = true
		}
	}
	if !found {
		t.Fatal(candidates)
	}
	if got := ArchiveCandidates("greeter-1.0.0.gem"); len(got) != 1 || got[0] != (NameTuple{Name: "greeter", Version: "1.0.0"}) {
		t.Fatal(got)
	}
	for _, bad := range []string{"greeter.gem", "greeter-1.0.0.tar.gz", "../greeter-1.0.0.gem", "greeter-1.0.0-ruby.gem"} {
		if got := ArchiveCandidates(bad); len(got) != 0 {
			t.Fatal(bad, got)
		}
	}
	tuple := NameTuple{Name: "net-http-2", Version: "0.1.0", Platform: "x86_64-linux"}
	p := PinnedPath(tuple, sumA)
	if back, digest, ok := ParsePinnedPath(p); !ok || back != tuple || digest != sumA {
		t.Fatal(p, back, digest, ok)
	}
	for _, bad := range []string{"sha256/" + sumA + "/greeter/other-1.0.0.gem", "sha256/" + sumA + "/greeter/greeter-1.0.0.tar.gz",
		"sha256/ABC/greeter/greeter-1.0.0.gem", "gems/greeter-1.0.0.gem", "sha256/" + sumA + "/greeter/greeter-1.0.0-ruby.gem"} {
		if _, _, ok := ParsePinnedPath(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
}

func TestFilterVersionsIndexKeepsAcceptedNamesWithBoundedLines(t *testing.T) {
	index := "created_at: 2026-12-04T00:00:00Z\n---\ngreeter 1.0.0 0123456789abcdef0123456789abcdef\n" +
		"words 1.0.0 0123456789abcdef0123456789abcdef\ngreeter 1.1.0 fedcba9876543210fedcba9876543210\n"
	keep := func(name string) bool { return name == "greeter" }
	var out strings.Builder
	if err := FilterVersionsIndex(strings.NewReader(index), &out, true, keep); err != nil {
		t.Fatal(err)
	}
	want := "created_at: 2026-12-04T00:00:00Z\n---\ngreeter 1.0.0 0123456789abcdef0123456789abcdef\ngreeter 1.1.0 fedcba9876543210fedcba9876543210\n"
	if out.String() != want {
		t.Fatalf("filtered with header %q", out.String())
	}
	out.Reset()
	if err := FilterVersionsIndex(strings.NewReader(index), &out, false, keep); err != nil || strings.HasPrefix(out.String(), "created_at") || !strings.HasPrefix(out.String(), "greeter 1.0.0") {
		t.Fatalf("filtered without header %q %v", out.String(), err)
	}
	if err := FilterVersionsIndex(strings.NewReader("greeter 1.0.0 x\n"), &out, false, keep); err != ErrPackage {
		t.Fatal("an index without its separator was accepted", err)
	}
	long := "---\n" + strings.Repeat("a", maxVersionsLineBytes+1) + "\n"
	if err := FilterVersionsIndex(strings.NewReader(long), &out, false, keep); err != ErrPackage {
		t.Fatal("an over-long line was accepted", err)
	}
}

// rubygems.org states each release's publication time in its info lines; the
// attribute is read, validated and passed on, never a reason to drop the
// release, while an invalid time still drops it.
func TestParseInfoReadsAndRendersCreatedAt(t *testing.T) {
	data := "---\n" +
		"3.0.3 ruby2_keywords:~> 0.0.1|checksum:" + sumA + ",ruby:>= 2.6.0,created_at:2024-09-03T10:11:34Z\n" +
		"0.0.5 |checksum:" + sumB + ",created_at:2021-07-16T04:36:27Z\n" +
		"0.0.6 |checksum:" + sumB + ",created_at:yesterday\n" +
		"0.0.7 |checksum:" + sumB + ",created_at:2021-07-16T04:36:27Z,created_at:2021-07-16T04:36:28Z\n"
	entries, err := ParseInfo([]byte(data), 100)
	if err != nil || len(entries) != 2 || entries[0].CreatedAt != "2024-09-03T10:11:34Z" || entries[1].CreatedAt != "2021-07-16T04:36:27Z" ||
		entries[0].RequiredRuby.String() != ">= 2.6.0" || len(entries[0].Dependencies) != 1 {
		t.Fatal(entries, err)
	}
	rendered := InfoFile("mustermann", "cratectl", entries)
	if rendered != "cratectl\n---\n3.0.3 ruby2_keywords:~> 0.0.1|checksum:"+sumA+",ruby:>= 2.6.0,created_at:2024-09-03T10:11:34Z\n"+
		"0.0.5 |checksum:"+sumB+",created_at:2021-07-16T04:36:27Z\n" {
		t.Fatal("rendered", rendered)
	}
	if again, err := ParseInfo([]byte(rendered), 100); err != nil || len(again) != 2 || again[0].CreatedAt != entries[0].CreatedAt {
		t.Fatal("rendered info does not parse back", again, err)
	}
	for _, bad := range []string{"yesterday", "2024-09-03 10:11:34", strings.Repeat("9", 50)} {
		entry := entries[1]
		entry.CreatedAt = bad
		if entry.Valid() {
			t.Fatal("stored entry with created_at", bad, "is valid")
		}
	}
}

// A proxy's versions index leaves out the releases it withholds: each
// leaves every line of its gem, a line left empty is dropped, and yank
// markers, other gems and the header pass unchanged.
func TestWithholdVersionsIndexRemovesWithheldReleases(t *testing.T) {
	md5 := strings.Repeat("c", 32)
	index := "created_at: 2026-12-20T00:00:00Z\n---\n" +
		"words 1.0.0,1.1.0,1.1.0-x86_64-linux " + md5 + "\n" +
		"other 2.0.0 " + md5 + "\n" +
		"gone 1.0.0 " + md5 + "\n" +
		"words 1.2.0,-1.0.0 " + md5 + "\n"
	var out strings.Builder
	err := WithholdVersionsIndex(strings.NewReader(index), &out, map[string]map[string]bool{
		"words": {"1.1.0": true, "1.2.0": true}, "gone": {"1.0.0": true}, "absent": {"9.0.0": true}})
	want := "created_at: 2026-12-20T00:00:00Z\n---\n" +
		"words 1.0.0,1.1.0-x86_64-linux " + md5 + "\n" +
		"other 2.0.0 " + md5 + "\n" +
		"words -1.0.0 " + md5 + "\n"
	if err != nil || out.String() != want {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if err := WithholdVersionsIndex(strings.NewReader("words 1.0.0 "+md5+"\n"), &out, nil); err == nil {
		t.Fatal("an index without its header was copied")
	}
}
