// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestProxyKindPlacesFilesWithinCompositeChildren(t *testing.T) {
	for p, want := range map[string][4]string{
		"p2.index":                             {"", "index"},
		"compositeContent.jar":                 {"", "composite-content"},
		"R-4.38-202512010920/p2.index":         {"R-4.38-202512010920", "index"},
		"R-4.38-202512010920/content.xml.xz":   {"R-4.38-202512010920", "content-xz"},
		"a/b/artifacts.xml.xz":                 {"a/b", "artifacts-xz"},
		"artifacts.jar":                        {"", "artifacts"},
		"plugins/org.eclipse.osgi_3.24.0.jar":  {"", "plugin", "org.eclipse.osgi", "3.24.0"},
		"R-4.38/features/f.x_1.2.3.v2025.jar":  {"R-4.38", "feature", "f.x", "1.2.3.v2025"},
		"R-4.38/binary/org.e.exe_root_1.0.300": {"R-4.38", "binary", "org.e.exe_root", "1.0.300"},
	} {
		location, kind, id, version, ok := ProxyKind(p)
		if !ok || [4]string{location, kind, id, version} != want {
			t.Fatal(p, location, kind, id, version, ok)
		}
	}
	for _, p := range []string{"../p2.index", "a/../p2.index", "./p2.index", "a//p2.index", "/p2.index", "a/b/c/d/e/f/g/p2.index",
		"a/plugins/p2.index/x", "plugins/x_1.0.0.zip", "a/other.jar", "a/plugins", "a/p2.index/content.jar", "a%2F/p2.index",
		"plugins/x_1.0.0.jar/p2.index", "binary/x_1.0/content.jar", "a/content.xml.xz/p2.index", "a/plugins/b/p2.index"} {
		if location, kind, _, _, ok := ProxyKind(p); ok {
			t.Fatal("accepted", p, location, kind)
		}
	}
}

func TestParseIndexNamesTheUpstreamShape(t *testing.T) {
	for raw, want := range map[string]Layout{
		"version=1\nmetadata.repository.factory.order=compositeContent.xml\nartifact.repository.factory.order=compositeArtifacts.xml\n":                                        {Shape: ShapeComposite},
		"#Wed Dec 10 15:00:02 GMT 2025\nartifact.repository.factory.order=compositeArtifacts.xml,\\!\nmetadata.repository.factory.order=compositeContent.xml,\\!\nversion=1\n": {Shape: ShapeComposite},
		"#Mon Dec 01\nartifact.repository.factory.order=artifacts.xml.xz,artifacts.xml,\\!\nmetadata.repository.factory.order=content.xml.xz,content.xml,\\!\nversion=1\n":     {Shape: ShapeXZ, ArtifactsXZ: true},
		Index(ShapeJar):       {Shape: ShapeJar},
		Index(ShapeXZ):        {Shape: ShapeXZ},
		Index(ShapeComposite): {Shape: ShapeComposite},
	} {
		if got, err := ParseIndex([]byte(raw)); err != nil || got != want {
			t.Fatal(raw, got, err)
		}
	}
	for _, raw := range []string{"", "version=2\nmetadata.repository.factory.order=content.xml\nartifact.repository.factory.order=artifacts.xml\n",
		"version=1\nmetadata.repository.factory.order=compositeContent.xml\nartifact.repository.factory.order=artifacts.xml\n",
		"version=1\nmetadata.repository.factory.order=content.xml.gz\nartifact.repository.factory.order=artifacts.xml.gz\n", "version=1\nnot a property\n",
		strings.Repeat("#", 5000)} {
		if got, err := ParseIndex([]byte(raw)); err == nil {
			t.Fatal("accepted", raw, got)
		}
	}
}

func TestChildStaysInsideTheRepository(t *testing.T) {
	for _, c := range []struct{ location, child, resolved, relative string }{
		{"", "R-4.38-202512010920", "R-4.38-202512010920", "R-4.38-202512010920"},
		{"", "./R-4.38/", "R-4.38", "R-4.38"},
		{"x/y", "../z", "x/z", "../z"},
		{"x", "y/z", "x/y/z", "y/z"},
	} {
		resolved, relative, ok := Child(c.location, c.child)
		if !ok || resolved != c.resolved || relative != c.relative {
			t.Fatal(c, resolved, relative, ok)
		}
	}
	for _, c := range [][2]string{{"", "../../technology/epp/packages/2025-12/"}, {"", "."}, {"a", ".."}, {"a/b", "../.."}, {"a/b", ".."},
		{"", "https://download.eclipse.org/x"}, {"", "/x"}, {"", "x\\y"}, {"", "%2e%2e"}, {"", ""}, {"a", "../a"}, {"", "a/b/c/d/e/f/g"}} {
		if resolved, _, ok := Child(c[0], c[1]); ok {
			t.Fatal("accepted", c, resolved)
		}
	}
}

func TestParseCompositeReadsChildren(t *testing.T) {
	for _, file := range []string{"compositeContent.jar", "compositeArtifacts.jar"} {
		raw, err := Composite(file, "Eclipse 4.38 release", []string{"R-4.38-202512010920", "../../technology/x"})
		if err != nil {
			t.Fatal(err)
		}
		name, children, err := ParseComposite(file, raw)
		if err != nil || name != "Eclipse 4.38 release" || strings.Join(children, ",") != "R-4.38-202512010920,../../technology/x" {
			t.Fatal(file, name, children, err)
		}
	}
	raw, _ := Composite("compositeArtifacts.jar", "x", []string{"a"})
	if _, _, err := ParseComposite("compositeContent.jar", raw); err == nil {
		t.Fatal("read an artifact composite as a metadata composite")
	}
}

func TestXZIndexesAreBoundedAndExact(t *testing.T) {
	artifacts := `<?xml version='1.0' encoding='UTF-8'?><repository name='x' type='org.eclipse.equinox.p2.artifact.repository.simpleRepository' version='1'>
<artifacts size='1'><artifact classifier='osgi.bundle' id='org.eclipse.osgi' version='3.24.0.v20251126-0427'><properties size='2'>
<property name='download.size' value='1574301'/><property name='download.checksum.sha-256' value='` + strings.Repeat("ab", 32) + `'/></properties></artifact></artifacts></repository>`
	compress := func(data string) []byte {
		var buffer bytes.Buffer
		w, err := xz.NewWriter(&buffer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil || w.Close() != nil {
			t.Fatal("xz", err)
		}
		return buffer.Bytes()
	}
	list, err := ParseArtifactsXZ(compress(artifacts))
	if err != nil || len(list) != 1 || list[0].Path != "plugins/org.eclipse.osgi_3.24.0.v20251126-0427.jar" || list[0].Size != 1574301 {
		t.Fatal(list, err)
	}
	if _, err := ParseArtifactsXZ(append(compress(artifacts), 0)); err == nil {
		t.Fatal("accepted trailing data")
	}
	if _, err := DecodeXZ(compress(strings.Repeat("x", 4096)), 4095); err == nil {
		t.Fatal("accepted output past the limit")
	}
	if err := CheckContentXZ(compress("<repository name='x'><units size='0'></units></repository>")); err != nil {
		t.Fatal(err)
	}
	if err := CheckContentXZ([]byte("not xz")); err == nil {
		t.Fatal("accepted bytes that are not xz")
	}
}

// Eclipse's artifact indexes name a mirror list; the governed index cratectl
// serves keeps every artifact but no property that would send a client to
// another server.
func TestGovernedArtifactsDropRedirectingProperties(t *testing.T) {
	data := []byte(`<?xml version='1.0' encoding='UTF-8'?>
<repository name='Eclipse 4.38' type='org.eclipse.equinox.p2.artifact.repository.simpleRepository' version='1'>
  <properties size='3'><property name='p2.timestamp' value='1'/><property name='p2.mirrorsURL' value='https://www.eclipse.org/downloads/download.php?file=/x'/>
  <property name="p2.statsURI" value="https://stats.example/"/></properties>
  <artifacts size='1'><artifact classifier='osgi.bundle' id='a.b' version='1.0.0'><properties size='2'>
  <property name='download.size' value='3'/><property name='download.checksum.sha-256' value='` + strings.Repeat("cd", 32) + `'/></properties></artifact></artifacts></repository>`)
	jar, err := GovernedArtifacts(data)
	if err != nil {
		t.Fatal(err)
	}
	out, err := zipMember(jar, "artifacts.xml", MaxIndexBytes)
	if err != nil || bytes.Contains(out, []byte("name='p2.mirrorsURL'")) || bytes.Contains(out, []byte(`name="p2.statsURI"`)) || !bytes.Contains(out, []byte("cratectl.upstream.p2.mirrorsURL")) {
		t.Fatal(string(out), err)
	}
	list, err := ParseArtifacts(jar)
	if err != nil || len(list) != 1 || list[0].Path != "plugins/a.b_1.0.0.jar" {
		t.Fatal(list, err)
	}
	spaced := bytes.Replace(data, []byte("name='p2.timestamp'"), []byte("name = ' p2.mirrorsBaseURL'"), 1)
	if _, err := GovernedArtifacts(spaced); err == nil {
		t.Fatal("served a mirror property it could not rename")
	}
}
