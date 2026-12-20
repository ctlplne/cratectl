// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"os"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// testdata holds a repository built by stock Tycho 5.0.4 for one bundle.
func TestStockTychoRepository(t *testing.T) {
	jar, _ := os.ReadFile("testdata/plugins/cratectl.p2.greeter_1.0.0.198002010000.jar")
	artifacts, _ := os.ReadFile("testdata/artifacts.jar")
	list, err := ParseArtifacts(artifacts)
	if err != nil || len(list) != 1 || list[0].Path != "plugins/cratectl.p2.greeter_1.0.0.198002010000.jar" || list[0].SHA256 != crypt.Digest(jar) || list[0].Size != int64(len(jar)) {
		t.Fatalf("%+v %v", list, err)
	}
	content, _ := os.ReadFile("testdata/content.jar")
	if err := CheckContent(content); err != nil {
		t.Fatal(err)
	}
	index, _ := os.ReadFile("testdata/p2.index")
	if err := CheckIndex(index); err != nil {
		t.Fatal(err)
	}
	if CheckIndex([]byte("version=1\nartifact.repository.factory.order=artifacts.xml.xz,artifacts.xml,\\!\nmetadata.repository.factory.order=content.xml.xz,content.xml,\\!\n")) == nil {
		t.Fatal("an index naming unverified xz files was accepted")
	}
	kind, id, version, ok := Kind("plugins/cratectl.p2.greeter_1.0.0.198002010000.jar")
	if !ok || kind != "plugin" || InspectArtifact(kind, id, version, jar) != nil {
		t.Fatal(kind, id, version, ok)
	}
	if InspectArtifact("plugin", "cratectl.p2.other", version, jar) == nil {
		t.Fatal("a bundle was accepted under another id")
	}
	for path, want := range map[string]bool{"features/a.b_1.0.0.jar": true, "binary/x_1.2.3": true, "plugins/../x_1.0.0.jar": false, "plugins/x.jar": false, "artifacts.xml.xz": false} {
		if _, _, _, ok := Kind(path); ok != want {
			t.Fatal(path, ok)
		}
	}
}

// Filtering drops exactly the named bundle's artifact and unit, keeps every
// other byte, recounts the sizes, and refuses what is not a p2 repository.
func TestFilterIndexes(t *testing.T) {
	artifacts, _ := os.ReadFile("testdata/artifacts.jar")
	content, _ := os.ReadFile("testdata/content.jar")
	bundle := "plugins/cratectl.p2.greeter_1.0.0.198002010000.jar"
	kept, err := FilterArtifacts(artifacts, map[string]bool{"plugins/other_1.0.0.jar": true})
	if err != nil {
		t.Fatal(err)
	}
	original, _ := zipMember(artifacts, "artifacts.xml", MaxIndexBytes)
	same, _ := zipMember(kept, "artifacts.xml", MaxIndexBytes)
	if string(original) != string(same) {
		t.Fatal("filtering nothing changed artifacts.xml")
	}
	dropped, err := FilterArtifacts(artifacts, map[string]bool{bundle: true})
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseArtifacts(dropped)
	data, _ := zipMember(dropped, "artifacts.xml", MaxIndexBytes)
	if err != nil || len(list) != 0 || !strings.Contains(string(data), "<artifacts size='0'>") || !strings.Contains(string(data), "<?artifactRepository version='1.1.0'?>") || !strings.Contains(string(data), "<mappings size='3'>") {
		t.Fatal("artifacts.jar without the bundle", list, err, string(data))
	}
	units, err := FilterContent(content, map[string]bool{bundle: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckContent(units); err != nil {
		t.Fatal(err)
	}
	data, _ = zipMember(units, "content.xml", MaxIndexBytes)
	if strings.Contains(string(data), "<unit id='cratectl.p2.greeter'") || !strings.Contains(string(data), "<units size='2'>") || !strings.Contains(string(data), "<?metadataRepository version='1.2.0'?>") {
		t.Fatal("content.jar without the bundle's unit", string(data))
	}
	for _, raw := range [][]byte{[]byte("not a jar"), content} {
		if _, err := FilterArtifacts(raw, nil); err == nil {
			t.Fatal("filtered what is not an artifact repository")
		}
	}
}
