// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"os"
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
