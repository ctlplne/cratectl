// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/tfprovider"
)

// A promoted provider file keeps its bytes but moves to the stage's
// namespace; it validates there only with its namespace rewritten.
func TestTerraformProviderFileMovesToTheStageNamespace(t *testing.T) {
	file := "terraform-provider-widget_1.0.0_SHA256SUMS"
	source := tfprovider.Address{Namespace: "builds", Type: "widget"}
	meta := `{"namespace":"builds","type":"widget","version":"1.0.0","file":"` + file + `","role":"` + tfprovider.RoleSums +
		`","protocols":["6.0"],"key_id":"0123456789ABCDEF","signature_verified":true}`
	a := Artifact{Path: tfprovider.FilePath(source, "1.0.0", file), Digest: strings.Repeat("a", 64), Size: 10,
		MediaType: TerraformProviderMedia(tfprovider.RoleSums), Metadata: []byte(meta)}
	if _, err := ValidateTerraformProviderArtifact(a); err != nil {
		t.Fatal("source file", err)
	}
	if err := releasePackages[TerraformFormat](context.Background(), a); err != nil {
		t.Fatal("a provider file is releasable", err)
	}
	moved := a
	moved.Path = tfprovider.FilePath(tfprovider.Address{Namespace: "prod", Type: "widget"}, "1.0.0", file)
	if _, err := ValidateTerraformProviderArtifact(moved); err == nil {
		t.Fatal("the source namespace validated at the stage's path")
	}
	metadata, err := terraformProviderAt(a, "prod")
	if err != nil {
		t.Fatal(err)
	}
	moved.Metadata = metadata
	f, err := ValidateTerraformProviderArtifact(moved)
	if err != nil || f.Namespace != "prod" || f.File != file || f.KeyID != "0123456789ABCDEF" || !f.Verified || moved.Digest != a.Digest {
		t.Fatal("the moved file", f, err)
	}
	if err := releasePackages[TerraformFormat](context.Background(), Artifact{Path: "providers/builds/widget/1.0.0", Digest: a.Digest, Size: 1}); err == nil {
		t.Fatal("accepted a path that is neither a module archive nor a provider file")
	}
}
