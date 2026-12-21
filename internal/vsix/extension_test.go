// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

const example = `{"publisher":"Local","name":"tools","version":"1.2.0","engines":{"vscode":"^1.75.0"},"extensionDependencies":["local.base"],"categories":["Themes"],"contributes":{"themes":[]}}`
const descriptor = `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="` + descriptorNS + `" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
<Metadata><Identity Id="tools" Version="1.2.0" Publisher="Local" Language="en-US"/>
<Description xml:space="preserve">Test</Description>
<Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.75.0"/>
<Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="local.base"/>
<Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value=""/></Properties></Metadata>
<Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
<Dependencies/><Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>`
const types = `<Types xmlns="` + contentNS + `"><Default Extension=".json" ContentType="application/json"/><Default Extension=".vsixmanifest" ContentType="text/xml"/></Types>`

func packaged(t *testing.T, pkg, desc, content, extra string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, member := range [][2]string{{PackageManifest, pkg}, {"extension.vsixmanifest", desc}, {"[Content_Types].xml", content}, {extra, "inert"}} {
		if member[1] == "" {
			continue
		}
		f, err := z.Create(member[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(member[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCoordinateBindsPackageAndVSIXMetadata(t *testing.T) {
	c, ok := ParsePath("extensions/local.tools/1.2.0.vsix")
	if !ok || c.ID != "local.tools" || c.Path() != "extensions/local.tools/1.2.0.vsix" {
		t.Fatal(c)
	}
	raw := packaged(t, example, descriptor, types, "extension/README.md")
	ext, m, err := Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
	if err != nil || string(m) != example || ext.Publisher != "Local" || ext.Engine != "^1.75.0" || len(ext.Dependencies) != 1 || ext.Dependencies[0] != "local.base" {
		t.Fatal(ext, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := Inspect(ctx, bytes.NewReader(raw), int64(len(raw)), c); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, bad := range []string{"extensions/Local.tools/1.2.0.vsix", "extensions/local.tools/1.02.0.vsix", "extensions/a.b.c/1.2.0.vsix", "extensions/local.tools/../1.2.0.vsix", "extensions/local.tools/1.2.vsix", "extensions/local.tools/1.2.0.vsix?"} {
		if _, ok := ParsePath(bad); ok {
			t.Fatal(bad)
		}
	}
}

func TestRefuseUnboundExtensionMetadata(t *testing.T) {
	c := Coordinate{ID: "local.tools", Version: "1.2.0"}
	reject := func(raw []byte) {
		t.Helper()
		if _, _, err := Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c); err == nil {
			t.Fatal("unbound distribution accepted")
		}
	}
	for _, pkg := range []string{"", strings.Replace(example, `"name":`, `"name":"other","name":`, 1), strings.Replace(example, "tools", "unrelated", 1), strings.Replace(example, "1.2.0", "1.2.1", 1), strings.Replace(example, "local.base", "local.tools", 1), strings.Repeat(" ", ManifestBytes) + example} {
		reject(packaged(t, pkg, descriptor, types, "extension/readme.txt"))
	}
	for _, pair := range [][2]string{{`Id="tools"`, `Id="other"`}, {"1.2.0", "2.0.1"}, {"local.base", "other.base"}, {"^1.75.0", "*"}, {"<Identity ", `<Identity TargetPlatform="linux-x64" `}, {"<Identity ", `<Identity Id="duplicate" `}, {`<Identity Id="tools" Version="1.2.0" Publisher="Local" Language="en-US"/>`, `<Other><Identity Id="tools" Version="1.2.0" Publisher="Local" Language="en-US"/></Other>`}, {"<Metadata>", "<!DOCTYPE doc><Metadata>"}, {"extension/package.json", "extension/other.json"}, {descriptorNS, "urn:foreign"}, {"<Metadata>", strings.Repeat("<Metadata>", 32)}, {"InstallationTarget Id=\"Microsoft.VisualStudio.Code", "InstallationTarget Id=\"other"}} {
		if !strings.Contains(descriptor, pair[0]) {
			t.Fatal("missing test field", pair[0])
		}
		reject(packaged(t, example, strings.Replace(descriptor, pair[0], pair[1], 1), types, "extension/readme.txt"))
	}
	for _, extra := range []string{"extension/Package.json", "extension/../outside", "other/manifest.json"} {
		reject(packaged(t, example, descriptor, types, extra))
	}
	reject(packaged(t, example, descriptor, "", "extension/readme.txt"))
	reject(packaged(t, example, descriptor, strings.Replace(types, ".json", ".other", 1), "extension/readme.txt"))
}
