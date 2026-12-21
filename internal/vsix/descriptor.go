// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

const (
	descriptorNS = "http://schemas.microsoft.com/developer/vsx-schema/2011"
	contentNS    = "http://schemas.openxmlformats.org/package/2006/content-types"
)

// Visit only bounded, unambiguous elements. Both files are metadata.
// No DTDs, external references or foreign element namespaces.
func visitXML(ctx context.Context, raw []byte, namespace, root string, visit func(string, map[string]string) bool) bool {
	if len(raw) == 0 || len(raw) > ManifestBytes {
		return false
	}
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	var stack []string
	started := false
	for n := 0; n < 32768; n++ {
		if n%128 == 0 && ctx.Err() != nil {
			return false
		}
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return started && len(stack) == 0
		}
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.Directive:
			return false
		case xml.ProcInst:
			if t.Target != "xml" || n != 0 {
				return false
			}
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(t)) != 0 {
				return false
			}
		case xml.StartElement:
			if len(t.Attr) > 64 || len(stack) >= 16 || t.Name.Space != namespace || len(t.Name.Local) > 128 {
				return false
			}
			if len(stack) == 0 {
				if started || t.Name.Local != root {
					return false
				}
				started = true
			}
			stack = append(stack, t.Name.Local)
			attrs := map[string]string{}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || a.Name.Space == "http://www.w3.org/XML/1998/namespace" && a.Name.Local == "space" {
					continue
				}
				if _, exists := attrs[a.Name.Local]; exists || a.Name.Space != "" || len(a.Value) > 16384 {
					return false
				}
				attrs[a.Name.Local] = a.Value
			}
			if !visit(strings.Join(stack, "/"), attrs) {
				return false
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return false
			}
			stack = stack[:len(stack)-1]
		}
	}
	return false
}

func validTypes(ctx context.Context, raw []byte) bool {
	types := map[string]bool{}
	ok := visitXML(ctx, raw, contentNS, "Types", func(path string, a map[string]string) bool {
		if path == "Types" {
			return true
		}
		ext := strings.ToLower(strings.TrimPrefix(a["Extension"], "."))
		if path != "Types/Default" || ext == "" || types[ext] || a["ContentType"] == "" {
			return false
		}
		types[ext] = true
		return true
	})
	return ok && types["vsixmanifest"] && types["json"]
}

func (p *Extension) bindDescriptor(ctx context.Context, raw []byte) bool {
	seen := map[string]bool{}
	properties := map[string]string{}
	ok := visitXML(ctx, raw, descriptorNS, "PackageManifest", func(path string, a map[string]string) bool {
		switch path {
		case "PackageManifest":
			return a["Version"] == "2.0.0"
		case "PackageManifest/Metadata", "PackageManifest/Installation", "PackageManifest/Assets", "PackageManifest/Metadata/Properties":
		case "PackageManifest/Metadata/Identity":
			if a["Id"] != p.Name || a["Publisher"] != p.Publisher || a["Version"] != p.Version || a["TargetPlatform"] != "" && a["TargetPlatform"] != "universal" {
				return false
			}
		case "PackageManifest/Installation/InstallationTarget":
			if a["Id"] != Target {
				return false
			}
		case "PackageManifest/Assets/Asset":
			if a["Type"] != ManifestAsset {
				return true
			}
			if a["Path"] != PackageManifest {
				return false
			}
		case "PackageManifest/Metadata/Properties/Property":
			key := a["Id"]
			if _, exists := properties[key]; exists || key == "" {
				return false
			}
			properties[key] = a["Value"]
			return true
		default:
			for _, field := range []string{"/Identity", "/InstallationTarget", "/Property", "/Asset"} {
				if strings.HasSuffix(path, field) {
					return false
				}
			}
			return true
		}
		if seen[path] {
			return false
		}
		seen[path] = true
		return true
	})
	if !ok || !seen["PackageManifest/Metadata/Identity"] || !seen["PackageManifest/Installation/InstallationTarget"] || !seen["PackageManifest/Assets/Asset"] {
		return false
	}
	if properties[EngineProperty] != p.Engine || properties[DependenciesProperty] != strings.Join(p.Dependencies, ",") || properties[PackProperty] != strings.Join(p.Pack, ",") {
		return false
	}
	switch properties[PreReleaseProperty] {
	case "true":
		p.PreRelease = true
	case "false", "":
	default:
		return false
	}
	return true
}
