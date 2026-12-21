// SPDX-License-Identifier: BUSL-1.1

// Package vsix inspects VS Code extension packages without extracting or
// executing them. The gallery key is the lowercase publisher.name pair.
package vsix

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"

	"ctlplne.dev/cratectl/internal/ziparchive"
)

const (
	UploadBytes          = 128 << 20
	ManifestBytes        = 512 << 10
	PackageManifest      = "extension/package.json"
	ManifestAsset        = "Microsoft.VisualStudio.Code.Manifest"
	ArchiveAsset         = "Microsoft.VisualStudio.Services.VSIXPackage"
	Target               = "Microsoft.VisualStudio.Code"
	EngineProperty       = Target + ".Engine"
	DependenciesProperty = Target + ".ExtensionDependencies"
	PackProperty         = Target + ".ExtensionPack"
	PreReleaseProperty   = Target + ".PreRelease"
)

var (
	ErrExtension = errors.New("invalid or unsupported VS Code extension")
	component    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}$`)
	release      = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	engineRange  = regexp.MustCompile(`^(\*|([~^]|>= ?)?[0-9]{1,9}\.(x|[0-9]{1,9})\.(x|[0-9]{1,9})(-[0-9]{8})?)$`)
)

type Coordinate struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

func ValidID(id string) bool {
	publisher, name, ok := strings.Cut(id, ".")
	return ok && component.MatchString(publisher) && component.MatchString(name)
}

func (c Coordinate) Valid() bool {
	return ValidID(c.ID) && c.ID == strings.ToLower(c.ID) && release.MatchString(c.Version)
}
func (c Coordinate) Path() string { return "extensions/" + c.ID + "/" + c.Version + ".vsix" }

func ParsePath(path string) (Coordinate, bool) {
	prefix, rest, ok := strings.Cut(path, "/")
	id, file, found := strings.Cut(rest, "/")
	version, ext := strings.CutSuffix(file, ".vsix")
	c := Coordinate{ID: id, Version: version}
	return c, ok && prefix == "extensions" && found && ext && c.Valid()
}

// Extension contains only the bounded fields needed for gallery discovery.
// Read the exact original package manifest from the verified archive.
type Extension struct {
	Coordinate
	Publisher    string   `json:"publisher"`
	Name         string   `json:"name"`
	DisplayName  string   `json:"display_name,omitempty"`
	Description  string   `json:"description,omitempty"`
	Engine       string   `json:"engine"`
	Dependencies []string `json:"dependencies,omitempty"`
	Pack         []string `json:"pack,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	PreRelease   bool     `json:"pre_release,omitempty"`
}

func validText(s string, limit int) bool {
	return len(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
}
func (p Extension) Valid() bool {
	if !p.Coordinate.Valid() || !component.MatchString(p.Publisher) || !component.MatchString(p.Name) || strings.ToLower(p.Publisher+"."+p.Name) != p.ID ||
		!engineRange.MatchString(p.Engine) || !validText(p.DisplayName, 256) || !validText(p.Description, 2048) {
		return false
	}
	for _, ids := range [][]string{p.Dependencies, p.Pack} {
		if len(ids) > 64 {
			return false
		}
		seen := map[string]bool{p.ID: true}
		for _, id := range ids {
			key := strings.ToLower(id)
			if !ValidID(id) || seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	for _, labels := range [][]string{p.Categories, p.Tags} {
		if len(labels) > 64 {
			return false
		}
		for _, label := range labels {
			if !validText(label, 128) || strings.TrimSpace(label) == "" {
				return false
			}
		}
	}
	return true
}

type packageJSON struct {
	Publisher   string `json:"publisher"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
	Engines     struct {
		VSCode string `json:"vscode"`
	} `json:"engines"`
	Dependencies []string `json:"extensionDependencies"`
	Pack         []string `json:"extensionPack"`
	Categories   []string `json:"categories"`
	Keywords     []string `json:"keywords"`
}

func Inspect(ctx context.Context, r io.ReaderAt, size int64, c Coordinate) (Extension, []byte, error) {
	if !c.Valid() {
		return Extension{}, nil, ErrExtension
	}
	var manifest, descriptor, types bytes.Buffer
	limits := ziparchive.Limits{CompressedBytes: UploadBytes, ExpandedBytes: 512 << 20, DirectoryBytes: 8 << 20, Files: 16384, AllowSizedLocalZIP64: true}
	_, err := ziparchive.Inspect(ctx, r, size, limits, func(name string, dir bool, n int64) (io.Writer, error) {
		if strings.HasPrefix(name, "extension/") && name != PackageManifest {
			return nil, nil
		}
		if dir || n < 1 || n > ManifestBytes {
			return nil, ErrExtension
		}
		switch name {
		case PackageManifest:
			return &manifest, nil
		case "extension.vsixmanifest":
			return &descriptor, nil
		case "[Content_Types].xml":
			return &types, nil
		default:
			return nil, ErrExtension
		}
	})
	if err != nil {
		return Extension{}, nil, err
	}
	var m packageJSON
	if json.Unmarshal(manifest.Bytes(), &m) != nil || m.Version != c.Version {
		return Extension{}, nil, ErrExtension
	}
	p := Extension{Coordinate: c, Publisher: m.Publisher, Name: m.Name, Engine: m.Engines.VSCode, DisplayName: m.DisplayName, Description: m.Description, Dependencies: m.Dependencies, Pack: m.Pack, Categories: m.Categories, Tags: m.Keywords}
	if !p.Valid() || !validTypes(ctx, types.Bytes()) || !p.bindDescriptor(ctx, descriptor.Bytes()) {
		if ctx.Err() != nil {
			return Extension{}, nil, ctx.Err()
		}
		return Extension{}, nil, ErrExtension
	}
	return p, manifest.Bytes(), nil
}
