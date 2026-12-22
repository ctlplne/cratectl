// SPDX-License-Identifier: BUSL-1.1
// Package agentplugins indexes plugin descriptors. Nothing in an archive
// is extracted, resolved as a dependency or run by the registry.
package agentplugins

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/ziparchive"
	"golang.org/x/mod/semver"
)

const (
	UploadBytes = 128 << 20
	Schema      = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
)

var ErrPlugin = errors.New("invalid agent plugin")
var namePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,62}[a-z0-9])?$`)

func ValidName(s string) bool {
	return namePattern.MatchString(s) && !strings.Contains(s, "--") && !strings.Contains(s, "..")
}

type Coordinate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (c Coordinate) Valid() bool {
	v, _, _ := strings.Cut(c.Version, "+")
	v, _, _ = strings.Cut(v, "-")
	return ValidName(c.Name) && len(c.Version) <= 80 && strings.Count(v, ".") == 2 && semver.IsValid("v"+c.Version)
}

func (c Coordinate) Path() string {
	return c.Name + "/" + c.Version + "/" + c.Name + "-" + c.Version + ".zip"
}

func ParsePath(s string) (Coordinate, bool) {
	name, rest, _ := strings.Cut(s, "/")
	version, _, _ := strings.Cut(rest, "/")
	c := Coordinate{name, version}
	return c, c.Valid() && s == c.Path()
}

// Newer breaks SemVer ties (different build metadata) consistently across
// members, page boundaries and replicas.
func Newer(a, b string) bool {
	cmp := semver.Compare("v"+a, "v"+b)
	return cmp > 0 || cmp == 0 && a > b
}

type Details struct {
	Description string `json:"description,omitempty"`
	Author      string `json:"author,omitempty"`
}

type Plugin struct {
	Coordinate
	Manifests map[string]Details `json:"manifests"`
}

var layouts = []string{"standard", "claude", "codex", "cursor"}

func validText(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' })
}

func (p Plugin) Valid() bool {
	if !p.Coordinate.Valid() || len(p.Manifests) == 0 {
		return false
	}
	count := 0
	for _, name := range layouts {
		if m, ok := p.Manifests[name]; ok {
			if !validText(m.Description, 4096) || !validText(m.Author, 256) {
				return false
			}
			count++
		}
	}
	return count == len(p.Manifests)
}

// A matching native descriptor takes precedence over the standard
// descriptor for Cursor. VS Code also consumes the unified marketplace.
func (p Plugin) For(harness string) (Details, bool) {
	switch harness {
	case "":
		for _, k := range layouts {
			if m, ok := p.Manifests[k]; ok {
				return m, true
			}
		}
	case "cursor":
		if m, ok := p.Manifests["cursor"]; ok {
			return m, true
		}
		fallthrough
	case "vscode":
		m, ok := p.Manifests["standard"]
		return m, ok
	case "claude", "codex":
		m, ok := p.Manifests[harness]
		return m, ok
	}
	return Details{}, false
}

type manifest struct {
	Schema      string  `json:"$schema"`
	Name        string  `json:"name"`
	Version     *string `json:"version"`
	Description string  `json:"description"`
	Author      struct {
		Name  string `json:"name"`
		Email string `json:"email"`
		URL   string `json:"url"`
	} `json:"author"`
	Homepage   string                    `json:"homepage"`
	Repository string                    `json:"repository"`
	License    string                    `json:"license"`
	Keywords   []string                  `json:"keywords"`
	Extensions map[string]jsontext.Value `json:"extensions"`
}

// Bound even unknown harness fields and extension objects before decoding.
// Null is allowed inside opaque extension payloads but is not a substitute
// for a typed standard property or the identity fields of any descriptor.
func parse(ctx context.Context, data []byte, c Coordinate, standard bool) (Details, error) {
	d := jsontext.NewDecoder(bytes.NewReader(data))
	for n := 0; ; n++ {
		if n >= 65536 || d.StackDepth() > 24 {
			return Details{}, ErrPlugin
		}
		if n%256 == 0 && ctx.Err() != nil {
			return Details{}, ctx.Err()
		}
		tok, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || tok.Kind() == 'n' && (d.StackDepth() == 1 || standard && d.StackDepth() <= 2) {
			return Details{}, ErrPlugin
		}
	}
	var m manifest
	if err := json.Unmarshal(data, &m, json.RejectUnknownMembers(standard)); err != nil || m.Name != c.Name || m.Version != nil && *m.Version != c.Version {
		return Details{}, ErrPlugin
	}
	if standard {
		if m.Schema != Schema {
			return Details{}, ErrPlugin
		}
		for _, value := range m.Extensions {
			if value.Kind() != '{' {
				return Details{}, ErrPlugin
			}
		}
	}
	return Details{Description: m.Description, Author: m.Author.Name}, nil
}

func Inspect(ctx context.Context, input io.ReaderAt, size int64, c Coordinate) (Plugin, error) {
	if !c.Valid() {
		return Plugin{}, ErrPlugin
	}
	manifests := map[string]*bytes.Buffer{}
	_, err := ziparchive.Inspect(ctx, input, size, ziparchive.Limits{CompressedBytes: UploadBytes, ExpandedBytes: 512 << 20, DirectoryBytes: 8 << 20, Files: 16384}, func(name string, dir bool, n int64) (io.Writer, error) {
		for _, kind := range layouts {
			path := "plugin.json"
			if kind != "standard" {
				path = "." + kind + "-plugin/" + path
			}
			if !strings.EqualFold(strings.TrimSuffix(name, "/"), path) {
				continue
			}
			if dir || name != path || n > 512<<10 {
				return nil, ErrPlugin
			}
			b := new(bytes.Buffer)
			manifests[kind] = b
			return b, nil
		}
		return nil, nil
	})
	if err != nil {
		return Plugin{}, err
	}
	p := Plugin{Coordinate: c, Manifests: map[string]Details{}}
	for k, b := range manifests {
		m, err := parse(ctx, b.Bytes(), c, k == "standard")
		if err != nil {
			return Plugin{}, err
		}
		p.Manifests[k] = m
	}
	if !p.Valid() {
		return Plugin{}, ErrPlugin
	}
	return p, nil
}
