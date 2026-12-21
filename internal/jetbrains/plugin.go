// SPDX-License-Identifier: BUSL-1.1

// Package jetbrains reads IntelliJ plugin distributions without extracting
// files, loading code or resolving XML references.
package jetbrains

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/ziparchive"
)

const (
	UploadBytes   = 64 << 20
	maxLibraries  = 16 << 20
	maxDescriptor = 128 << 10
)

var (
	ErrPlugin = errors.New("invalid or unsupported JetBrains plugin distribution")
	pluginID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9][A-Za-z0-9_-]*)*$`)
	number    = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,5}$`)
	product   = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,11}$`)
)

type Coordinate struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Extension string `json:"extension"`
}

func (c Coordinate) Path() string { return "plugins/" + c.ID + "/" + c.Version + c.Extension }

func ValidID(id string) bool { return len(id) <= 200 && pluginID.MatchString(id) }

func (c Coordinate) Valid() bool {
	return ValidID(c.ID) && number.MatchString(c.Version) && (c.Extension == ".zip" || c.Extension == ".jar")
}

func ParsePath(p string) (Coordinate, bool) {
	prefix, rest, ok := strings.Cut(p, "/")
	id, file, found := strings.Cut(rest, "/")
	if !ok || !found || prefix != "plugins" || len(file) < 5 {
		return Coordinate{}, false
	}
	c := Coordinate{ID: id, Version: file[:len(file)-4], Extension: file[len(file)-4:]}
	return c, c.Valid()
}

type Plugin struct {
	Coordinate
	Name    string   `json:"name,omitempty"`
	Depends []string `json:"depends,omitempty"`
	Since   string   `json:"since_build"`
	Until   string   `json:"until_build,omitempty"`
}

func (p Plugin) Valid() bool {
	if !p.Coordinate.Valid() || !number.MatchString(p.Since) {
		return false
	}
	if len(p.Name) > 512 || len(p.Depends) > 64 || strings.TrimSpace(p.Name) != p.Name {
		return false
	}
	seen := map[string]bool{}
	for _, id := range p.Depends {
		if !ValidID(id) || seen[id] || id == p.ID {
			return false
		}
		seen[id] = true
	}
	if p.Until == "" {
		return true
	}
	return number.MatchString(strings.TrimSuffix(p.Until, ".*")) && Compare(p.Since, p.Until) <= 0
}

// Compare orders validated numeric components. A final star is higher than
// any numeric component of the same build branch.
func Compare(a, b string) int {
	for a != "" || b != "" {
		var x, y string
		x, a, _ = strings.Cut(a, ".")
		y, b, _ = strings.Cut(b, ".")
		if x == y {
			continue
		}
		if x == "*" {
			return 1
		}
		if y == "*" {
			return -1
		}
		left, _ := strconv.Atoi(x)
		right, _ := strconv.Atoi(y)
		if n := cmp.Compare(left, right); n != 0 {
			return n
		}
	}
	return 0
}

// Build accepts numeric build numbers with or without an IDE product prefix.
func Build(raw string) (string, bool) {
	if prefix, value, ok := strings.Cut(raw, "-"); ok {
		if !product.MatchString(prefix) {
			return "", false
		}
		raw = value
	}
	return raw, number.MatchString(raw)
}

func (p Plugin) Supports(build string) bool {
	return build == "" || (Compare(build, p.Since) >= 0 && (p.Until == "" || Compare(build, p.Until) <= 0))
}

// Inspect accepts a standalone plugin JAR or a single directory containing
// lib/*.jar. Exactly one JAR must supply META-INF/plugin.xml. All nested
// archives share the same expansion and entry budgets.
func Inspect(ctx context.Context, input io.ReaderAt, size int64, c Coordinate) (Plugin, error) {
	if !c.Valid() {
		return Plugin{}, ErrPlugin
	}
	limits := ziparchive.Limits{CompressedBytes: UploadBytes, ExpandedBytes: 128 << 20, DirectoryBytes: 4 << 20, Files: 8192}
	var manifest *bytes.Buffer
	descriptor := func(name string, dir bool, n int64) (io.Writer, error) {
		if name != "META-INF/plugin.xml" {
			return nil, nil
		}
		if dir || n <= 0 || n > maxDescriptor || manifest != nil {
			return nil, ErrPlugin
		}
		manifest = new(bytes.Buffer)
		return manifest, nil
	}
	var jars []*bytes.Buffer
	root := ""
	remaining := int64(maxLibraries)
	bundle := func(name string, dir bool, n int64) (io.Writer, error) {
		parts := strings.Split(strings.TrimSuffix(name, "/"), "/")
		if root == "" {
			root = parts[0]
		}
		if parts[0] != root || (!dir && len(parts) < 2) {
			return nil, ErrPlugin
		}
		if dir || len(parts) != 3 || parts[1] != "lib" || !strings.HasSuffix(parts[2], ".jar") {
			return nil, nil
		}
		if len(jars) >= 128 || n < 22 || n > remaining {
			return nil, ErrPlugin
		}
		remaining -= n
		jar := new(bytes.Buffer)
		jars = append(jars, jar)
		return jar, nil
	}
	admit := descriptor
	if c.Extension == ".zip" {
		admit = bundle
	}
	seen, err := ziparchive.Inspect(ctx, input, size, limits, admit)
	if err != nil {
		return Plugin{}, err
	}
	for _, jar := range jars {
		limits.Files -= seen.Files
		limits.ExpandedBytes -= seen.ExpandedBytes
		seen, err = ziparchive.Inspect(ctx, bytes.NewReader(jar.Bytes()), int64(jar.Len()), limits, descriptor)
		if err != nil {
			return Plugin{}, err
		}
	}
	if manifest == nil {
		return Plugin{}, ErrPlugin
	}
	return parseDescriptor(manifest.Bytes(), c)
}

// Only direct children of idea-plugin bind a release. Ignore implementation
// details and nested extension metadata. Reject ambiguous or indirect fields.
func parseDescriptor(raw []byte, c Coordinate) (Plugin, error) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	depth, roots := 0, 0
	p := Plugin{Coordinate: c}
	seen := map[string]bool{}
	field := ""
	optional := false
	var text strings.Builder
	for count := 0; count < 16384; count++ {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 || roots != 1 || !seen["id"] || !seen["version"] || !p.Valid() {
				return Plugin{}, ErrPlugin
			}
			return p, nil
		}
		if err != nil {
			return Plugin{}, ErrPlugin
		}
		switch v := t.(type) {
		case xml.Directive:
			return Plugin{}, ErrPlugin
		case xml.ProcInst:
			if count != 0 || v.Target != "xml" {
				return Plugin{}, ErrPlugin
			}
		case xml.StartElement:
			depth++
			if depth > 48 || len(v.Attr) > 128 || field != "" || v.Name.Space == "http://www.w3.org/2001/XInclude" {
				return Plugin{}, ErrPlugin
			}
			if depth == 1 {
				roots++
				if roots > 1 || v.Name != (xml.Name{Local: "idea-plugin"}) {
					return Plugin{}, ErrPlugin
				}
			}
			if depth != 2 {
				continue
			}
			switch v.Name.Local {
			case "id", "version", "idea-version", "depends", "name":
				field = v.Name.Local
				optional = false
				if seen[field] && field != "depends" || v.Name.Space != "" {
					return Plugin{}, ErrPlugin
				}
				seen[field] = true
				text.Reset()
				attrs := map[string]bool{}
				for _, a := range v.Attr {
					if (field != "idea-version" && field != "depends") || a.Name.Space != "" || attrs[a.Name.Local] || a.Value == "" {
						return Plugin{}, ErrPlugin
					}
					attrs[a.Name.Local] = true
					if field == "depends" {
						switch a.Name.Local {
						case "optional":
							if a.Value != "true" && a.Value != "false" {
								return Plugin{}, ErrPlugin
							}
							optional = a.Value == "true"
						case "config-file": // The optional descriptor is never loaded.
						default:
							return Plugin{}, ErrPlugin
						}
						continue
					}
					switch a.Name.Local {
					case "since-build":
						p.Since = a.Value
					case "until-build":
						p.Until = a.Value
					default:
						return Plugin{}, ErrPlugin
					}
				}
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(v)) != 0 {
				return Plugin{}, ErrPlugin
			}
			if field != "" {
				if text.Len()+len(v) > 512 {
					return Plugin{}, ErrPlugin
				}
				text.Write(v)
			}
		case xml.EndElement:
			if depth == 2 && field != "" {
				value := strings.TrimSpace(text.String())
				if field == "id" && value != c.ID || field == "version" && value != c.Version || field == "idea-version" && value != "" {
					return Plugin{}, ErrPlugin
				}
				switch field {
				case "name":
					if value == "" {
						return Plugin{}, ErrPlugin
					}
					p.Name = value
				case "depends":
					if !ValidID(value) {
						return Plugin{}, ErrPlugin
					}
					if !optional && !strings.HasPrefix(value, "com.intellij.modules.") {
						if len(p.Depends) == 64 {
							return Plugin{}, ErrPlugin
						}
						p.Depends = append(p.Depends, value)
					}
				}
				field = ""
			}
			depth--
		}
	}
	return Plugin{}, ErrPlugin
}
