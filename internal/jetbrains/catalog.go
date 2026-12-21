// SPDX-License-Identifier: BUSL-1.1
package jetbrains

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/upstream"
)

const (
	MaxCatalogBytes   = 4 << 20
	MaxCatalogEntries = 10000
)

var checksum = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Remote retains only the path relative to the configured origin. An
// upstream may give a digest in its URL or a sha256 attribute. Arbitrary
// queries and redirects never reach the transport.
type Remote struct {
	Plugin
	Relative string `json:"relative"`
	Digest   string `json:"digest"`
	QueryPin bool   `json:"query_pin,omitempty"`
}

func (r Remote) Valid() bool {
	return r.Plugin.Valid() && checksum.MatchString(r.Digest) && upstream.SafePath(r.Relative) && strings.HasSuffix(r.Relative, r.Extension)
}

func (r Remote) Binds(p Plugin) bool {
	return r.Coordinate == p.Coordinate && r.Since == p.Since && r.Until == p.Until && (r.Name == "" || r.Name == p.Name) && (len(r.Depends) == 0 || slices.Equal(r.Depends, p.Depends))
}

func (r *Remote) bindURL(base, raw string) bool {
	if len(raw) > 2048 || !strings.HasSuffix(base, "/") || !strings.HasPrefix(raw, base) || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawPath != "" || u.ForceQuery {
		return false
	}
	relative, q, has := strings.Cut(strings.TrimPrefix(raw, base), "?")
	if has {
		pin, ok := strings.CutPrefix(q, "sha256=")
		if !ok || !checksum.MatchString(pin) || (r.Digest != "" && r.Digest != pin) {
			return false
		}
		r.QueryPin, r.Digest = true, pin
	}
	if len(relative) < 5 {
		return false
	}
	r.Extension = relative[len(relative)-4:]
	r.Relative = relative
	return r.Valid()
}

// ParseCatalog handles the simple updatePlugins.xml format. Parse direct
// fields only, reject duplicate IDs, and keep no upstream markup. Text in
// optional descriptions and change notes is ignored.
func ParseCatalog(ctx context.Context, raw []byte, base string, limit int) (map[string]Remote, error) {
	if len(raw) == 0 || len(raw) > MaxCatalogBytes || limit < 1 {
		return nil, ErrPlugin
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	entries := map[string]Remote{}
	ids := map[string]bool{}
	depth, roots := 0, 0
	var item Remote
	var address, field string
	var body strings.Builder
	var seen map[string]bool
	for count := 0; count < 250000; count++ {
		if count%128 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 || roots != 1 || len(entries) == 0 {
				return nil, ErrPlugin
			}
			return entries, nil
		}
		if err != nil {
			return nil, ErrPlugin
		}
		switch v := tok.(type) {
		case xml.Directive:
			return nil, ErrPlugin
		case xml.ProcInst:
			if count != 0 || v.Target != "xml" {
				return nil, ErrPlugin
			}
		case xml.StartElement:
			depth++
			if v.Name.Space != "" || depth > 3 || len(v.Attr) > 16 {
				return nil, ErrPlugin
			}
			attrs := map[string]string{}
			for _, a := range v.Attr {
				if a.Name.Space != "" || a.Value == "" || attrs[a.Name.Local] != "" {
					return nil, ErrPlugin
				}
				attrs[a.Name.Local] = a.Value
			}
			switch depth {
			case 1:
				roots++
				if roots != 1 || v.Name.Local != "plugins" || len(attrs) != 0 {
					return nil, ErrPlugin
				}
			case 2:
				if v.Name.Local != "plugin" || len(entries) >= min(limit, MaxCatalogEntries) || ids[attrs["id"]] {
					return nil, ErrPlugin
				}
				item = Remote{}
				item.ID, item.Version, address, item.Digest = attrs["id"], attrs["version"], attrs["url"], attrs["sha256"]
				if !ValidID(item.ID) || !number.MatchString(item.Version) || address == "" {
					return nil, ErrPlugin
				}
				ids[item.ID] = true
				seen = map[string]bool{}
			case 3:
				field = v.Name.Local
				if field != "depends" && seen[field] {
					return nil, ErrPlugin
				}
				seen[field] = true
				body.Reset()
				switch field {
				case "idea-version":
					item.Since, item.Until = attrs["since-build"], attrs["until-build"]
					if item.Since == "" || len(attrs) > 2 || len(attrs) == 2 && item.Until == "" {
						return nil, ErrPlugin
					}
				case "name", "depends", "description", "change-notes", "vendor":
				default:
					return nil, ErrPlugin
				}
			}
		case xml.CharData:
			if depth < 3 {
				if len(bytes.TrimSpace(v)) != 0 {
					return nil, ErrPlugin
				}
			} else if field == "depends" || field == "name" || field == "idea-version" {
				if body.Len()+len(v) > 512 {
					return nil, ErrPlugin
				}
				body.Write(v)
			}
		case xml.EndElement:
			if depth == 3 {
				text := strings.TrimSpace(body.String())
				switch field {
				case "name":
					item.Name = text
				case "depends":
					if len(item.Depends) >= 64 {
						return nil, ErrPlugin
					}
					item.Depends = append(item.Depends, text)
				case "idea-version":
					if text != "" {
						return nil, ErrPlugin
					}
				}
			}
			if depth == 2 {
				if !item.bindURL(base, address) {
					return nil, ErrPlugin
				}
				entries[item.Path()] = item
			}
			depth--
		}
	}
	return nil, ErrPlugin
}
