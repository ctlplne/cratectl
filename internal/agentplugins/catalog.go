// SPDX-License-Identifier: BUSL-1.1
package agentplugins

import (
	"context"
	"encoding/json/v2"
	"net/url"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/upstream"
)

const (
	MaxCatalogBytes   = 4 << 20
	MaxCatalogEntries = 10000
)

var checksum = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Remote is one plugin release a remote marketplace lists for a harness. It
// keeps only the path below the configured directory and the digest its URL
// pins, never the URL itself.
type Remote struct {
	Coordinate
	Details
	Harness  string `json:"harness,omitempty"`
	Relative string `json:"relative"`
	Digest   string `json:"digest"`
}

func ValidHarness(name string) bool {
	switch name {
	case "", "claude", "codex", "cursor", "vscode":
		return true
	}
	return false
}

func (r Remote) Valid() bool {
	return r.Coordinate.Valid() && ValidHarness(r.Harness) && checksum.MatchString(r.Digest) &&
		upstream.SafePath(r.Relative) && strings.HasSuffix(r.Relative, ".zip") &&
		validText(r.Description, 4096) && validText(r.Author, 256)
}

// Binds reports whether the archive holds the listed release. The archive
// must serve the harness that lists it, and what the listing says about it
// must be what the archive's own descriptor says.
func (r Remote) Binds(p Plugin) bool {
	d, ok := p.For(r.Harness)
	return ok && r.Coordinate == p.Coordinate && (r.Description == "" || r.Description == d.Description) && (r.Author == "" || r.Author == d.Author)
}

func (r *Remote) bindURL(base, raw string) bool {
	if len(raw) > 2048 || !strings.HasSuffix(base, "/") || !strings.HasPrefix(raw, base) || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawPath != "" {
		return false
	}
	relative, pin, ok := strings.Cut(strings.TrimPrefix(raw, base), "?sha256=")
	r.Relative, r.Digest = relative, pin
	return ok && r.Valid()
}

// ParseCatalog reads a marketplace document whose every plugin names one
// archive below base with its SHA-256. A listing that cannot be bound to
// exact bytes, such as a Git or a relative source, refuses the document:
// leaving it out silently would misreport what the marketplace offers.
func ParseCatalog(ctx context.Context, raw []byte, base, harness string, limit int) (map[string]Remote, error) {
	if len(raw) == 0 || len(raw) > MaxCatalogBytes || limit < 1 || !ValidHarness(harness) {
		return nil, ErrPlugin
	}
	var document struct {
		Plugins *[]struct {
			Coordinate
			Description string `json:"description"`
			Author      struct {
				Name string `json:"name"`
			} `json:"author"`
			Source struct {
				Type string `json:"source"`
				URL  string `json:"url"`
			} `json:"source"`
		} `json:"plugins"`
	}
	if json.Unmarshal(raw, &document) != nil || document.Plugins == nil || len(*document.Plugins) > min(limit, MaxCatalogEntries) {
		return nil, ErrPlugin
	}
	entries := make(map[string]Remote, len(*document.Plugins))
	names := make(map[string]bool, len(*document.Plugins))
	for n, p := range *document.Plugins {
		if n%128 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r := Remote{Coordinate: p.Coordinate, Details: Details{Description: p.Description, Author: p.Author.Name}, Harness: harness}
		if p.Source.Type != "url" || names[p.Name] || !r.bindURL(base, p.Source.URL) {
			return nil, ErrPlugin
		}
		names[p.Name] = true
		entries[r.Path()] = r
	}
	return entries, nil
}
