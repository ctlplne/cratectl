// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"golang.org/x/mod/semver"
)

// VS Code's default gallery manifest defines the query operation,
// numeric filters and flags. Only the service's own assets are returned.
const (
	GalleryPath      = "_apis/public/gallery/"
	QueryPath        = GalleryPath + "extensionquery"
	MaxQueryBytes    = 128 << 10
	latestOnly       = 0x200
	latestPerChannel = 0x10000
)

var ErrQuery = errors.New("unsupported extension gallery query")

type filter struct {
	Criteria []struct {
		Type  int    `json:"filterType"`
		Value string `json:"value"`
	} `json:"criteria"`
	Page  int `json:"pageNumber"`
	Size  int `json:"pageSize"`
	Sort  int `json:"sortBy"`
	Order int `json:"sortOrder"`
}

type Query struct {
	page, size, sort, order      int
	flags                        uint32
	names, ids, tags, categories map[string]bool
	text                         string
	featured                     bool
}

func LatestQuery(id string) (Query, error) {
	if !ValidID(id) {
		return Query{}, ErrQuery
	}
	return Query{page: 1, size: 1, names: map[string]bool{strings.ToLower(id): true}, flags: latestPerChannel}, nil
}

func ParseQuery(raw []byte) (Query, error) {
	var req struct {
		Filters []filter `json:"filters"`
		Flags   uint32   `json:"flags"`
		Assets  []string `json:"assetTypes"`
	}
	if len(raw) > MaxQueryBytes || json.Unmarshal(raw, &req, json.RejectUnknownMembers(true)) != nil || len(req.Filters) != 1 || len(req.Assets) > 64 {
		return Query{}, ErrQuery
	}
	f := req.Filters[0]
	if len(f.Criteria) > 128 || f.Page < 0 || f.Page > 10000 || f.Size < 0 || f.Size > 200 || f.Order < 0 || f.Order > 2 {
		return Query{}, ErrQuery
	}
	switch f.Sort {
	case 0, 1, 2, 3, 4, 6, 10, 12:
	default:
		return Query{}, ErrQuery
	}
	if f.Size == 0 {
		f.Size = 50
	}
	q := Query{page: max(1, f.Page), size: f.Size, sort: f.Sort, order: f.Order, flags: req.Flags,
		names: map[string]bool{}, ids: map[string]bool{}, categories: map[string]bool{}, tags: map[string]bool{}}
	for _, item := range f.Criteria {
		if !validText(item.Value, 256) {
			return Query{}, ErrQuery
		}
		v := strings.ToLower(strings.TrimSpace(item.Value))
		switch item.Type {
		case 1:
			if v == "" {
				return Query{}, ErrQuery
			}
			q.tags[v] = true
		case 4:
			if len(v) != 36 {
				return Query{}, ErrQuery
			}
			q.ids[v] = true
		case 5:
			if v == "" {
				return Query{}, ErrQuery
			}
			q.categories[v] = true
		case 7:
			if !ValidID(v) {
				return Query{}, ErrQuery
			}
			q.names[v] = true
		case 8:
			if item.Value != Target {
				return Query{}, ErrQuery
			}
		case 9:
			q.featured = true
		case 10:
			if q.text != "" {
				return Query{}, ErrQuery
			}
			q.text = v
		case 12:
			if v != "4096" {
				return Query{}, ErrQuery
			}
		default:
			return Query{}, ErrQuery
		}
	}
	return q, nil
}

// Stable opaque IDs let clients return to the same extension on updates.
// Only the public type and canonical identifier contribute to the UUID.
func GalleryID(kind, name string) string {
	h := crypt.Digest([]byte("cratectl.vsix." + kind + "\n" + strings.ToLower(name)))
	return h[:8] + "-" + h[8:12] + "-8" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

type Entry struct {
	Extension
	Digest  string
	Created time.Time
}

type Result struct {
	Versions           []Entry
	Published, Updated time.Time
}

func (q Query) matches(e Entry) bool {
	if q.featured {
		return false
	}
	if len(q.names)+len(q.ids) > 0 && !q.names[e.ID] && !q.ids[GalleryID("extension", e.ID)] {
		return false
	}
	has := func(filters map[string]bool, values []string) bool {
		return len(filters) == 0 || slices.ContainsFunc(values, func(value string) bool { return filters[strings.ToLower(value)] })
	}
	if !has(q.tags, e.Tags) || !has(q.categories, e.Categories) {
		return false
	}
	if q.text == "" {
		return true
	}
	haystack := strings.ToLower(strings.Join([]string{e.ID, e.DisplayName, e.Description, strings.Join(e.Tags, " ")}, " "))
	return strings.Contains(haystack, q.text)
}

// Select operates only on the authorized, bounded store snapshot. Count
// extensions after filtering and before paging, never raw package rows.
func (q Query) Select(ctx context.Context, eligible []Entry) ([]Result, int, error) {
	if q.page < 1 || q.size < 1 {
		return nil, 0, ErrQuery
	}
	groups := map[string][]Entry{}
	for _, e := range eligible {
		groups[e.ID] = append(groups[e.ID], e)
	}
	matches := make([]Result, 0, len(groups))
	for _, versions := range groups {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		slices.SortFunc(versions, func(a, b Entry) int { return semver.Compare("v"+b.Version, "v"+a.Version) })
		if !q.matches(versions[0]) {
			continue
		}
		r := Result{Published: versions[0].Created, Updated: versions[0].Created}
		var stable, preview bool
		for _, e := range versions {
			if e.Created.Before(r.Published) {
				r.Published = e.Created
			}
			if e.Created.After(r.Updated) {
				r.Updated = e.Created
			}
			if q.flags&latestPerChannel != 0 {
				if e.PreRelease && preview || !e.PreRelease && stable {
					continue
				}
				if e.PreRelease {
					preview = true
				} else {
					stable = true
				}
			} else if q.flags&latestOnly != 0 && len(r.Versions) > 0 {
				continue
			}
			r.Versions = append(r.Versions, e)
		}
		matches = append(matches, r)
	}
	slices.SortFunc(matches, func(a, b Result) int {
		x, y := a.Versions[0], b.Versions[0]
		var n int
		switch q.sort {
		case 1:
			n = a.Updated.Compare(b.Updated)
		case 2:
			n = cmp.Compare(strings.ToLower(cmp.Or(x.DisplayName, x.Name)), strings.ToLower(cmp.Or(y.DisplayName, y.Name)))
		case 3:
			n = cmp.Compare(strings.ToLower(x.Publisher), strings.ToLower(y.Publisher))
		case 10:
			n = a.Published.Compare(b.Published)
		}
		if q.order == 2 || q.order == 0 && (q.sort == 1 || q.sort == 10) {
			n = -n
		}
		if n == 0 {
			return cmp.Compare(x.ID, y.ID)
		}
		return n
	})
	start := min(len(matches), (q.page-1)*q.size)
	return matches[start:min(len(matches), start+q.size)], len(matches), nil
}
