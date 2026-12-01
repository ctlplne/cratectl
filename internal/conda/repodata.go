// SPDX-License-Identifier: BUSL-1.1
package conda

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const MaxRepodataBytes = 8 << 20

var ErrRepodata = errors.New("invalid or unsupported Conda upstream repodata")
var proxySHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)
var proxyMD5 = regexp.MustCompile(`^[a-f0-9]{32}$`)

// ProxyCatalogRecord binds one upstream native filename to an expected
// original archive digest. The package metadata is retained as source
// context; archive bytes still require independent inspection and admission.
type ProxyCatalogRecord struct {
	Path    string  `json:"path"`
	Package Package `json:"package"`
	Size    int64   `json:"size"`
	SHA256  string  `json:"sha256"`
	MD5     string  `json:"md5"`
}

func (r ProxyCatalogRecord) Valid() bool {
	c, ok := ParsePath(r.Path)
	return ok && c.Path() == r.Path && r.Package.ValidFor(c) && r.Size > 0 && r.Size <= MaxArchiveBytes &&
		proxySHA256.MatchString(r.SHA256) && proxyMD5.MatchString(r.MD5)
}

type proxyRepodataRecord struct {
	Package `json:",inline"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	MD5     string `json:"md5"`
}

type proxyRepodata struct {
	Info struct {
		Subdir  string `json:"subdir"`
		BaseURL string `json:"base_url"`
	} `json:"info"`
	Subdir  string                         `json:"subdir"`
	Version int                            `json:"repodata_version"`
	Legacy  map[string]proxyRepodataRecord `json:"packages"`
	Modern  map[string]proxyRepodataRecord `json:"packages.conda"`
	Removed []string                       `json:"removed"`
}

// ParseProxyRepodata admits a bounded, checksum-bearing plain repodata view
// for one configured subdirectory. It ignores unknown metadata extensions,
// but never adopts an origin-provided package base URL as download authority.
func ParseProxyRepodata(ctx context.Context, data []byte, subdir string, limit int, byteLimit int64) ([]ProxyCatalogRecord, error) {
	if !ValidSubdir(subdir) || limit < 1 || byteLimit < 1 || int64(len(data)) > min(byteLimit, MaxRepodataBytes) {
		return nil, ErrRepodata
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return []ProxyCatalogRecord{}, nil
	}
	if trimmed[0] != '{' {
		return nil, ErrRepodata
	}
	var source proxyRepodata
	if json.Unmarshal(data, &source) != nil || source.Info.BaseURL != "" ||
		(source.Info.Subdir != "" && source.Info.Subdir != subdir) ||
		(source.Subdir != "" && source.Subdir != subdir) ||
		(source.Version != 0 && source.Version != 1) ||
		len(source.Legacy)+len(source.Modern)+len(source.Removed) > min(limit, 10000) {
		return nil, ErrRepodata
	}
	entries := make([]ProxyCatalogRecord, 0, len(source.Legacy)+len(source.Modern))
	seen := make(map[string]bool, len(source.Legacy)+len(source.Modern)+len(source.Removed))
	for _, bucket := range []struct {
		items  map[string]proxyRepodataRecord
		modern bool
	}{{source.Legacy, false}, {source.Modern, true}} {
		for filename, record := range bucket.items {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			path := subdir + "/" + filename
			coordinate, ok := ParsePath(path)
			if !ok || coordinate.Modern != bucket.modern || seen[path] {
				return nil, ErrRepodata
			}
			seen[path] = true
			if record.Package.Subdir == "" {
				record.Package.Subdir = subdir
			}
			entry := ProxyCatalogRecord{Path: path, Package: record.Package, Size: record.Size,
				SHA256: strings.ToLower(record.SHA256), MD5: strings.ToLower(record.MD5)}
			if !entry.Valid() {
				return nil, ErrRepodata
			}
			entries = append(entries, entry)
		}
	}
	for _, filename := range source.Removed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := subdir + "/" + filename
		if _, ok := ParsePath(path); !ok || seen[path] {
			return nil, ErrRepodata
		}
		seen[path] = true
	}
	slices.SortFunc(entries, func(a, b ProxyCatalogRecord) int { return cmp.Compare(a.Path, b.Path) })
	return entries, nil
}
