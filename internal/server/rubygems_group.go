// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
)

// rubyGemsGroupVia carries the group a proxy member answers a request
// through, so the group's review applies to what the proxy lists and serves.
type rubyGemsGroupVia struct{}

// rubyGemsGroupFromProxy answers the parts of a group's read surface that
// involve proxy members (ADR 0098): once the group has any, the source probe
// that selects the compact index, the merged versions index and the
// dependency API; and the info file of a name no hosted member owns, from the
// first proxy member whose upstream lists it. It reports whether it answered.
func (s *Server) rubyGemsGroupFromProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, request string) bool {
	ctx := r.Context()
	switch {
	case request == "" || request == "versions" || request == "api/v1/dependencies" || request == "api/v1/dependencies.json":
		names, err := s.DB.RubyGemsGroupIndex(ctx, i, group.Name, group.SourceRevision, s.NativeVersionLimit)
		if err != nil {
			respondErr(w, err)
			return true
		}
		if len(names.Proxies) == 0 {
			return false
		}
		switch request {
		case "":
			// As for a proxy, RubyGems then reads the compact index, which
			// covers the proxy members; the Marshal indexes list only gems
			// the hosted members hold.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "private, no-cache")
			_, _ = io.WriteString(w, "cratectl RubyGems group: compact index at versions and info/NAME\n")
		case "versions":
			s.rubyGemsGroupVersions(w, r, i, group, names)
		default:
			s.rubyGemsGroupDependencies(w, r, i, group, names, strings.HasSuffix(request, ".json"))
		}
		return true
	case strings.HasPrefix(request, "info/"):
		name := strings.TrimPrefix(request, "info/")
		owned, proxies, err := s.DB.RubyGemsGroupRoute(ctx, i, group.Name, name, group.SourceRevision)
		if errors.Is(err, store.ErrNotFound) || err == nil && owned {
			return false
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		for _, proxy := range proxies {
			listed, _, err := s.rubyGemsProxyReleases(ctx, i, proxy, name, forceRefresh(r))
			if errors.Is(err, store.ErrNotFound) || err == nil && len(listed) == 0 {
				continue
			}
			if err != nil {
				respondErr(w, err)
				return true
			}
			s.rubyGemsProxy(w, r.WithContext(context.WithValue(ctx, rubyGemsGroupVia{}, group)), i, proxy, request)
			return true
		}
	}
	return false
}

// rubyGemsGroupVersions serves the versions index of a group with proxy
// members: the header and lines of the first proxy member's upstream index,
// then each later proxy member's lines, keeping only names that no hosted
// member owns, that the namespace owners leave to that proxy and that no
// earlier proxy listed; then the hosted members' lines. Bundler fetches info
// files only for names this index lists. The body is generated twice, once
// for its length and MD5 ETag and once to send, so an upstream index of up to
// 64 MiB never sits in memory; ranges are not offered, so a client that asks
// for one receives the whole index.
func (s *Server) rubyGemsGroupVersions(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, names store.RubyGemsGroupNames) {
	ctx := r.Context()
	entries, err := s.rubyGemsEntries(ctx, i, group, "")
	if err != nil {
		respondErr(w, err)
		return
	}
	hosted, _ := rubyGemsVersionLines(entries)
	indexes := make([]store.Artifact, 0, len(names.Proxies))
	for _, proxy := range names.Proxies {
		resolved, err := s.resolveProxy(ctx, i, proxy, store.RubyGemsProxyVersionsPath, forceRefresh(r))
		if err == nil {
			_, err = s.guardResolved(ctx, i, resolved)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		indexes = append(indexes, resolved.artifact)
	}
	generate := func(out io.Writer) error {
		var claimed map[string]string
		if len(indexes) > 1 {
			claimed = map[string]string{}
		}
		for k, a := range indexes {
			file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
			if err != nil {
				return err
			}
			proxy := names.Proxies[k].Name
			err = rubygem.FilterVersionsIndex(file, out, k == 0, func(name string) bool {
				if claimed != nil {
					if holder, ok := claimed[name]; ok && holder != proxy {
						return false
					}
				}
				if !names.ProxyMayServe(proxy, name) {
					return false
				}
				if claimed != nil {
					claimed[name] = proxy
				}
				return true
			})
			file.Close()
			if err != nil {
				return err
			}
		}
		_, err := io.WriteString(out, hosted)
		return err
	}
	sum := crypt.CompatibilityHash("md5")
	counted := &rubyGemsCounter{w: sum}
	if err := generate(counted); err != nil {
		respondErr(w, err)
		return
	}
	etag := `"` + hex.EncodeToString(sum.Sum(nil)) + `"`
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	for candidate := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		if candidate = strings.TrimPrefix(strings.TrimSpace(candidate), "W/"); candidate == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Length", strconv.FormatInt(counted.n, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		// The index was readable a moment ago; a failure now leaves the body
		// short of its declared length, which the client detects.
		_ = generate(w)
	}
}

// rubyGemsCounter counts the bytes written through it.
type rubyGemsCounter struct {
	w io.Writer
	n int64
}

func (c *rubyGemsCounter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// rubyGemsGroupDependencies answers the legacy dependency API of a group with
// proxy members: each name from its hosted owner, or else from the first proxy
// member that may serve it and lists releases of it.
func (s *Server) rubyGemsGroupDependencies(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, names store.RubyGemsGroupNames, asJSON bool) {
	query, ok := rubyGemsDependencyQuery(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	via := context.WithValue(ctx, rubyGemsGroupVia{}, group)
	var specs []rubygem.Spec
	for _, name := range query {
		if !rubygem.ValidName(name) {
			continue
		}
		if names.OwnedByHosted(name) {
			entries, err := s.rubyGemsEntries(ctx, i, group, name)
			if err != nil {
				respondErr(w, err)
				return
			}
			for _, entry := range entries {
				specs = append(specs, entry.Spec)
			}
			continue
		}
		for _, proxy := range names.Proxies {
			if !names.ProxyMayServe(proxy.Name, name) {
				continue
			}
			listed, _, err := s.rubyGemsProxyReleases(via, i, proxy, name, forceRefresh(r))
			if errors.Is(err, store.ErrNotFound) || err == nil && len(listed) == 0 {
				continue
			}
			if err != nil {
				respondErr(w, err)
				return
			}
			for _, release := range listed {
				specs = append(specs, release.Entry.Spec(name))
			}
			break
		}
	}
	s.writeRubyGemsDependencies(w, r, specs, asJSON)
}

// rubyGemsGroupProxyArchive resolves gems/FILE.gem of a group from a proxy
// member, reading FILE as each candidate name that no hosted member owns,
// under the group's policy as well as the proxy's. ok is false when no proxy
// member serves it.
func (s *Server) rubyGemsGroupProxyArchive(ctx context.Context, i store.Identity, group store.Repository, path string) (resolvedArtifact, store.RubyGem, bool, error) {
	file, ok := strings.CutPrefix(path, rubygem.GemDirectory)
	if !ok {
		return resolvedArtifact{}, store.RubyGem{}, false, nil
	}
	via := context.WithValue(ctx, rubyGemsGroupVia{}, group)
	for _, tuple := range rubygem.ArchiveCandidates(file) {
		owned, proxies, err := s.DB.RubyGemsGroupRoute(ctx, i, group.Name, tuple.Name, group.SourceRevision)
		if errors.Is(err, store.ErrNotFound) || err == nil && owned {
			continue
		}
		if err != nil {
			return resolvedArtifact{}, store.RubyGem{}, true, err
		}
		for _, proxy := range proxies {
			resolved, found, err := s.rubyGemsProxyRelease(via, i, proxy, tuple, false)
			if err != nil {
				return resolved, store.RubyGem{}, true, err
			}
			if !found {
				continue
			}
			rubyGemsThroughGroup(via, &resolved)
			// The group's policy applies at once, as for a hosted owner's
			// release, and again when the archive is served.
			current, err := s.guardResolved(ctx, i, resolved)
			if err == nil && current.Digest != resolved.artifact.Digest {
				err = store.ErrConflict
			}
			var gem store.RubyGem
			if err == nil {
				gem, err = store.ValidateRubyGemsProxyArchive(current)
			}
			return resolved, gem, true, err
		}
	}
	return resolvedArtifact{}, store.RubyGem{}, false, nil
}
