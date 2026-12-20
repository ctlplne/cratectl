// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
)

// A RubyGems proxy's versions index leaves out the releases its info files
// withhold for what it holds (ADR 0217), so stock gem's search, which reads
// the index, lists what the proxy would install. The filtered index is a
// function of the stored upstream index and the withheld releases; its
// digest and size are remembered for each pair, so the representation
// digest precedes the body, and the body is streamed from the stored index
// for each request.

// maxRubyGemsFilteredIndexes bounds the remembered filtered indexes; the
// cache starts over when it is full.
const maxRubyGemsFilteredIndexes = 256

type rubyGemsFilteredIndex struct {
	digest []byte
	size   int64
}

type rubyGemsVersionsCache struct {
	mu      sync.Mutex
	indexes map[string]rubyGemsFilteredIndex
}

func (c *rubyGemsVersionsCache) get(key string) (rubyGemsFilteredIndex, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	index, ok := c.indexes[key]
	return index, ok
}

func (c *rubyGemsVersionsCache) put(key string, index rubyGemsFilteredIndex) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.indexes == nil || len(c.indexes) >= maxRubyGemsFilteredIndexes {
		c.indexes = map[string]rubyGemsFilteredIndex{}
	}
	c.indexes[key] = index
}

// rubyGemsWithheldKey identifies a withheld set: its gem names and releases
// in order.
func rubyGemsWithheldKey(withheld map[string]map[string]bool) string {
	hash := crypt.SHA256()
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for name := range withheld {
			if !yield(name) {
				return
			}
		}
	}) {
		releases := make([]string, 0, len(withheld[name]))
		for release := range withheld[name] {
			releases = append(releases, release)
		}
		slices.Sort(releases)
		_, _ = io.WriteString(hash, name+" "+strings.Join(releases, ",")+"\n")
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// countingWriter counts what it passes on.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// skippingWriter discards the first skip bytes it is given.
type skippingWriter struct {
	w    io.Writer
	skip int64
}

func (s *skippingWriter) Write(p []byte) (int, error) {
	total := len(p)
	if s.skip >= int64(len(p)) {
		s.skip -= int64(len(p))
		return total, nil
	}
	p = p[s.skip:]
	s.skip = 0
	if _, err := s.w.Write(p); err != nil {
		return 0, err
	}
	return total, nil
}

// withholdRubyGemsVersions streams the stored upstream index through the
// filter into out.
func (s *Server) withholdRubyGemsVersions(ctx context.Context, i store.Identity, index store.Artifact, withheld map[string]map[string]bool, out io.Writer) error {
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, index.Digest, index.Size)
	if err != nil {
		return err
	}
	defer f.Close()
	return rubygem.WithholdVersionsIndex(f, out, withheld)
}

// openEndedRange reads a single open-ended byte range, bytes=N-, the form
// compact index clients send to append to a cached index.
func openEndedRange(header string) (int64, bool) {
	start, ok := strings.CutPrefix(header, "bytes=")
	start, ok2 := strings.CutSuffix(start, "-")
	n, err := strconv.ParseInt(start, 10, 64)
	return n, ok && ok2 && err == nil && n >= 0
}

// serveRubyGemsWithheldVersions serves a proxy's versions index without the
// releases it withholds. A range other than bytes=N- is ignored and the
// whole index sent, as HTTP allows.
func (s *Server) serveRubyGemsWithheldVersions(w http.ResponseWriter, r *http.Request, i store.Identity, resolved resolvedArtifact, withheld map[string]map[string]bool) {
	ctx := r.Context()
	key := resolved.artifact.Digest + " " + rubyGemsWithheldKey(withheld)
	filtered, ok := s.rubyGemsFiltered.get(key)
	if !ok {
		hash := crypt.SHA256()
		counter := &countingWriter{w: hash}
		if err := s.withholdRubyGemsVersions(ctx, i, resolved.artifact, withheld, counter); err != nil {
			respondErr(w, err)
			return
		}
		filtered = rubyGemsFilteredIndex{digest: hash.Sum(nil), size: counter.n}
		s.rubyGemsFiltered.put(key, filtered)
	}
	// Re-check policy and the stored index immediately before committing
	// headers, as every served artifact is.
	if current, err := s.guardResolved(ctx, i, resolved); err != nil || current.Digest != resolved.artifact.Digest {
		if err == nil {
			err = store.ErrConflict
		}
		respondErr(w, err)
		return
	}
	etag := `"sha256:` + hex.EncodeToString(filtered.digest) + `"`
	w.Header().Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(filtered.digest)+":")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("X-Cratectl-Repository", resolved.source.Name)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	start := int64(0)
	status := http.StatusOK
	if n, ranged := openEndedRange(r.Header.Get("Range")); ranged {
		if n >= filtered.size {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(filtered.size, 10))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		start, status = n, http.StatusPartialContent
		w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(n, 10)+"-"+strconv.FormatInt(filtered.size-1, 10)+"/"+strconv.FormatInt(filtered.size, 10))
	}
	w.Header().Set("Content-Length", strconv.FormatInt(filtered.size-start, 10))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	// The headers are sent; a failure now can only end the response early,
	// which the client's digest check detects.
	_ = s.withholdRubyGemsVersions(ctx, i, resolved.artifact, withheld, &skippingWriter{w: w, skip: start})
}
