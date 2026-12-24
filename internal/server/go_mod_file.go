// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
)

var errGoModUnverified = errors.New("the checksum database did not confirm this go.mod")

// goTileCache keeps full tiles of checksum databases. A full tile never
// changes, and one check of a public database reads about ten of them. Tiles
// are added only after a check that used them succeeded, and each check
// verifies them again against the signed tree.
type goTileCache struct {
	sync.Mutex
	tiles map[string][]byte
}

// goTileLimit bounds the cache to 16 MiB: a full tile has 8 KiB.
const goTileLimit = 2048

func (c *goTileCache) get(key string) []byte {
	c.Lock()
	defer c.Unlock()
	return c.tiles[key]
}

func (c *goTileCache) add(tiles map[string][]byte) {
	c.Lock()
	defer c.Unlock()
	if c.tiles == nil || len(c.tiles)+len(tiles) > goTileLimit {
		c.tiles = map[string][]byte{}
	}
	for key, data := range tiles {
		c.tiles[key] = data
	}
}

func goTileScope(i store.Identity, authority *store.GoChecksumAuthority) string {
	return i.Tenant + "\x00" + authority.Endpoint.URL + "\x00" + authority.VerifierKey + "\x00/"
}

// serveGoMod answers with a version's go.mod alone, if policy leaves nothing to
// decide about the version (ADR 0250). It reports false without an answer if
// the version itself must be read, which then also explains any failure.
func (s *Server) serveGoMod(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c gomodule.Coordinate) bool {
	ctx := r.Context()
	names := []string{repo.Name}
	if repo.Mode == "group" {
		var err error
		if names, err = s.DB.GroupPathMembers(ctx, i, repo.Name, c.Prefix()+".mod"); err != nil || repo.RequireReview {
			return false
		}
	}
	var admissions []store.NativeAdmission
	for _, name := range names {
		source, err := s.DB.GoModFileSource(ctx, i, name, c)
		if err != nil {
			return false
		}
		if source.Mode == "hosted" {
			continue
		}
		resolved, err := s.resolveProxy(ctx, i, source, store.GoModFilePath(c), forceRefresh(r))
		admissions = append(admissions, resolved.admissions...)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false
		}
		a := resolved.artifact
		file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
		if err != nil {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(file, gomodule.MaxGoMod+1))
		file.Close()
		if err != nil || int64(len(data)) != a.Size {
			return false
		}
		current, err := s.DB.GoModFileSelection(ctx, i, repo.Name, repo.SourceRevision, source.Name, source.SourceRevision, c, admissions...)
		if err != nil || current.Digest != a.Digest {
			return false
		}
		w.Header().Set("X-Cratectl-Cache", resolved.cache)
		w.Header().Set("X-Cratectl-Repository", source.Name)
		w.Header().Set("ETag", `"sha256:`+a.Digest+`"`)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Checksum-Sha256", a.Digest)
		http.ServeContent(w, r, "go.mod", a.Created, bytes.NewReader(data))
		return true
	}
	return false
}

// fetchGoModFile fetches one go.mod and has the checksum database confirm it.
func (s *Server) fetchGoModFile(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) (store.RetrievalResult, error) {
	c, ok := store.ParseGoModFilePath(lease.Path)
	if !ok || repo.Format != "go" || repo.Mode != "proxy" || repo.Name != lease.Repository || repo.SourceRevision != lease.SourceRevision || repo.Settings.Upstream == nil || repo.Settings.GoChecksumAuthority == nil || s.Blobs == nil {
		return store.RetrievalResult{}, store.ErrGoModuleUnvalidated
	}
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	checkpoint, err := s.DB.GoModuleChecksumCheckpoint(ctx, i, repo.Name, repo.SourceRevision)
	if err != nil {
		return store.RetrievalResult{}, err
	}
	endpoint, err := s.goSource(i, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{}, err
	}
	object, data, fresh, stale, err := s.fetchGoRepresentation(ctx, i, repo, endpoint, c.Prefix()+".mod", min(s.NativeMetadataBytes, gomodule.MaxGoMod), true)
	if err != nil {
		return store.RetrievalResult{}, err
	}
	file, err := store.NewGoModFile(c, data, checkpoint.KeyDigest)
	if err != nil {
		return store.RetrievalResult{}, err
	}
	if err := s.checkGoModSum(ctx, i, repo, file, checkpoint.Checkpoint); err != nil {
		if ctx.Err() != nil {
			return store.RetrievalResult{}, ctx.Err()
		}
		// Reading the version checks again and keeps the evidence.
		return store.RetrievalResult{}, errGoModUnverified
	}
	metadata, err := json.Marshal(file)
	if err != nil {
		return store.RetrievalResult{}, err
	}
	return store.RetrievalResult{Status: http.StatusOK, Object: &object, Metadata: metadata, MediaType: store.GoModFileMedia, FreshSeconds: fresh, StaleSeconds: stale, GoMod: &file}, nil
}

func (s *Server) checkGoModSum(ctx context.Context, i store.Identity, repo store.Repository, file store.GoModFile, checkpoint []byte) error {
	authority := repo.Settings.GoChecksumAuthority
	endpoint, err := s.goSource(i, authority.Endpoint)
	if err != nil {
		return err
	}
	scope := goTileScope(i, authority)
	var lock sync.Mutex
	used := map[string][]byte{}
	read := func(ctx context.Context, path string, limit int64) ([]byte, error) {
		full := strings.HasPrefix(path, "/tile/") && !strings.Contains(path, ".p/")
		if full {
			if data := s.goTiles.get(scope + path[1:]); data != nil {
				return data, nil
			}
		}
		response, err := goChecksumGet(ctx, endpoint, strings.TrimPrefix(path, "/"))
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
		encoding := response.Header.Get("Content-Encoding")
		if err != nil || response.StatusCode != http.StatusOK || int64(len(data)) > limit || encoding != "" && encoding != "identity" {
			return nil, crypt.ErrGoChecksumAuthority
		}
		if full {
			lock.Lock()
			used[scope+path[1:]] = data
			lock.Unlock()
		}
		return data, nil
	}
	if err := crypt.CheckGoModSum(ctx, file.Module, file.Version, file.Hash, crypt.GoSumDBSnapshot{VerifierKey: authority.VerifierKey, Checkpoint: checkpoint}, read); err != nil {
		return err
	}
	lock.Lock()
	defer lock.Unlock()
	s.goTiles.add(used)
	return nil
}
