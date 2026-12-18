// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sort"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// ErrNoObjectStore reports tiering without an object store to hold bytes.
var ErrNoObjectStore = errors.New("storage tiering requires an object store")

// TierCandidate is a local object old enough to leave the local tier.
type TierCandidate struct {
	Digest string    `json:"digest"`
	Size   int64     `json:"size"`
	Stored time.Time `json:"stored_at"`
}

// LocalTierCandidates lists up to limit local objects stored (or last
// restored) before cutoff, oldest first (ADR 0136).
func (s *Local) LocalTierCandidates(tenant string, cutoff time.Time, limit int) ([]TierCandidate, error) {
	if s.remote == nil {
		return nil, ErrNoObjectStore
	}
	root, _, err := s.tenantRoot(tenant)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []TierCandidate{}, nil
		}
		return nil, err
	}
	defer root.Close()
	out := []TierCandidate{}
	err = fs.WalkDir(root.FS(), "sha256", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fs.SkipDir
			}
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() || !digestName.MatchString(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.ModTime().Before(cutoff) {
			out = append(out, TierCandidate{Digest: d.Name(), Size: info.Size(), Stored: info.ModTime().UTC()})
		}
		if len(out) > 4*limit+1000 {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Stored.Before(out[b].Stored) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// EvictLocal removes a local copy only after the object store confirms it
// holds the object at the expected size; reads restore it on demand.
func (s *Local) EvictLocal(ctx context.Context, tenant string, c TierCandidate) (bool, error) {
	if s.remote == nil {
		return false, ErrNoObjectStore
	}
	want := c.Size
	if s.sealing != nil {
		want = crypt.EnvelopeSize(c.Size, s.sealing.Current)
	}
	stored, err := s.remote.Head(ctx, s.remote.Key(tenant, c.Digest))
	// Sealed copies may use an older key's envelope size.
	if err != nil || !(stored == want || s.sealing != nil && stored > c.Size) {
		// Not confirmed in the object store: keep the local copy.
		return false, nil
	}
	f, err := s.Open(tenant, c.Digest)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	info, err := f.Stat()
	name := f.Name()
	f.Close()
	if err != nil || info.Size() != c.Size || info.ModTime().After(c.Stored) {
		// Stored again since it was listed: it is hot.
		return false, nil
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// HasRemote reports whether an object store holds this store's copies.
func (s *Local) HasRemote() bool { return s.remote != nil }

// LocalCopy describes an object's local copy, if it has one. It never
// restores a copy from the object store.
func (s *Local) LocalCopy(tenant, digest string) (TierCandidate, bool) {
	if !digestName.MatchString(digest) {
		return TierCandidate{}, false
	}
	f, err := s.Open(tenant, digest)
	if err != nil {
		return TierCandidate{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return TierCandidate{}, false
	}
	return TierCandidate{Digest: digest, Size: info.Size(), Stored: info.ModTime().UTC()}, true
}
