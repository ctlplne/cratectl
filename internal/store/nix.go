// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/nix"
	"github.com/jackc/pgx/v5"
)

// Hosted, group and proxy Nix binary caches (ADR 0130). NAR files are
// stored under nar/ and admitted only when their bytes have the SHA-256 their
// name encodes; a publisher-signed .narinfo is admitted only after the NAR
// it names, and is served only while that NAR is consumable.
const (
	NixFormat    = "nix"
	NixInfoMedia = "text/x-nix-narinfo"
	NixNarMedia  = "application/x-nix-nar"
)

// NixInfo is a stored .narinfo's metadata. References are the store paths
// the narinfo names as its references, by base name; narinfos stored before
// they were recorded have none, so retention cannot know what they need
// (ADR 0214).
type NixInfo struct {
	StorePath  string   `json:"store_path"`
	NarPath    string   `json:"nar_path"`
	FileSHA256 string   `json:"file_sha256"`
	Validated  bool     `json:"nix_validated"`
	References []string `json:"references"`
}

// nixInfoMetadataLimit bounds a stored narinfo's metadata, whose references
// a narinfo of at most nix.MaxNarInfoBytes names.
const nixInfoMetadataLimit = 128 << 10

// maxNixReferences bounds the references one narinfo records.
const maxNixReferences = 4096

// ValidateNixArtifact checks a stored .narinfo or NAR reference.
func ValidateNixArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if digest, ok := nix.NarDigest(a.Path); ok {
		if a.MediaType != NixNarMedia || a.Digest != digest || a.Size > nix.MaxNarBytes {
			return ErrConflict
		}
		return nil
	}
	hash, ok := nix.NarInfoPath(a.Path)
	var m NixInfo
	if !ok || a.MediaType != NixInfoMedia || a.Size > nix.MaxNarInfoBytes || len(a.Metadata) > nixInfoMetadataLimit || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated ||
		len(m.References) > maxNixReferences {
		return ErrConflict
	}
	for _, ref := range m.References {
		if !nix.ValidReference(ref) {
			return ErrConflict
		}
	}
	if digest, ok := nix.NarDigest(m.NarPath); !ok || digest != m.FileSHA256 || len(m.StorePath) < 44 || m.StorePath[11:43] != hash {
		return ErrConflict
	}
	return nil
}

// PublishNix commits a NAR, or a .narinfo whose NAR the repository already
// holds with the named SHA-256 and size; hosted caches only.
func (s *Store) PublishNix(ctx context.Context, i Identity, repo string, a Artifact, fileSize int64) error {
	if err := ValidateNixArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "nix.object.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != NixFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if a.MediaType == NixInfoMedia {
			var m NixInfo
			json.Unmarshal(a.Metadata, &m)
			var digest string
			var size int64
			err := tx.QueryRow(ctx, `SELECT digest,size FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, m.NarPath).Scan(&digest, &size)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && (digest != m.FileSHA256 || size != fileSize) {
				return nil, 0, ErrConflict
			}
			if err != nil {
				return nil, 0, err
			}
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// NixNarInfo reads HASH.narinfo from a hosted cache or the first group
// member holding it, and only while its NAR is consumable there too. A
// member holding the narinfo owns the store path: when its narinfo or NAR is
// withheld the path is absent from the group, as Nix expects of a missing
// path, rather than served from a lower member's copy (ADR 0094).
func (s *Store) NixNarInfo(ctx context.Context, i Identity, repo, hash string, groupRevision int64) (Artifact, Repository, error) {
	var a Artifact
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != NixFormat {
			return ErrConflict
		}
		sources := map[string]Repository{r.Name: r}
		names := []string{r.Name}
		groupReview := false
		if r.Mode == "group" {
			g, members, err := hostedGroupInTx(ctx, tx, i, repo, NixFormat, groupRevision)
			if err != nil {
				return err
			}
			sources, names, groupReview = members, g.Settings.Members, g.RequireReview
		} else if r.Mode != "hosted" {
			return ErrConflict
		}
		for _, name := range names {
			source := sources[name]
			review := groupReview || source.RequireReview
			budget := repositoryReadBudget(source)
			budget.sqlMetadataBytes = nixInfoMetadataLimit
			// A missing narinfo leaves the path to the next member. A denied
			// one is absent from the cache: Nix then asks its next
			// substituter, as it does for any 404.
			info, err := readArtifact(ctx, tx, name, hash+".narinfo", review, budget)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if errors.Is(err, ErrDenied) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if err := ValidateNixArtifact(info); err != nil {
				return err
			}
			var m NixInfo
			json.Unmarshal(info.Metadata, &m)
			if _, err := readArtifact(ctx, tx, name, m.NarPath, review, repositoryReadBudget(source)); err != nil {
				if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDenied) {
					return ErrNotFound
				}
				return err
			}
			a, owner = info, source
			return nil
		}
		return ErrNotFound
	})
	return a, owner, err
}

// NixGroupNar reads a NAR from the first group member holding it.
func (s *Store) NixGroupNar(ctx context.Context, i Identity, group, path string, groupRevision int64) (Artifact, Repository, error) {
	return s.groupMemberArtifact(ctx, i, group, NixFormat, path, groupRevision, nixInfoMetadataLimit, ValidateNixArtifact)
}

// NixProxyKind classifies a proxy path: "narinfo" or "nar".
func NixProxyKind(p string) (string, bool) {
	if _, ok := nix.NarInfoPath(p); ok {
		return "narinfo", true
	}
	_, ok := nix.NarDigest(p)
	return "nar", ok
}

// ValidateNixProxyArtifact accepts a proxy's cached .narinfo or NAR.
func ValidateNixProxyArtifact(a Artifact) error {
	kind, ok := NixProxyKind(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if kind == "nar" {
		digest, _ := nix.NarDigest(a.Path)
		if a.MediaType != NixNarMedia || a.Digest != digest || a.Size > nix.MaxNarBytes {
			return ErrConflict
		}
		return nil
	}
	if a.MediaType != NixInfoMedia || a.Size > nix.MaxNarInfoBytes {
		return ErrConflict
	}
	return nil
}

// nixReferencedInTx reports whether a hosted cache still needs a narinfo's
// store path: another live narinfo references it, or one records no
// references, so what it needs is unknown. Retention retires no such path,
// so it never breaks a kept path's closure (ADR 0214).
func nixReferencedInTx(ctx context.Context, tx pgx.Tx, repo, path string) (bool, error) {
	var storePath string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(left(metadata->>'store_path',300),'') FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&storePath); err != nil {
		return false, err
	}
	base, ok := strings.CutPrefix(storePath, "/nix/store/")
	if !ok || !nix.ValidReference(base) {
		return true, nil
	}
	var referenced bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.repository=$1 AND a.media_type=$2 AND a.path<>$3 AND NOT `+retentionRetired+`
 AND ((a.metadata->'references') ? $4 OR jsonb_typeof(a.metadata->'references') IS DISTINCT FROM 'array'))`, repo, NixInfoMedia, path, base).Scan(&referenced)
	return referenced, err
}
