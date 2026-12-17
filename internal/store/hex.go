// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"ctlplne.dev/cratectl/internal/hex"
	"github.com/jackc/pgx/v5"
)

// Hosted Hex repositories (ADR 0145) serve a registry the customer builds
// and signs with `mix hex.registry build`: tarballs, the public key, and
// the signed names, versions and packages/NAME resources. cratectl never
// signs. Each signed resource was verified against the repository's public
// key at publication and is served only while that key is current; a
// package resource names only stored tarballs with matching checksums, and
// versions and names list only stored packages.
const (
	HexFormat       = "hex"
	HexMedia        = "application/octet-stream"
	hexMetadataSize = 1 << 20
)

// HexResource is a stored Hex resource's metadata.
type HexResource struct {
	Kind            string              `json:"hex_kind"`
	Name            string              `json:"name,omitempty"`
	Version         string              `json:"version,omitempty"`
	Repository      string              `json:"repository,omitempty"`
	PublicKeySHA256 string              `json:"public_key_sha256,omitempty"`
	Releases        map[string]string   `json:"releases,omitempty"`
	Packages        map[string][]string `json:"packages,omitempty"`
	Validated       bool                `json:"hex_validated"`
}

// ValidateHexArtifact checks a stored Hex reference.
func ValidateHexArtifact(a Artifact) error {
	kind, name, version, ok := hex.Kind(a.Path)
	var m HexResource
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.MediaType != HexMedia || len(a.Metadata) > hexMetadataSize || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.Kind != kind {
		return ErrConflict
	}
	switch kind {
	case "tarball":
		if m.Name != name || m.Version != version || a.Size > hex.MaxTarballBytes {
			return ErrConflict
		}
	case "public_key":
		if a.Size > hex.MaxPublicKey {
			return ErrConflict
		}
	default:
		if !uploadDigest.MatchString(m.PublicKeySHA256) || m.Repository == "" || a.Size > hex.MaxRegistryBytes || (kind == "package" && m.Name != name) {
			return ErrConflict
		}
	}
	return nil
}

// HexPublicKeyArtifact reads a hosted repository's current public key.
func (s *Store) HexPublicKeyArtifact(ctx context.Context, i Identity, repo string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != HexFormat {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = hexMetadataSize
		a, err = readArtifact(ctx, tx, repo, "public_key", false, budget)
		return err
	})
	return a, err
}

func hexStored(ctx context.Context, tx pgx.Tx, repo, path string) (Artifact, HexResource, error) {
	var a Artifact
	var m HexResource
	if err := notDeletedInTx(ctx, tx, repo, path); err != nil {
		return a, m, err
	}
	err := tx.QueryRow(ctx, `SELECT path,digest,size,media_type,metadata FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata)
	if err == nil {
		err = json.Unmarshal(a.Metadata, &m)
	}
	return a, m, err
}

// PublishHex commits a verified Hex resource. Tarballs are immutable; the
// public key (administrators only) and signed resources replace their
// previous version.
func (s *Store) PublishHex(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateHexArtifact(a); err != nil {
		return err
	}
	var m HexResource
	json.Unmarshal(a.Metadata, &m)
	if m.Kind == "public_key" && i.Role != "admin" {
		return ErrDenied
	}
	group, err := s.hexGroupPublication(ctx, i, repo)
	if err != nil {
		return err
	}
	if group && (i.Role != "admin" || (m.Kind != "public_key" && m.Kind != "names" && m.Kind != "versions")) {
		return ErrDenied
	}
	mutate := func(fn func(pgx.Tx) (any, int, error)) error {
		_, err := s.MutateRepository(ctx, i, repo, "", "", "hex.resource.published", fn)
		return err
	}
	if group {
		// A group's own index is not repository content subject to
		// publication policy; it is the administrator's signed view.
		mutate = func(fn func(pgx.Tx) (any, int, error)) error {
			_, err := s.Mutate(ctx, i, "", "", "hex.group_index.published", fn)
			return err
		}
	}
	err = mutate(func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != HexFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return nil, 0, ErrConflict
		}
		event := map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "kind": m.Kind}
		var members []string
		if r.Mode == "group" {
			g, _, err := hostedGroupInTx(ctx, tx, i, repo, HexFormat, r.SourceRevision)
			if err != nil {
				return nil, 0, err
			}
			members = g.Settings.Members
		}
		if m.Kind == "tarball" {
			if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
				return nil, 0, err
			}
			return event, 201, nil
		}
		if m.Kind != "public_key" {
			key, _, err := hexStored(ctx, tx, repo, "public_key")
			if err != nil || key.Digest != m.PublicKeySHA256 {
				return nil, 0, fmt.Errorf("%w: the resource is not signed with the repository's current public key", ErrConflict)
			}
		}
		switch m.Kind {
		case "package":
			for version, checksum := range m.Releases {
				tarball, _, err := hexStored(ctx, tx, repo, hex.TarballPath(m.Name, version))
				if err != nil || tarball.Digest != checksum {
					return nil, 0, fmt.Errorf("%w: publish %s first; the signed checksum must match it", ErrConflict, hex.TarballPath(m.Name, version))
				}
			}
		case "versions", "names":
			for name, versions := range m.Packages {
				pkg, err := hexPackageFor(ctx, tx, repo, members, name, m.PublicKeySHA256)
				if err != nil || pkg.Repository != m.Repository {
					return nil, 0, fmt.Errorf("%w: publish packages/%s first, signed with the same key", ErrConflict, name)
				}
				if m.Kind == "versions" {
					listed := slices.Clone(versions)
					held := []string{}
					for v := range pkg.Releases {
						held = append(held, v)
					}
					slices.Sort(listed)
					slices.Sort(held)
					if !slices.Equal(listed, held) {
						return nil, 0, fmt.Errorf("%w: versions lists other releases of %s than packages/%s", ErrConflict, name, name)
					}
				}
			}
		}
		sequence, err := nextEventSequence(ctx, tx, i)
		if err != nil {
			return nil, 0, err
		}
		replacement, err := prepareReferenceReplacement(ctx, tx, i, repo, a.Path, a.Digest, sequence)
		if err != nil {
			return nil, 0, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata) VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(tenant,repository,path) DO UPDATE SET digest=excluded.digest,size=excluded.size,media_type=excluded.media_type,metadata=excluded.metadata,
decision=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.decision ELSE 'unassessed' END,
created_at=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.created_at ELSE now() END`,
			i.Tenant, repo, a.Path, a.Digest, a.Size, a.MediaType, a.Metadata); err != nil {
			return nil, 0, err
		}
		if err = enqueueIntegrity(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		if replacement != nil {
			event["reference_replacement"] = replacement
		}
		return event, 201, nil
	})
	return err
}

// HexResourceFor reads a stored resource for serving: a signed resource is
// served only while it was verified with the current public key.
func (s *Store) HexResourceFor(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != HexFormat {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = hexMetadataSize
		if a, err = readArtifact(ctx, tx, repo, path, r.RequireReview, budget); err != nil {
			return err
		}
		if err := ValidateHexArtifact(a); err != nil {
			return err
		}
		var m HexResource
		json.Unmarshal(a.Metadata, &m)
		if m.Kind == "package" || m.Kind == "versions" || m.Kind == "names" {
			key, _, err := hexStored(ctx, tx, repo, "public_key")
			if err != nil || key.Digest != m.PublicKeySHA256 {
				return fmt.Errorf("%w: the registry was signed with a replaced key; rebuild and republish it", ErrConflict)
			}
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return a, err
}

// ValidateHexProxyArtifact accepts a Hex proxy's cached upstream resource.
func ValidateHexProxyArtifact(a Artifact) error {
	kind, _, _, ok := hex.ProxyKind(a.Path)
	limit := int64(hex.MaxRegistryBytes)
	switch kind {
	case "tarball":
		limit = hex.MaxTarballBytes
	case "keys":
		limit = hex.MaxKeyListBytes
	}
	if !ok || kind == "public_key" || !uploadDigest.MatchString(a.Digest) || a.Size < 0 || a.MediaType != HexMedia || a.Size > limit {
		return ErrConflict
	}
	return nil
}

// hexGroupPublication reports whether repo is a Hex group, whose
// administrator publishes only its own public_key, names and versions.
func (s *Store) hexGroupPublication(ctx context.Context, i Identity, repo string) (bool, error) {
	group := false
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		group = err == nil && r.Format == HexFormat && r.Mode == "group"
		return err
	})
	return group, err
}

// hexPackageFor finds packages/NAME in a hosted repository or, for a
// group, in the first member holding it, signed with key.
func hexPackageFor(ctx context.Context, tx pgx.Tx, repo string, members []string, name, key string) (HexResource, error) {
	sources := members
	if len(sources) == 0 {
		sources = []string{repo}
	}
	for _, source := range sources {
		_, pkg, err := hexStored(ctx, tx, source, "packages/"+name)
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrDeleted) {
			continue
		}
		if err != nil {
			return pkg, err
		}
		if pkg.PublicKeySHA256 != key {
			return pkg, ErrConflict
		}
		return pkg, nil
	}
	return HexResource{}, ErrNotFound
}

// HexGroupResource reads a Hex group's file: its own public_key, names and
// versions, or packages/NAME and tarballs from the first member holding
// them. Signed files must be signed with the group's current key.
func (s *Store) HexGroupResource(ctx context.Context, i Identity, group, path string, groupRevision int64) (Artifact, Repository, error) {
	var a Artifact
	var owner Repository
	kind, _, _, ok := hex.Kind(path)
	if !ok {
		return a, owner, ErrNotFound
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := hostedGroupInTx(ctx, tx, i, group, HexFormat, groupRevision)
		if err != nil {
			return err
		}
		key, _, err := hexStored(ctx, tx, group, "public_key")
		if err != nil {
			return fmt.Errorf("%w: the group's administrator has not published its public_key", ErrConflict)
		}
		candidates := g.Settings.Members
		if kind == "public_key" || kind == "names" || kind == "versions" {
			candidates = []string{group}
			sources = map[string]Repository{group: g}
		}
		for _, name := range candidates {
			source := sources[name]
			budget := repositoryReadBudget(source)
			budget.sqlMetadataBytes = hexMetadataSize
			found, err := readArtifact(ctx, tx, name, path, g.RequireReview || source.RequireReview, budget)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if err := ValidateHexArtifact(found); err != nil {
				return err
			}
			var m HexResource
			json.Unmarshal(found.Metadata, &m)
			if (kind == "package" || kind == "names" || kind == "versions") && m.PublicKeySHA256 != key.Digest {
				return fmt.Errorf("%w: the file is not signed with the group's current key", ErrConflict)
			}
			a, owner = found, source
			return nil
		}
		return ErrNotFound
	})
	return a, owner, err
}
