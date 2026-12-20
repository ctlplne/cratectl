// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/bazelreg"
	"github.com/jackc/pgx/v5"
)

// Hosted Bazel module registries (ADR 0112) store one source archive per
// module version; its metadata carries the archive's own MODULE.bazel.
const (
	BazelFormat       = "bazel"
	BazelArchiveMedia = "application/gzip"
	// BazelPatchMedia is a hosted version's patch file (ADR 0211).
	BazelPatchMedia = "text/x-diff"
)

// BazelModule is a stored archive's registry metadata. Patches are the
// version's patch files the archive sealed when it was published, each with
// its sha256- integrity, and PatchStrip the components source.json tells
// Bazel to strip from their paths.
type BazelModule struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	ModuleFile  string            `json:"module_file"`
	StripPrefix string            `json:"strip_prefix"`
	Validated   bool              `json:"archive_validated"`
	Patches     map[string]string `json:"patches,omitempty"`
	PatchStrip  int               `json:"patch_strip,omitempty"`
}

// BazelPatch is a stored patch file's metadata.
type BazelPatch struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Patch     string `json:"patch"`
	Validated bool   `json:"patch_validated"`
}

// ValidateBazelPatchArtifact checks a stored patch reference: at its
// version's patch path, within the patch bound, with metadata naming it.
func ValidateBazelPatchArtifact(a Artifact) (BazelPatch, error) {
	var patch BazelPatch
	c, name, ok := bazelreg.ParsePatchPath(a.Path)
	if !ok || a.MediaType != BazelPatchMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > bazelreg.MaxPatchBytes ||
		len(a.Metadata) > 4096 || json.Unmarshal(a.Metadata, &patch) != nil || !patch.Validated ||
		patch.Name != c.Name || patch.Version != c.Version || patch.Patch != name {
		return BazelPatch{}, ErrConflict
	}
	return patch, nil
}

// ValidBazelFile reports whether a is a hosted module archive or patch.
func ValidBazelFile(a Artifact) bool {
	if _, _, ok := bazelreg.ParsePatchPath(a.Path); ok {
		_, err := ValidateBazelPatchArtifact(a)
		return err == nil
	}
	_, err := ValidateBazelArtifact(a)
	return err == nil
}

// ValidateBazelArtifact checks a stored archive reference and its metadata.
func ValidateBazelArtifact(a Artifact) (BazelModule, error) {
	var m BazelModule
	c, ok := bazelreg.ParseArchivePath(a.Path)
	if !ok || a.MediaType != BazelArchiveMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > bazelreg.MaxArchiveBytes ||
		len(a.Metadata) > 2*bazelreg.MaxModuleFileBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated ||
		m.Name != c.Name || m.Version != c.Version || m.StripPrefix == "" || strings.ContainsAny(m.StripPrefix, "/\\\x00") || len(m.ModuleFile) > bazelreg.MaxModuleFileBytes {
		return BazelModule{}, ErrConflict
	}
	if name, version, ok := bazelreg.DeclaredModule([]byte(m.ModuleFile)); !ok || name != c.Name || version != c.Version {
		return BazelModule{}, ErrConflict
	}
	if len(m.Patches) > bazelreg.MaxPatches || m.PatchStrip < 0 || m.PatchStrip > bazelreg.MaxPatchStrip || m.PatchStrip > 0 && len(m.Patches) == 0 {
		return BazelModule{}, ErrConflict
	}
	for name, integrity := range m.Patches {
		if _, ok := bazelreg.IntegrityDigest(integrity); !ok || !bazelreg.ValidPatchName(name) {
			return BazelModule{}, ErrConflict
		}
	}
	return m, nil
}

// PublishBazelPatch commits a patch file for a version that is not yet
// published: publishing the version's archive seals the patches uploaded
// before it (ADR 0211). The same bytes are accepted again. Other bytes, a
// new patch for a published version and a patch beyond the bound conflict.
func (s *Store) PublishBazelPatch(ctx context.Context, i Identity, repo string, a Artifact) error {
	patch, err := ValidateBazelPatchArtifact(a)
	if err != nil {
		return err
	}
	c := bazelreg.Coordinate{Name: patch.Name, Version: patch.Version}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "bazel.patch.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != BazelFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := notDeletedInTx(ctx, tx, repo, a.Path); err != nil {
			return nil, 0, err
		}
		var stored string
		err = tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, a.Path).Scan(&stored)
		switch {
		case err == nil && stored == a.Digest:
			return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
		case err == nil:
			return nil, 0, ErrConflict
		case !errors.Is(err, pgx.ErrNoRows):
			return nil, 0, err
		}
		var published bool
		var patches int
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2),
 (SELECT count(*) FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$3))`, repo, bazelreg.ArchivePath(c), bazelreg.PatchPath(c, "")).Scan(&published, &patches); err != nil {
			return nil, 0, err
		}
		if published {
			return nil, 0, ErrBazelVersionSealed
		}
		if patches >= bazelreg.MaxPatches {
			return nil, 0, ErrMetadataLimit
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// ErrBazelVersionSealed refuses a new patch for a version whose archive is
// published: the archive sealed the version's patches.
var ErrBazelVersionSealed = errors.New("bazel module version is published")

// bazelPatchesInTx reads every stored patch of a version, whatever its
// state, as the integrity its archive seals.
func bazelPatchesInTx(ctx context.Context, tx pgx.Tx, repo string, c bazelreg.Coordinate) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT left(path,2049),left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=4096 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) ORDER BY path LIMIT $3`, repo, bazelreg.PatchPath(c, ""), bazelreg.MaxPatches+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	patches := map[string]string{}
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
			return nil, err
		}
		patch, err := ValidateBazelPatchArtifact(a)
		integrity, ok := bazelreg.Integrity(a.Digest)
		if err != nil || !ok || len(patches) == bazelreg.MaxPatches {
			return nil, ErrConflict
		}
		patches[patch.Patch] = integrity
	}
	return patches, rows.Err()
}

// BazelPatches reads a version's sealed patches from a hosted repository,
// each under current decisions, review (the repository's, or a group's
// too) and lifecycle, with the bytes the archive sealed. A patch that is
// missing, denied, unreviewed, deleted or changed withholds the version.
func (s *Store) BazelPatches(ctx context.Context, i Identity, repo string, groupReview bool, c bazelreg.Coordinate, m BazelModule) (map[string]Artifact, error) {
	out := map[string]Artifact{}
	if len(m.Patches) == 0 {
		return out, nil
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		clear(out)
		r, err := bazelRepositoryInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		for name, integrity := range m.Patches {
			digest, ok := bazelreg.IntegrityDigest(integrity)
			a, err := readArtifact(ctx, tx, repo, bazelreg.PatchPath(c, name), r.RequireReview || groupReview, repositoryReadBudget(r))
			if err != nil {
				return err
			}
			if _, err := ValidateBazelPatchArtifact(a); err != nil || !ok || a.Digest != digest {
				return ErrNotFound
			}
			out[name] = a
		}
		return nil
	})
	return out, err
}

// PublishBazelModule commits one immutable module version, sealing the
// patches uploaded for it before, with patchStrip, into its metadata.
func (s *Store) PublishBazelModule(ctx context.Context, i Identity, repo string, a Artifact, patchStrip int) error {
	m, err := ValidateBazelArtifact(a)
	if err != nil || len(m.Patches) != 0 || patchStrip < 0 || patchStrip > bazelreg.MaxPatchStrip {
		return ErrConflict
	}
	c := bazelreg.Coordinate{Name: m.Name, Version: m.Version}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "bazel.module.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != BazelFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := notDeletedInTx(ctx, tx, repo, a.Path); err != nil {
			return nil, 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, a.Path).Scan(&exists); err != nil {
			return nil, 0, err
		}
		if exists {
			return nil, 0, ErrConflict
		}
		sealed := m
		if sealed.Patches, err = bazelPatchesInTx(ctx, tx, repo, c); err != nil {
			return nil, 0, err
		}
		if len(sealed.Patches) == 0 {
			sealed.Patches = nil
		}
		sealed.PatchStrip = patchStrip
		published := a
		if published.Metadata, err = json.Marshal(sealed); err != nil {
			return nil, 0, err
		}
		if _, err := ValidateBazelArtifact(published); err != nil {
			return nil, 0, err
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{published}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size, "patches": len(sealed.Patches)}, 201, nil
	})
	return err
}

func bazelRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return r, err
	}
	if r.Format != BazelFormat || r.Mode != "hosted" {
		return r, ErrConflict
	}
	return r, nil
}

// BazelVersions lists a module's versions whose archives are consumable under
// current decisions, review and lifecycle.
func (s *Store) BazelVersions(ctx context.Context, i Identity, repo, name string, limit int) ([]string, error) {
	if !bazelreg.ValidName(name) || limit < 1 {
		return nil, ErrNotFound
	}
	versions := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := bazelRepositoryInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,2049) FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $5`,
			repo, "archives/"+name+"/", BazelArchiveMedia, r.RequireReview, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			c, ok := bazelreg.ParseArchivePath(p)
			if !ok || c.Name != name {
				continue
			}
			if len(versions) >= limit {
				return ErrMetadataLimit
			}
			versions = append(versions, c.Version)
		}
		return rows.Err()
	})
	return versions, err
}

// BazelModuleArchive reads a consumable version's archive and metadata.
func (s *Store) BazelModuleArchive(ctx context.Context, i Identity, repo string, c bazelreg.Coordinate) (Artifact, BazelModule, error) {
	var a Artifact
	var m BazelModule
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := bazelRepositoryInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = 2 * bazelreg.MaxModuleFileBytes
		a, err = readArtifact(ctx, tx, repo, bazelreg.ArchivePath(c), r.RequireReview, budget)
		if err != nil {
			return err
		}
		m, err = ValidateBazelArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, m, err
}

// bazelGroupOwner returns the member that owns a module name in a group: its
// explicit namespace owner, or else the first hosted member holding any
// archive of it, whatever that archive's state (ADR 0113). Proxy members are
// consulted by the server only for modules no hosted member holds, so a
// remote never shadows a private module.
func bazelGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	prefix := "archives/" + name + "/"
	for _, member := range MembersForPath(group, prefix) {
		if sources[member].Mode != "hosted" {
			continue
		}
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, prefix, BazelArchiveMedia).Scan(&holds); err != nil {
			return "", err
		}
		if holds {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// BazelGroupVersions lists the owning member's consumable versions under the
// group's and the owner's review policy.
func (s *Store) BazelGroupVersions(ctx context.Context, i Identity, group, name string, groupRevision int64, limit int) ([]string, error) {
	if !bazelreg.ValidName(name) || limit < 1 {
		return nil, ErrNotFound
	}
	versions := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, BazelFormat, groupRevision, true)
		if err != nil {
			return err
		}
		owner, err := bazelGroupOwner(ctx, tx, i, g, sources, name)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,2049) FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $5`,
			owner, "archives/"+name+"/", BazelArchiveMedia, g.RequireReview || sources[owner].RequireReview, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			if c, ok := bazelreg.ParseArchivePath(p); ok && c.Name == name {
				if len(versions) >= limit {
					return ErrMetadataLimit
				}
				versions = append(versions, c.Version)
			}
		}
		return rows.Err()
	})
	return versions, err
}

// BazelGroupArchive reads a version's archive from the module's owner under
// the group's and the owner's review policy.
func (s *Store) BazelGroupArchive(ctx context.Context, i Identity, group string, c bazelreg.Coordinate, groupRevision int64) (Artifact, BazelModule, Repository, error) {
	var a Artifact
	var m BazelModule
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, BazelFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := bazelGroupOwner(ctx, tx, i, g, sources, c.Name)
		if err != nil {
			return err
		}
		owner = sources[name]
		budget := repositoryReadBudget(owner)
		budget.sqlMetadataBytes = 2 * bazelreg.MaxModuleFileBytes
		a, err = readArtifact(ctx, tx, name, bazelreg.ArchivePath(c), g.RequireReview || owner.RequireReview, budget)
		if err != nil {
			return err
		}
		m, err = ValidateBazelArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, m, owner, err
}

// BazelYankKey is the artifact property that yanks a module version: set on
// its source archive, its value is the reason metadata.json gives under
// yanked_versions. Bazel then refuses the version unless a build allows it
// with --allow_yanked_versions.
const BazelYankKey = "bazel.yanked"

func bazelYankedInTx(ctx context.Context, tx pgx.Tx, repo, name string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT left(path,2049),left(value,1024) FROM cratectl.artifact_properties
WHERE repository=$1 AND starts_with(path,$2) AND key=$3 ORDER BY path LIMIT 10001`, repo, "archives/"+name+"/", BazelYankKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	yanked := map[string]string{}
	for rows.Next() {
		var p, reason string
		if err := rows.Scan(&p, &reason); err != nil {
			return nil, err
		}
		if len(yanked) == 10000 {
			return nil, ErrMetadataLimit
		}
		if c, ok := bazelreg.ParseArchivePath(p); ok && c.Name == name {
			if reason == "" {
				reason = "yanked"
			}
			yanked[c.Version] = reason
		}
	}
	return yanked, rows.Err()
}

// BazelYanked reads the yanked versions of one module in a hosted registry.
func (s *Store) BazelYanked(ctx context.Context, i Identity, repo, name string) (map[string]string, error) {
	var yanked map[string]string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := bazelRepositoryInTx(ctx, tx, i, repo); err != nil {
			return err
		}
		var err error
		yanked, err = bazelYankedInTx(ctx, tx, repo, name)
		return err
	})
	return yanked, err
}

// BazelGroupYanked reads the yanked versions the module's owning member
// records.
func (s *Store) BazelGroupYanked(ctx context.Context, i Identity, group, name string, groupRevision int64) (map[string]string, error) {
	var yanked map[string]string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, BazelFormat, groupRevision, true)
		if err != nil {
			return err
		}
		owner, err := bazelGroupOwner(ctx, tx, i, g, sources, name)
		if err != nil {
			return err
		}
		yanked, err = bazelYankedInTx(ctx, tx, owner, name)
		return err
	})
	return yanked, err
}

// BazelGroupProxies lists the proxy members a Bazel group may consult for a
// module, in member order, each read under the requester's own grant. A
// namespace owner confines the module to one member, so a name pinned to a
// hosted member never falls through to a proxy.
func (s *Store) BazelGroupProxies(ctx context.Context, i Identity, group, name string, groupRevision int64) ([]Repository, error) {
	var out []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, BazelFormat, groupRevision, true)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(g, "archives/"+name+"/") {
			if sources[member].Mode == "proxy" {
				out = append(out, sources[member])
			}
		}
		return nil
	})
	return out, err
}
