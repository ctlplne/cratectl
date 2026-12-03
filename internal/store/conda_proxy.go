// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

const CondaProxyCatalogMedia = "application/vnd.cratectl.conda.catalog+json"

func CondaProxyCatalogPath(subdir string) string { return "conda-catalog/" + subdir }

// The catalog digest is part of every advertised archive URL. A refreshed
// catalog therefore cannot silently change the bytes behind an old URL.
func CondaProxyPinnedPath(catalogDigest, nativePath string) (string, bool) {
	if !uploadDigest.MatchString(catalogDigest) {
		return "", false
	}
	coordinate, ok := conda.ParsePath(nativePath)
	if !ok || coordinate.Path() != nativePath {
		return "", false
	}
	return "snapshots/" + catalogDigest + "/" + nativePath, true
}

func ParseCondaProxyPinnedPath(path string) (string, conda.Coordinate, bool) {
	rest, ok := strings.CutPrefix(path, "snapshots/")
	if !ok {
		return "", conda.Coordinate{}, false
	}
	digest, native, found := strings.Cut(rest, "/")
	coordinate, valid := conda.ParsePath(native)
	return digest, coordinate, found && uploadDigest.MatchString(digest) && valid && coordinate.Path() == native
}

func decodeCondaProxyCatalog(a Artifact, subdir string, limit int, byteLimit int64) (map[string]conda.ProxyCatalogRecord, error) {
	var entries map[string]conda.ProxyCatalogRecord
	if !conda.ValidSubdir(subdir) || a.Path != CondaProxyCatalogPath(subdir) || a.MediaType != CondaProxyCatalogMedia ||
		!uploadDigest.MatchString(a.Digest) || limit < 1 || byteLimit < 1 || len(a.Metadata) == 0 ||
		int64(len(a.Metadata)) > min(byteLimit, conda.MaxRepodataBytes) ||
		json.Unmarshal(a.Metadata, &entries) != nil || entries == nil || len(entries) > min(limit, 10000) {
		return nil, ErrConflict
	}
	for path, entry := range entries {
		if !entry.Valid() || entry.Path != path || !strings.HasPrefix(path, subdir+"/") {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

type CondaProxyAdmission struct {
	CatalogDigest string
	Generations   []NativeAdmission
}

type CondaProxyChannel struct {
	Platform, NativeDigest, NoarchDigest string
	SourceRevision                       int64
	NativeGenerations, NoarchGenerations []NativeAdmission
}

func condaProxyChannelCurrent(ctx context.Context, tx pgx.Tx, repo Repository, channel CondaProxyChannel) error {
	if !conda.ValidSubdir(channel.Platform) || channel.Platform == "noarch" ||
		channel.SourceRevision != repo.SourceRevision || !uploadDigest.MatchString(channel.NativeDigest) ||
		!uploadDigest.MatchString(channel.NoarchDigest) {
		return ErrCondaSnapshotChanged
	}
	for _, scope := range []struct {
		subdir, digest string
		admissions     []NativeAdmission
	}{{channel.Platform, channel.NativeDigest, channel.NativeGenerations}, {"noarch", channel.NoarchDigest, channel.NoarchGenerations}} {
		path := CondaProxyCatalogPath(scope.subdir)
		if err := checkCondaProxyGeneration(ctx, tx, repo, path, scope.admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(repo)
		budget.sqlMetadataBytes = conda.MaxRepodataBytes
		a, err := readArtifact(ctx, tx, repo.Name, path, false, budget)
		if err != nil {
			return err
		}
		if a.Digest != scope.digest {
			return ErrCondaSnapshotChanged
		}
	}
	return nil
}

func (s *Store) CondaProxyChannelCurrent(ctx context.Context, i Identity, repo Repository, channel CondaProxyChannel) error {
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkCondaProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		return condaProxyChannelCurrent(ctx, tx, current, channel)
	})
}

func condaProxyBinding(ctx context.Context, tx pgx.Tx, repo Repository, path string, plan CondaProxyAdmission) (conda.ProxyCatalogRecord, error) {
	catalogDigest, coordinate, ok := ParseCondaProxyPinnedPath(path)
	if !ok {
		return conda.ProxyCatalogRecord{}, ErrNotFound
	}
	if plan.CatalogDigest != catalogDigest {
		return conda.ProxyCatalogRecord{}, ErrSourceChanged
	}
	if err := notDeletedInTx(ctx, tx, repo.Name, path); err != nil {
		return conda.ProxyCatalogRecord{}, err
	}
	catalogPath := CondaProxyCatalogPath(coordinate.Subdir)
	if err := checkCondaProxyGeneration(ctx, tx, repo, catalogPath, plan.Generations); err != nil {
		return conda.ProxyCatalogRecord{}, err
	}
	var current string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		repo.Name, catalogPath, repo.SourceRevision, coordinate.Path(), conda.MaxRepodataBytes, CondaProxyCatalogMedia).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return conda.ProxyCatalogRecord{}, ErrSourceChanged
	}
	if err != nil {
		return conda.ProxyCatalogRecord{}, err
	}
	if current != catalogDigest {
		return conda.ProxyCatalogRecord{}, ErrSourceChanged
	}
	if len(raw) == 0 {
		return conda.ProxyCatalogRecord{}, ErrNotFound
	}
	var entry conda.ProxyCatalogRecord
	if json.Unmarshal(raw, &entry) != nil || !entry.Valid() || entry.Path != coordinate.Path() {
		return conda.ProxyCatalogRecord{}, ErrConflict
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`,
		repo.Name, entry.SHA256).Scan(&denied); err != nil {
		return conda.ProxyCatalogRecord{}, err
	}
	if denied {
		return conda.ProxyCatalogRecord{}, ErrDenied
	}
	return entry, nil
}

func (s *Store) CondaProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan CondaProxyAdmission) (conda.ProxyCatalogRecord, error) {
	var entry conda.ProxyCatalogRecord
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkCondaProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entry, err = condaProxyBinding(ctx, tx, current, path, plan)
		return err
	})
	return entry, err
}

func validateCondaProxyArchive(a Artifact) (CondaPackage, error) {
	_, coordinate, ok := ParseCondaProxyPinnedPath(a.Path)
	if !ok {
		return CondaPackage{}, ErrConflict
	}
	a.Path = coordinate.Path()
	return ValidateCondaArtifact(a)
}

func (s *Store) CondaProxyArtifact(ctx context.Context, i Identity, repo Repository, path string, plan CondaProxyAdmission,
	admissions []NativeAdmission, channel *CondaProxyChannel) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkCondaProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if channel != nil {
			if err := condaProxyChannelCurrent(ctx, tx, current, *channel); err != nil {
				return err
			}
		}
		if err := checkCondaProxyGeneration(ctx, tx, current, path, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = condaMetadataLimit
		a, err = readArtifact(ctx, tx, current.Name, path, current.RequireReview, budget)
		if err != nil {
			return err
		}
		metadata, err := validateCondaProxyArchive(a)
		if err != nil {
			return err
		}
		entry, err := condaProxyBinding(ctx, tx, current, path, plan)
		if err != nil {
			return err
		}
		if a.Digest != entry.SHA256 || a.Size != entry.Size || metadata.MD5 != entry.MD5 {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func validateCondaRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if subdir, found := strings.CutPrefix(lease.Path, "conda-catalog/"); found {
		if !conda.ValidSubdir(subdir) {
			return ErrConflict
		}
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		a := Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata}
		_, err := decodeCondaProxyCatalog(a, subdir, 10000, conda.MaxRepodataBytes)
		return err
	}
	if result.CondaProxy == nil {
		return ErrConflict
	}
	entry, err := condaProxyBinding(ctx, tx, repo, lease.Path, *result.CondaProxy)
	if err != nil || result.Status == 304 {
		return err
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata}
	metadata, err := validateCondaProxyArchive(a)
	if err != nil || a.Digest != entry.SHA256 || a.Size != entry.Size || metadata.MD5 != entry.MD5 {
		return ErrConflict
	}
	return nil
}

func checkCondaProxySource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != "conda" || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func checkCondaProxyGeneration(ctx context.Context, tx pgx.Tx, repo Repository, path string, admissions []NativeAdmission) error {
	state, err := nativeCatalogRetrieval(ctx, tx, repo.Name, path)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSourceChanged
	}
	if err != nil {
		return err
	}
	if state.State != "ready" || state.SourceRevision != repo.SourceRevision ||
		(!state.Fresh() && !nativeGenerationAdmitted(state, admissions, false)) {
		return ErrSourceChanged
	}
	return nil
}

// CondaProxyIndex emits only entries allowed by current repository, content
// and retrieval state. Source metadata may include upstream dependency patches;
// an archive is still independently checked before its bytes are cached.
func (s *Store) CondaProxyIndex(ctx context.Context, i Identity, repo Repository, subdir, archiveBaseURL, expected string,
	limit int, byteLimit int64, admissions []NativeAdmission, channel *CondaProxyChannel) (string, error) {
	if !conda.ValidSubdir(subdir) || !uploadDigest.MatchString(expected) {
		return "", ErrNotFound
	}
	var output string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkCondaProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if channel != nil {
			if err := condaProxyChannelCurrent(ctx, tx, current, *channel); err != nil {
				return err
			}
		}
		catalogPath := CondaProxyCatalogPath(subdir)
		if err := checkCondaProxyGeneration(ctx, tx, current, catalogPath, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = min(byteLimit, conda.MaxRepodataBytes)
		a, err := readArtifact(ctx, tx, current.Name, catalogPath, false, budget)
		if err != nil {
			return err
		}
		if a.Digest != expected {
			return ErrSourceChanged
		}
		entries, err := decodeCondaProxyCatalog(a, subdir, limit, byteLimit)
		if err != nil {
			return err
		}
		paths := make([]string, 0, len(entries))
		for path := range entries {
			paths = append(paths, path)
		}
		slices.Sort(paths)
		visible, err := condaProxyVisible(ctx, tx, i, current, a.Digest, paths, entries, current.RequireReview)
		if err != nil {
			return err
		}
		index, err := newCondaIndex(subdir, archiveBaseURL, byteLimit)
		if err != nil {
			return err
		}
		for _, position := range visible {
			a, err := condaProxyIndexArtifact(entries[paths[position]])
			if err != nil {
				return err
			}
			if err := index.add(a); err != nil {
				return err
			}
		}
		output = index.finish()
		return nil
	})
	return output, err
}

// condaProxyVisible returns, in order, the positions of sorted catalog paths
// that current content decisions, lifecycle, negative cache and review state
// allow a client to see. A cached archive must still match the catalog record.
func condaProxyVisible(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, catalogDigest string, paths []string,
	entries map[string]conda.ProxyCatalogRecord, review bool) ([]int, error) {
	pinned, digests, md5s := make([]string, 0, len(paths)), make([]string, 0, len(paths)), make([]string, 0, len(paths))
	for _, path := range paths {
		entry := entries[path]
		locator, valid := CondaProxyPinnedPath(catalogDigest, path)
		if !valid {
			return nil, ErrConflict
		}
		pinned, digests, md5s = append(pinned, locator), append(digests, entry.SHA256), append(md5s, entry.MD5)
	}
	rows, err := tx.Query(ctx, `SELECT requested.position
FROM unnest($1::text[],$2::text[],$3::text[]) WITH ORDINALITY AS requested(path,digest,md5,position)
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($4,$5,requested.path,$6)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($4,$5,requested.digest)
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($4,$5,requested.path)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($4,$5,requested.path,$6)
WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed') AND cached.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=requested.digest AND a.metadata->>'archive_validated'='true' AND a.metadata->>'md5'=requested.md5))
 AND (NOT $7::boolean OR (a.path IS NOT NULL AND COALESCE(d.decision,a.decision)='allowed' AND cached.state='ready' AND cached.fresh_until>clock_timestamp()))
ORDER BY requested.position`, pinned, digests, md5s, i.Tenant, repo.Name, repo.SourceRevision, review)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	visible := make([]int, 0, len(paths))
	for rows.Next() {
		var position int
		if err := rows.Scan(&position); err != nil {
			return nil, err
		}
		if position < 1 || position > len(paths) {
			return nil, ErrConflict
		}
		visible = append(visible, position-1)
	}
	return visible, rows.Err()
}

// condaProxyIndexArtifact presents a validated catalog record in the same
// shape as a hosted archive so both share one repodata writer.
func condaProxyIndexArtifact(entry conda.ProxyCatalogRecord) (Artifact, error) {
	coordinate, ok := conda.ParsePath(entry.Path)
	if !ok {
		return Artifact{}, ErrConflict
	}
	metadata, err := json.Marshal(CondaPackage{Package: entry.Package, MD5: entry.MD5, Validated: true})
	if err != nil {
		return Artifact{}, err
	}
	return Artifact{Path: entry.Path, Digest: entry.SHA256, Size: entry.Size, MediaType: coordinate.MediaType(), Metadata: metadata}, nil
}
