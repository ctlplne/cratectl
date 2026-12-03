// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// condaGroupEntry is one archive a group view exposes. A proxy member's entry
// also carries the upstream catalog record and the catalog digest that pins
// its archive locator; hosted entries leave both empty.
type condaGroupEntry struct {
	repository, path, digest string
	catalog                  string
	record                   *conda.ProxyCatalogRecord
}

var ErrCondaSnapshotChanged = errors.New("Conda group snapshot changed")

// ErrCondaGroupPlatform rejects a per-subdirectory or entire-channel view of a
// group with a proxy member. Ownership must be decided over one platform and
// noarch together, or one package name could come from two sources.
var ErrCondaGroupPlatform = errors.New("Conda group with a proxy member needs a pinned platform channel")

// CondaGroupProxyCatalog is the catalog the server resolved for one proxy
// member and subdirectory through that member's own governed retrieval path.
type CondaGroupProxyCatalog struct {
	Digest      string
	Generations []NativeAdmission
}

// CondaSnapshot is the view a client selected. Digest identifies its exact
// content. EntireChannel covers every hosted subdirectory; Platform covers
// that platform and noarch. Catalogs carries resolved proxy member catalogs,
// keyed by member and then subdirectory.
type CondaSnapshot struct {
	Digest        string
	EntireChannel bool
	Platform      string
	Catalogs      map[string]map[string]CondaGroupProxyCatalog
}

type condaGroupScope struct {
	label    string
	subdirs  []string // nil means every hosted subdirectory
	platform bool
}

func (s condaGroupScope) includes(subdir string) bool {
	return s.subdirs == nil || slices.Contains(s.subdirs, subdir)
}

// condaViewScope keeps the original hash labels for hosted views: "" for the
// entire channel and the subdirectory for a per-subdirectory view.
func condaViewScope(view CondaSnapshot, subdir string) (condaGroupScope, bool) {
	switch {
	case view.Platform != "":
		if !conda.ValidSubdir(view.Platform) || view.Platform == "noarch" {
			return condaGroupScope{}, false
		}
		return condaGroupScope{label: "platform-" + view.Platform, subdirs: []string{view.Platform, "noarch"}, platform: true}, true
	case view.EntireChannel:
		return condaGroupScope{}, true
	default:
		return condaGroupScope{label: subdir, subdirs: []string{subdir}}, conda.ValidSubdir(subdir)
	}
}

type condaGroupCandidate struct {
	entry   condaGroupEntry
	name    string
	visible bool
}

// Read ownership across all platforms, including retained denied or retired
// references. Source precedence is by package name, not by individual build.
// A proxy member's ownership comes from every record in the pinned platform
// and noarch catalogs, including records current policy hides.
func currentCondaGroup(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository,
	scope condaGroupScope, catalogs map[string]map[string]CondaGroupProxyCatalog, limit int) ([]condaGroupEntry, string, error) {
	if limit < 1 {
		return nil, "", ErrMetadataLimit
	}
	limit = min(limit, 10000)
	members := group.Settings.Members
	// Proxy members keep their position but join no hosted rows: cached proxy
	// archives live under pinned locators and are read from catalogs below.
	hosted := make([]string, len(members))
	for n, name := range members {
		if sources[name].Mode == "hosted" {
			hosted[n] = name
		}
	}
	candidates := make([][]condaGroupCandidate, len(members))
	rows, err := tx.Query(ctx, `SELECT m.position,a.repository,left(a.path,321),left(a.digest,65),a.media_type,
 COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON (a.tenant,a.repository)=($2,m.name) `+decisionJoin+nativeLifecycleJoin+`
WHERE a.media_type=ANY($3::text[])
ORDER BY m.position,a.path COLLATE "C" LIMIT $4`, hosted, i.Tenant, condaArchiveMedia, limit+1)
	if err != nil {
		return nil, "", err
	}
	total := 0
	for rows.Next() {
		if total == limit {
			rows.Close()
			return nil, "", ErrMetadataLimit
		}
		total++
		var position int64
		var entry condaGroupEntry
		var media, decision string
		var deleted bool
		if err := rows.Scan(&position, &entry.repository, &entry.path, &entry.digest, &media, &decision, &deleted); err != nil {
			rows.Close()
			return nil, "", err
		}
		coordinate, valid := conda.ParsePath(entry.path)
		if !valid || media != coordinate.MediaType() || !uploadDigest.MatchString(entry.digest) ||
			position < 1 || position > int64(len(members)) || members[position-1] != entry.repository {
			rows.Close()
			return nil, "", ErrConflict
		}
		visible := scope.includes(coordinate.Subdir) && !deleted && decision != "denied" &&
			(!(group.RequireReview || sources[entry.repository].RequireReview) || decision == "allowed")
		candidates[position-1] = append(candidates[position-1], condaGroupCandidate{entry: entry, name: coordinate.Name, visible: visible})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	for n, name := range members {
		source := sources[name]
		if source.Mode != "proxy" {
			continue
		}
		if !scope.platform {
			return nil, "", ErrCondaGroupPlatform
		}
		proxied, err := condaGroupProxyCandidates(ctx, tx, i, group, source, scope, catalogs[name], limit-total)
		if err != nil {
			return nil, "", err
		}
		total += len(proxied)
		candidates[n] = proxied
	}
	owners := make(map[string]string)
	entries := make([]condaGroupEntry, 0)
	for _, member := range candidates {
		for _, candidate := range member {
			owner := group.Settings.NamespaceOwners[candidate.name+"/"]
			if owner == "" {
				owner = owners[candidate.name]
				if owner == "" {
					owner = candidate.entry.repository
					owners[candidate.name] = owner
				}
			}
			if owner == candidate.entry.repository && candidate.visible {
				entries = append(entries, candidate.entry)
			}
		}
	}
	slices.SortFunc(entries, func(a, b condaGroupEntry) int { return cmp.Compare(a.path, b.path) })
	hash := crypt.SHA256()
	fmt.Fprintln(hash, "cratectl-conda-group-v1", group.Name, group.SourceRevision, scope.label)
	for _, entry := range entries {
		if entry.record == nil {
			fmt.Fprintln(hash, entry.repository, sources[entry.repository].SourceRevision, entry.path, entry.digest)
			continue
		}
		// Upstream channels can patch dependency metadata without changing an
		// archive. Bind the exact record, not only its bytes.
		record, err := json.Marshal(*entry.record, json.Deterministic(true))
		if err != nil {
			return nil, "", err
		}
		fmt.Fprintln(hash, entry.repository, sources[entry.repository].SourceRevision, entry.path, entry.digest, "proxy", crypt.Digest(record))
	}
	return entries, hex.EncodeToString(hash.Sum(nil)), nil
}

// condaGroupProxyCandidates reads the exact catalogs the server resolved for
// one proxy member and applies that member's current content, lifecycle,
// negative-cache and review state, plus the group's review requirement.
func condaGroupProxyCandidates(ctx context.Context, tx pgx.Tx, i Identity, group, source Repository, scope condaGroupScope,
	catalogs map[string]CondaGroupProxyCatalog, limit int) ([]condaGroupCandidate, error) {
	candidates := make([]condaGroupCandidate, 0)
	for _, subdir := range scope.subdirs {
		catalog, found := catalogs[subdir]
		if !found || !uploadDigest.MatchString(catalog.Digest) {
			return nil, ErrSourceChanged
		}
		path := CondaProxyCatalogPath(subdir)
		if err := checkCondaProxyGeneration(ctx, tx, source, path, catalog.Generations); err != nil {
			return nil, err
		}
		budget := repositoryReadBudget(source)
		budget.sqlMetadataBytes = conda.MaxRepodataBytes
		a, err := readArtifact(ctx, tx, source.Name, path, false, budget)
		if err != nil {
			return nil, err
		}
		if a.Digest != catalog.Digest {
			return nil, ErrCondaSnapshotChanged
		}
		records, err := decodeCondaProxyCatalog(a, subdir, 10000, conda.MaxRepodataBytes)
		if err != nil {
			return nil, err
		}
		if len(candidates)+len(records) > limit {
			return nil, ErrMetadataLimit
		}
		paths := make([]string, 0, len(records))
		for path := range records {
			paths = append(paths, path)
		}
		slices.Sort(paths)
		visible, err := condaProxyVisible(ctx, tx, i, source, a.Digest, paths, records, group.RequireReview || source.RequireReview)
		if err != nil {
			return nil, err
		}
		shown := make(map[int]bool, len(visible))
		for _, position := range visible {
			shown[position] = true
		}
		for n, path := range paths {
			record := records[path]
			coordinate, ok := conda.ParsePath(path)
			if !ok {
				return nil, ErrConflict
			}
			candidates = append(candidates, condaGroupCandidate{name: coordinate.Name, visible: shown[n], entry: condaGroupEntry{
				repository: source.Name, path: path, digest: record.SHA256, catalog: a.Digest, record: &record}})
		}
	}
	return candidates, nil
}

// CondaGroupChannelSnapshot returns the current identity of the complete
// authorized channel, or of one platform and noarch when view.Platform is
// set. Clients can use this identity in a native channel URL.
func (s *Store) CondaGroupChannelSnapshot(ctx context.Context, i Identity, repo string, view CondaSnapshot, revision int64, limit int) (string, error) {
	view.EntireChannel = true
	scope, valid := condaViewScope(view, "")
	if !valid {
		return "", ErrNotFound
	}
	var digest string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "conda", revision, true)
		if err != nil {
			return err
		}
		_, digest, err = currentCondaGroup(ctx, tx, i, group, sources, scope, view.Catalogs, limit)
		return err
	})
	return digest, err
}

// CondaGroupRepodata uses Conda's v2 base_url to pin the current platform view
// when view.Digest is empty. A pinned channel already carries its binding, so
// it uses ordinary v1 URLs.
func (s *Store) CondaGroupRepodata(ctx context.Context, i Identity, repo, subdir, channelURL string, view CondaSnapshot,
	revision int64, limit int, byteLimit int64) (string, error) {
	if !conda.ValidSubdir(subdir) || (view.Digest != "" && !uploadDigest.MatchString(view.Digest)) {
		return "", ErrNotFound
	}
	if view.Digest == "" {
		view = CondaSnapshot{Catalogs: view.Catalogs}
	}
	scope, valid := condaViewScope(view, subdir)
	if !valid || !scope.includes(subdir) {
		return "", ErrNotFound
	}
	var output string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "conda", revision, true)
		if err != nil {
			return err
		}
		entries, digest, err := currentCondaGroup(ctx, tx, i, group, sources, scope, view.Catalogs, limit)
		if err != nil {
			return err
		}
		baseURL := ""
		if view.Digest == "" {
			baseURL = channelURL + subdir + "/snapshot/" + digest + "/"
		} else {
			if digest != view.Digest {
				return ErrCondaSnapshotChanged
			}
			entries = slices.DeleteFunc(entries, func(entry condaGroupEntry) bool { return !strings.HasPrefix(entry.path, subdir+"/") })
		}
		index, err := newCondaIndex(subdir, baseURL, byteLimit)
		if err != nil {
			return err
		}
		hosted := make([]condaGroupEntry, 0, len(entries))
		for _, entry := range entries {
			if entry.record == nil {
				hosted = append(hosted, entry)
				continue
			}
			a, err := condaProxyIndexArtifact(*entry.record)
			if err != nil {
				return err
			}
			if err := index.add(a); err != nil {
				return err
			}
		}
		if len(hosted) != 0 {
			if err := addCondaGroupRecords(ctx, tx, i, index, hosted); err != nil {
				return err
			}
		}
		output = index.finish()
		return nil
	})
	return output, err
}

func addCondaGroupRecords(ctx context.Context, tx pgx.Tx, i Identity, index *condaIndex, entries []condaGroupEntry) error {
	repos, paths := make([]string, 0, len(entries)), make([]string, 0, len(entries))
	for _, entry := range entries {
		repos = append(repos, entry.repository)
		paths = append(paths, entry.path)
	}
	rows, err := tx.Query(ctx, `SELECT a.path,left(a.digest,65),a.size,a.media_type,
 CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS m(repo,path,position)
JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path)=($3,m.repo,m.path)
ORDER BY m.position`, repos, paths, i.Tenant, condaMetadataLimit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
			return err
		}
		if err := index.add(a); err != nil {
			return err
		}
	}
	return rows.Err()
}

// CondaGroupSelection is the archive a group view selected. For a hosted
// member Artifact is the verified reference. For a proxy member, Proxy binds
// the archive to its catalog and Artifact.Path is the member's pinned locator;
// Artifact holds verified cached bytes only when they were required.
type CondaGroupSelection struct {
	Artifact Artifact
	Source   Repository
	Proxy    *CondaProxyAdmission
}

// CondaGroupArtifact checks a client's snapshot and exact selected package in
// one read transaction. Call it again after hashing bytes to fence concurrent
// changes to source ownership, grants or review decisions.
func (s *Store) CondaGroupArtifact(ctx context.Context, i Identity, repo, path string, expected CondaSnapshot, revision int64, limit int) (Artifact, Repository, error) {
	selection, err := s.CondaGroupSelect(ctx, i, repo, path, expected, revision, limit, nil, true)
	return selection.Artifact, selection.Source, err
}

// CondaGroupSelect is CondaGroupArtifact for any member mode. With
// requireBytes, a proxy selection must already be a cached, checksum-bound
// archive whose retrieval generations are among admissions; the snapshot,
// catalog binding and bytes are then checked together in one transaction.
func (s *Store) CondaGroupSelect(ctx context.Context, i Identity, repo, path string, expected CondaSnapshot, revision int64, limit int,
	admissions []NativeAdmission, requireBytes bool) (CondaGroupSelection, error) {
	coordinate, valid := conda.ParsePath(path)
	if !valid || !uploadDigest.MatchString(expected.Digest) {
		return CondaGroupSelection{}, ErrNotFound
	}
	scope, valid := condaViewScope(expected, coordinate.Subdir)
	if !valid || !scope.includes(coordinate.Subdir) {
		return CondaGroupSelection{}, ErrNotFound
	}
	var selection CondaGroupSelection
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "conda", revision, true)
		if err != nil {
			return err
		}
		entries, digest, err := currentCondaGroup(ctx, tx, i, group, sources, scope, expected.Catalogs, limit)
		if err != nil {
			return err
		}
		if digest != expected.Digest {
			return ErrCondaSnapshotChanged
		}
		position, found := slices.BinarySearchFunc(entries, path, func(entry condaGroupEntry, path string) int { return cmp.Compare(entry.path, path) })
		if !found {
			return ErrNotFound
		}
		selected := entries[position]
		source := sources[selected.repository]
		selection.Source = source
		review := group.RequireReview || source.RequireReview
		if selected.record == nil {
			budget := repositoryReadBudget(source)
			budget.sqlMetadataBytes = condaMetadataLimit
			artifact, err := readArtifact(ctx, tx, source.Name, path, review, budget)
			if err != nil {
				return err
			}
			if artifact.Digest != selected.digest {
				return ErrConflict
			}
			if _, err := ValidateCondaArtifact(artifact); err != nil {
				return err
			}
			selection.Artifact = artifact
			return nil
		}
		pinned, valid := CondaProxyPinnedPath(selected.catalog, path)
		if !valid {
			return ErrConflict
		}
		plan := &CondaProxyAdmission{CatalogDigest: selected.catalog, Generations: expected.Catalogs[source.Name][coordinate.Subdir].Generations}
		entry, err := condaProxyBinding(ctx, tx, source, pinned, *plan)
		if err != nil {
			return err
		}
		if entry.SHA256 != selected.digest || entry.Size != selected.record.Size || entry.MD5 != selected.record.MD5 {
			return ErrConflict
		}
		selection.Proxy = plan
		selection.Artifact = Artifact{Path: pinned, Digest: entry.SHA256, Size: entry.Size, MediaType: coordinate.MediaType()}
		if !requireBytes {
			return nil
		}
		if err := checkCondaProxyGeneration(ctx, tx, source, pinned, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(source)
		budget.sqlMetadataBytes = condaMetadataLimit
		artifact, err := readArtifact(ctx, tx, source.Name, pinned, review, budget)
		if err != nil {
			return err
		}
		metadata, err := validateCondaProxyArchive(artifact)
		if err != nil {
			return err
		}
		if artifact.Digest != entry.SHA256 || artifact.Size != entry.Size || metadata.MD5 != entry.MD5 {
			return ErrConflict
		}
		selection.Artifact = artifact
		return nil
	})
	return selection, err
}
