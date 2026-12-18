// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"ctlplne.dev/cratectl/internal/podspec"
	"github.com/jackc/pgx/v5"
)

// Hosted CocoaPods repositories (ADR 0120) store, per pod version, a source
// archive and a JSON podspec. They are served as a CocoaPods CDN source whose
// podspecs point at the stored archive.
const (
	CocoaPodsFormat = "cocoapods"
	PodArchiveMedia = "application/gzip"
	PodSpecMedia    = "application/json"
)

// PodArtifact is a stored pod file's metadata.
type PodArtifact struct {
	Spec      json.RawMessage `json:"podspec,omitempty"`
	Validated bool            `json:"pod_validated"`
}

// ValidatePodArtifact checks a stored pod reference and returns its kind.
func ValidatePodArtifact(a Artifact) (podspec.Coordinate, string, PodArtifact, error) {
	var pod PodArtifact
	c, kind, ok := podspec.ParsePath(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > 2*podspec.MaxSpecBytes || json.Unmarshal(a.Metadata, &pod) != nil || !pod.Validated {
		return c, "", pod, ErrConflict
	}
	switch kind {
	case "archive":
		if a.MediaType != PodArchiveMedia || a.Size > podspec.MaxArchiveBytes || len(pod.Spec) != 0 {
			return c, "", pod, ErrConflict
		}
	case "spec":
		if a.MediaType != PodSpecMedia || a.Size > podspec.MaxSpecBytes {
			return c, "", pod, ErrConflict
		}
		if _, err := podspec.CheckSpec(pod.Spec, c); err != nil {
			return c, "", pod, ErrConflict
		}
	}
	return c, kind, pod, nil
}

// PublishPod commits one immutable pod file. A podspec is accepted only
// after its version's archive.
func (s *Store) PublishPod(ctx context.Context, i Identity, repo string, a Artifact) error {
	c, kind, _, err := ValidatePodArtifact(a)
	if err != nil {
		return err
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "cocoapods.pod.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != CocoaPodsFormat || r.Mode != "hosted" {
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
		if kind == "spec" {
			var archived bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, c.ArchivePath()).Scan(&archived); err != nil {
				return nil, 0, err
			}
			if !archived {
				return nil, 0, ErrConflict
			}
			if err := notDeletedInTx(ctx, tx, repo, c.ArchivePath()); err != nil {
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

func podSpecsInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, limit int) ([]Artifact, error) {
	out := []Artifact{}
	rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,$6) AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $4`, repo, PodSpecMedia, review, limit+1, 2*podspec.MaxSpecBytes, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
			return nil, err
		}
		if len(out) >= limit {
			return nil, ErrMetadataLimit
		}
		a.Repository = repo
		out = append(out, a)
	}
	return out, rows.Err()
}

// PodSpecs lists every consumable podspec under current decisions, review
// and lifecycle.
func (s *Store) PodSpecs(ctx context.Context, i Identity, repo string, limit int) ([]Artifact, error) {
	var out []Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != CocoaPodsFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		out, err = podSpecsInTx(ctx, tx, repo, r.RequireReview, "pods/", limit)
		return err
	})
	return out, err
}

func podFileInTx(ctx context.Context, tx pgx.Tx, owner Repository, review bool, p string) (Artifact, error) {
	budget := repositoryReadBudget(owner)
	budget.sqlMetadataBytes = 2 * podspec.MaxSpecBytes
	a, err := readArtifact(ctx, tx, owner.Name, p, review, budget)
	if err != nil {
		return a, err
	}
	if _, _, _, err := ValidatePodArtifact(a); err != nil {
		return a, err
	}
	return a, nil
}

// PodVersion reads a consumable version's podspec and archive.
func (s *Store) PodVersion(ctx context.Context, i Identity, repo string, c podspec.Coordinate) (Artifact, Artifact, error) {
	var spec, archive Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != CocoaPodsFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		if spec, err = podFileInTx(ctx, tx, r, r.RequireReview, c.SpecPath()); err != nil {
			return err
		}
		archive, err = podFileInTx(ctx, tx, r, r.RequireReview, c.ArchivePath())
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return spec, archive, err
}

// podGroupOwner returns the hosted member that owns a pod in a group: its
// explicit namespace owner, or else the first hosted member holding any
// version of it, whatever that version's state. Proxy members answer only
// for pods no hosted member owns.
func podGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	prefix := "pods/" + name + "/"
	for _, member := range MembersForPath(group, prefix) {
		if sources[member].Mode != "hosted" {
			continue
		}
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, prefix, PodSpecMedia).Scan(&holds); err != nil {
			return "", err
		}
		if holds {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// PodGroupSpecs lists, for every pod a hosted member holds, its owner's
// consumable podspecs under the group's and the owner's review.
func (s *Store) PodGroupSpecs(ctx context.Context, i Identity, group string, groupRevision int64, limit int) ([]Artifact, error) {
	out := []Artifact{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, CocoaPodsFormat, groupRevision, true)
		if err != nil {
			return err
		}
		names := []string{}
		seen := map[string]bool{}
		for _, member := range g.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			rows, err := tx.Query(ctx, `SELECT DISTINCT split_part(path,'/',2) FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,'pods/') AND media_type=$2 ORDER BY 1 LIMIT $3`, member, PodSpecMedia, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					rows.Close()
					return err
				}
				if !seen[name] {
					seen[name] = true
					names = append(names, name)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for _, name := range names {
			owner, err := podGroupOwner(ctx, tx, i, g, sources, name)
			if errors.Is(err, ErrNotFound) {
				// The pod's namespace owner is a member that does not hold it.
				continue
			}
			if err != nil {
				return err
			}
			specs, err := podSpecsInTx(ctx, tx, owner, g.RequireReview || sources[owner].RequireReview, "pods/"+name+"/", limit-len(out))
			if err != nil {
				return err
			}
			out = append(out, specs...)
		}
		return nil
	})
	return out, err
}

// PodGroupVersion reads a version's podspec and archive from its owner.
func (s *Store) PodGroupVersion(ctx context.Context, i Identity, group string, c podspec.Coordinate, groupRevision int64) (Artifact, Artifact, Repository, error) {
	var spec, archive Artifact
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, CocoaPodsFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := podGroupOwner(ctx, tx, i, g, sources, c.Name)
		if err != nil {
			return err
		}
		owner = sources[name]
		review := g.RequireReview || owner.RequireReview
		if spec, err = podFileInTx(ctx, tx, owner, review, c.SpecPath()); err != nil {
			return err
		}
		archive, err = podFileInTx(ctx, tx, owner, review, c.ArchivePath())
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return spec, archive, owner, err
}

// maxPodGroupOwnershipNames bounds one ownership check of index candidates.
const maxPodGroupOwnershipNames = 4096

// PodGroupProxies returns the proxy members that may answer for a pod no
// hosted member owns, in member order and as its namespace owner allows,
// each carrying the group's review as well as its own. None is returned
// while a hosted member owns it. Without a pod name it returns every proxy
// member, for merging indexes.
func (s *Store) PodGroupProxies(ctx context.Context, i Identity, group, name string, groupRevision int64) ([]Repository, error) {
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, CocoaPodsFormat, groupRevision, true)
		if err != nil {
			return err
		}
		members := g.Settings.Members
		if name != "" {
			if _, err := podGroupOwner(ctx, tx, i, g, sources, name); !errors.Is(err, ErrNotFound) {
				return err
			}
			members = MembersForPath(g, "pods/"+name+"/")
		}
		for _, member := range members {
			if source := sources[member]; source.Mode == "proxy" {
				source.RequireReview = source.RequireReview || g.RequireReview
				proxies = append(proxies, source)
			}
		}
		return nil
	})
	return proxies, err
}

// PodGroupOwnedPods reports which of the named pods a hosted member of the
// group owns, so a proxy member's index lines for them are left out.
func (s *Store) PodGroupOwnedPods(ctx context.Context, i Identity, group string, groupRevision int64, names []string) (map[string]bool, error) {
	if len(names) > maxPodGroupOwnershipNames {
		return nil, ErrMetadataLimit
	}
	owned := map[string]bool{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, CocoaPodsFormat, groupRevision, true)
		if err != nil {
			return err
		}
		for _, name := range names {
			_, err := podGroupOwner(ctx, tx, i, g, sources, name)
			if err == nil {
				owned[name] = true
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return owned, err
}
