// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

const HelmFormat = "helm-http"
const HelmMedia = "application/gzip"
const helmMetadataLimit = 2 * helmchart.MaxChartFileBytes

type HelmChart struct {
	Chart     helmchart.Chart `json:"chart"`
	Validated bool            `json:"archive_validated"`
}

// HelmIndexEntry is one reviewed, current chart archive in a hosted chart
// repository. The index projection is rebuilt from these rows on each read.
type HelmIndexEntry struct {
	Chart   helmchart.Chart
	Path    string
	Digest  string
	Created time.Time
}

func ValidateHelmArtifact(a Artifact) (HelmChart, error) {
	coordinate, ok := helmchart.ParsePath(a.Path)
	var chart HelmChart
	if !ok || a.MediaType != HelmMedia || a.Size < 1 || a.Size > helmchart.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > helmMetadataLimit || json.Unmarshal(a.Metadata, &chart) != nil || !chart.Validated ||
		!chart.Chart.ValidFor(coordinate) {
		return HelmChart{}, ErrConflict
	}
	return chart, nil
}

// HelmProvenanceMedia is Helm's own media type for a provenance file (the
// one it gives the provenance layer of an OCI chart).
const HelmProvenanceMedia = "application/vnd.cncf.helm.chart.provenance.v1.prov"

// HelmProvenance is a stored provenance file's metadata: the archive digest
// its signed message binds, which matched the published archive at upload.
type HelmProvenance struct {
	ChartDigest string `json:"chart_digest"`
	Validated   bool   `json:"provenance_validated"`
}

var ErrHelmChartMissing = errors.New("publish the chart archive before its provenance file")
var ErrHelmProvenanceMismatch = errors.New("the provenance file binds a different archive digest")

func ValidateHelmProvenanceArtifact(a Artifact) (HelmProvenance, error) {
	_, ok := helmchart.ParseProvenancePath(a.Path)
	var p HelmProvenance
	if !ok || a.MediaType != HelmProvenanceMedia || a.Size < 1 || a.Size > helmchart.MaxProvenanceBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > 256 || json.Unmarshal(a.Metadata, &p) != nil || !p.Validated || !uploadDigest.MatchString(p.ChartDigest) {
		return HelmProvenance{}, ErrConflict
	}
	return p, nil
}

// PublishHelmProvenance stores a chart's provenance file beside its archive.
// The archive must already be published here with the digest the signed
// message names; like the archive, the file is immutable once stored.
func (s *Store) PublishHelmProvenance(ctx context.Context, i Identity, repo string, a Artifact) error {
	provenance, err := ValidateHelmProvenanceArtifact(a)
	if err != nil {
		return err
	}
	coordinate, _ := helmchart.ParseProvenancePath(a.Path)
	_, err = s.MutateRepository(ctx, i, repo, "", "", "helm.provenance.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != HelmFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		var digest string
		err = tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND media_type=$3`, repo, coordinate.Path(), HelmMedia).Scan(&digest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrHelmChartMissing
		}
		if err != nil {
			return nil, 0, err
		}
		if digest != provenance.ChartDigest {
			return nil, 0, ErrHelmProvenanceMismatch
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size, "chart_digest": digest}, 201, nil
	})
	return err
}

func (s *Store) PublishHelm(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateHelmArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "helm.chart.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != HelmFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// HelmIndex reads every current chart archive the caller may consume in one
// snapshot: denied, deleted and (under review) unapproved bytes are omitted.
func (s *Store) HelmIndex(ctx context.Context, i Identity, repo string, limit int) ([]HelmIndexEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	var entries []HelmIndexEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = entries[:0]
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != HelmFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,257),left(a.digest,65),a.size,
CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END,a.created_at
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND starts_with(a.path,'`+helmchart.ChartDirectory+`') AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
ORDER BY a.path COLLATE "C" LIMIT $4`, repo, HelmMedia, r.RequireReview, limit+1, helmMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: HelmMedia}
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.Metadata, &a.Created); err != nil {
				return err
			}
			metadata, err := ValidateHelmArtifact(a)
			if err != nil {
				return err
			}
			entries = append(entries, HelmIndexEntry{Chart: metadata.Chart, Path: a.Path, Digest: a.Digest, Created: a.Created})
		}
		return rows.Err()
	})
	return entries, err
}
