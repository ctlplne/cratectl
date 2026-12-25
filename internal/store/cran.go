// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/cran"
	"github.com/jackc/pgx/v5"
)

const CRANMedia = "application/gzip"
const cranMetadataLimit = 2 * cran.MaxDescriptionBytes

var cranMD5 = regexp.MustCompile(`^[a-f0-9]{32}$`)

type CRANPackage struct {
	Description cran.Package `json:"description"`
	MD5         string       `json:"md5"`
	Validated   bool         `json:"archive_validated"`
	Built       string       `json:"built,omitempty"`
}

func (p CRANPackage) indexEntry(digest string, pinned bool) string {
	entry := p.Description.IndexEntry(p.MD5, digest, pinned)
	if p.Built != "" {
		return "Built: " + p.Built + "\n" + entry
	}
	return entry
}

func ValidateCRANArtifact(a Artifact) (CRANPackage, error) {
	coordinate, ok := cran.ParsePath(a.Path)
	media := CRANMedia
	var channel cran.BinaryChannel
	binary := !ok
	if binary {
		channel, coordinate, ok = cran.ParseBinaryPath(a.Path)
		media = channel.MediaType()
	}
	var packageInfo CRANPackage
	if !ok || a.MediaType != media || a.Size < 1 || a.Size > cran.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > cranMetadataLimit || json.Unmarshal(a.Metadata, &packageInfo) != nil || !packageInfo.Validated ||
		!packageInfo.Description.ValidFor(coordinate) || !cranMD5.MatchString(packageInfo.MD5) ||
		(binary && !channel.ValidBuilt(packageInfo.Built, packageInfo.Description)) || (!binary && packageInfo.Built != "") {
		return CRANPackage{}, ErrConflict
	}
	return packageInfo, nil
}

func (s *Store) PublishCRAN(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateCRANArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "cran.package.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != "cran" || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// CRANPackageIndex reads the current scoped source channel. Each row and the
// complete DCF body are independently bounded before response admission.
func (s *Store) CRANPackageIndex(ctx context.Context, i Identity, repo string, limit int, byteLimit int64) (string, error) {
	return s.cranPackageIndex(ctx, i, repo, cran.SourceDirectory, CRANMedia, limit, byteLimit)
}

func (s *Store) CRANBinaryIndex(ctx context.Context, i Identity, repo string, channel cran.BinaryChannel, limit int, byteLimit int64) (string, error) {
	if channel.Directory() == "" {
		return "", ErrNotFound
	}
	return s.cranPackageIndex(ctx, i, repo, channel.Directory(), channel.MediaType(), limit, byteLimit)
}

func (s *Store) cranPackageIndex(ctx context.Context, i Identity, repo, directory, media string, limit int, byteLimit int64) (string, error) {
	if byteLimit < 1 {
		return "", ErrMetadataLimit
	}
	byteLimit = min(byteLimit, 8<<20)
	var output strings.Builder
	err := s.readCRANReferences(ctx, i, repo, directory, media, limit, func(metadata CRANPackage, digest string) error {
		entry := metadata.indexEntry(digest, false)
		if int64(output.Len()+len(entry)) > byteLimit {
			return ErrMetadataLimit
		}
		output.WriteString(entry)
		return nil
	})
	if err != nil {
		return "", err
	}
	return output.String(), nil
}

// CRANArchivedVersions lists the reviewed versions below the newest currently
// visible release. Authorization and version selection share one read snapshot.
func (s *Store) CRANArchivedVersions(ctx context.Context, i Identity, repo, name string, limit int) ([]string, error) {
	if !cran.ValidName(name) {
		return nil, ErrNotFound
	}
	var versions []string
	var newest string
	err := s.readCRANReferences(ctx, i, repo, cran.SourceDirectory+name+"_", CRANMedia, limit, func(metadata CRANPackage, _ string) error {
		version := metadata.Description["Version"]
		versions = append(versions, version)
		if newest == "" || cran.CompareVersions(version, newest) > 0 {
			newest = version
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, ErrNotFound
	}
	archived := versions[:0]
	for _, version := range versions {
		if cran.CompareVersions(version, newest) < 0 {
			archived = append(archived, version)
		}
	}
	return archived, nil
}

func (s *Store) readCRANReferences(ctx context.Context, i Identity, repo, prefix, media string, limit int, consume func(metadata CRANPackage, digest string) error) error {
	if limit < 1 {
		return ErrMetadataLimit
	}
	limit = min(limit, 10000)
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != "cran" || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,257),left(a.digest,65),a.size,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed')
ORDER BY a.path COLLATE "C" LIMIT $5`, repo, prefix, media, r.RequireReview, limit+1, cranMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: media}
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.Metadata); err != nil {
				return err
			}
			metadata, err := ValidateCRANArtifact(a)
			if err != nil {
				return err
			}
			if err := consume(metadata, a.Digest); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}
