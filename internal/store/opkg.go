// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"regexp"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/opkg"
	"github.com/jackc/pgx/v5"
)

// Hosted, group and proxy opkg feeds (ADR 0128). Hosted feeds store .ipk
// packages at the feed root with their index entry rendered at publication;
// Packages and Packages.gz are assembled from current references, and the
// customer's usign Packages.sig is served only while it was published for
// the live Packages.
const (
	OPKGFormat           = "opkg"
	OPKGMedia            = "application/vnd.opkg.package"
	OPKGSignatureMedia   = "application/vnd.usign.signature"
	OPKGSignaturePath    = "Packages.sig"
	OPKGUpstreamIndex    = "application/octet-stream"
	opkgMetadataSize     = 128 << 10
	opkgSignatureBinding = "packages_sha256"
)

var opkgDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// OPKGPackage is a stored package's metadata.
type OPKGPackage struct {
	Control   string `json:"control"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Arch      string `json:"arch"`
	Validated bool   `json:"opkg_validated"`
}

// OPKGSignature binds a stored Packages.sig to the Packages it signs.
type OPKGSignature struct {
	PackagesSHA256 string `json:"packages_sha256"`
	Validated      bool   `json:"opkg_signature_validated"`
}

func (m OPKGPackage) pkg() opkg.Package {
	return opkg.Package{Name: m.Name, Version: m.Version, Arch: m.Arch, Control: m.Control}
}

// ValidateOPKGArtifact checks a stored package or signature reference.
func ValidateOPKGArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > opkgMetadataSize {
		return ErrConflict
	}
	if a.Path == OPKGSignaturePath {
		var m OPKGSignature
		if a.MediaType != OPKGSignatureMedia || a.Size > opkg.MaxSignatureBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || !opkgDigest.MatchString(m.PackagesSHA256) {
			return ErrConflict
		}
		return nil
	}
	var m OPKGPackage
	if !opkg.ValidFileName(a.Path) || a.MediaType != OPKGMedia || a.Size > opkg.MaxPackageBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.pkg().FileName() != a.Path {
		return ErrConflict
	}
	return nil
}

// PublishOPKG commits one immutable package to a hosted feed.
func (s *Store) PublishOPKG(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateOPKGArtifact(a); err != nil || a.Path == OPKGSignaturePath {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "opkg.package.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != OPKGFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

func opkgSources(ctx context.Context, tx pgx.Tx, i Identity, r Repository) ([]string, []bool, error) {
	if r.Format != OPKGFormat {
		return nil, nil, ErrConflict
	}
	if r.Mode == "hosted" {
		return []string{r.Name}, []bool{r.RequireReview}, nil
	}
	if r.Mode != "group" {
		return nil, nil, ErrConflict
	}
	g, members, err := hostedGroupInTx(ctx, tx, i, r.Name, OPKGFormat, r.SourceRevision)
	if err != nil {
		return nil, nil, err
	}
	reviews := []bool{}
	for _, m := range g.Settings.Members {
		reviews = append(reviews, g.RequireReview || members[m].RequireReview)
	}
	return g.Settings.Members, reviews, nil
}

// opkgIndexInTx renders the live Packages text from consumable packages; a
// group lists each file name once, from the first member holding it in any
// state, so a withheld copy there is not replaced by a lower member's.
func opkgIndexInTx(ctx context.Context, tx pgx.Tx, i Identity, r Repository, limit int, byteLimit int64) ([]byte, error) {
	if limit < 1 || byteLimit < 1 {
		return nil, ErrMetadataLimit
	}
	sources, reviews, err := opkgSources(ctx, tx, i, r)
	if err != nil {
		return nil, err
	}
	var out []byte
	seen := map[string]bool{}
	count := 0
	for n, source := range sources {
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')`+heldByEarlierMember(6)+` ORDER BY a.path COLLATE "C" LIMIT $4`,
			source, OPKGMedia, reviews[n], limit+1, opkgMetadataSize, sources[:n])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				rows.Close()
				return nil, err
			}
			if err := ValidateOPKGArtifact(a); err != nil {
				rows.Close()
				return nil, err
			}
			if seen[a.Path] {
				continue
			}
			seen[a.Path] = true
			var m OPKGPackage
			json.Unmarshal(a.Metadata, &m)
			out = append(out, m.pkg().Entry(a.Size, a.Digest)...)
			if count++; count > limit || int64(len(out)) > byteLimit {
				rows.Close()
				return nil, ErrMetadataLimit
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// OPKGIndex returns a hosted or group feed's live Packages text.
func (s *Store) OPKGIndex(ctx context.Context, i Identity, repo string, limit int, byteLimit int64) ([]byte, error) {
	var out []byte
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		out, err = opkgIndexInTx(ctx, tx, i, r, limit, byteLimit)
		return err
	})
	return out, err
}

// PublishOPKGSignature records the administrator's usign signature for the
// live Packages; hosted and group feeds.
func (s *Store) PublishOPKGSignature(ctx context.Context, i Identity, repo string, a Artifact, limit int, byteLimit int64) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "opkg.signature.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != OPKGFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return nil, 0, ErrDenied
		}
		live, err := opkgIndexInTx(ctx, tx, i, r, limit, byteLimit)
		if err != nil {
			return nil, 0, err
		}
		if a.Metadata, err = json.Marshal(OPKGSignature{PackagesSHA256: crypt.Digest(live), Validated: true}); err != nil {
			return nil, 0, err
		}
		if err := ValidateOPKGArtifact(a); err != nil || a.Path != OPKGSignaturePath {
			return nil, 0, ErrConflict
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
		event := map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "packages_sha256": crypt.Digest(live)}
		if replacement != nil {
			event["reference_replacement"] = replacement
		}
		return event, 201, nil
	})
	return err
}

// OPKGSignature reads Packages.sig while it was published for the live
// Packages; otherwise ErrConflict until the administrator signs again.
func (s *Store) OPKGSignature(ctx context.Context, i Identity, repo string, limit int, byteLimit int64) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != OPKGFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = opkgMetadataSize
		if a, err = readArtifact(ctx, tx, repo, OPKGSignaturePath, r.RequireReview, budget); err != nil {
			return err
		}
		if err = ValidateOPKGArtifact(a); err != nil {
			return err
		}
		var binding OPKGSignature
		json.Unmarshal(a.Metadata, &binding)
		live, err := opkgIndexInTx(ctx, tx, i, r, limit, byteLimit)
		if err != nil {
			return err
		}
		if crypt.Digest(live) != binding.PackagesSHA256 {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

// OPKGGroupPackage reads a package from the first group member holding it.
func (s *Store) OPKGGroupPackage(ctx context.Context, i Identity, group, path string, groupRevision int64) (Artifact, Repository, error) {
	return s.groupMemberArtifact(ctx, i, group, OPKGFormat, path, groupRevision, opkgMetadataSize, ValidateOPKGArtifact)
}

// OPKGProxyKind classifies a proxy path: "index" (Packages, Packages.gz),
// "signature" (Packages.sig) or "package".
func OPKGProxyKind(p string) (string, bool) {
	switch p {
	case "Packages", "Packages.gz":
		return "index", true
	case OPKGSignaturePath:
		return "signature", true
	}
	return "package", opkg.ValidFileName(p)
}

// ValidateOPKGProxyArtifact accepts a proxy's cached object.
func ValidateOPKGProxyArtifact(a Artifact) error {
	kind, ok := OPKGProxyKind(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	switch {
	case kind == "index" && (a.MediaType != OPKGUpstreamIndex || a.Size > opkg.MaxIndexBytes),
		kind == "signature" && (a.MediaType != OPKGSignatureMedia || a.Size > opkg.MaxSignatureBytes),
		kind == "package" && (a.MediaType != OPKGMedia || a.Size > opkg.MaxPackageBytes):
		return ErrConflict
	}
	return nil
}
