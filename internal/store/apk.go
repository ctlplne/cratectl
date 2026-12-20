// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/apk"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Hosted and group Alpine repositories (ADR 0127) store packages at
// ARCH/NAME-VERSION.apk with their index entry rendered at publication. Each
// architecture's APKINDEX.tar.gz is signed by the customer with abuild-sign
// and served only while its unsigned part is the live index.
const (
	APKFormat       = "apk"
	APKMedia        = "application/vnd.alpine.package"
	APKIndexMedia   = "application/vnd.alpine.signed-index"
	apkMetadataSize = 64 << 10
)

// APKPackage is a stored package's metadata.
type APKPackage struct {
	Stanza    string `json:"stanza"`
	Arch      string `json:"arch"`
	Validated bool   `json:"apk_validated"`
}

// APKSignedIndex is a stored signed index's binding.
type APKSignedIndex struct {
	UnsignedSHA256 string `json:"unsigned_sha256"`
	UnsignedSize   int64  `json:"unsigned_size"`
	Validated      bool   `json:"apk_index_validated"`
}

// APKIndexPath is an architecture's signed index path.
func APKIndexPath(arch string) string { return arch + "/APKINDEX.tar.gz" }

// ParseAPKIndexPath recognizes ARCH/APKINDEX.tar.gz for a real architecture.
func ParseAPKIndexPath(p string) (string, bool) {
	arch, ok := strings.CutSuffix(p, "/APKINDEX.tar.gz")
	return arch, ok && arch != "noarch" && apk.ValidArch(arch)
}

// ValidateAPKArtifact checks a stored package or signed index reference.
func ValidateAPKArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > apkMetadataSize {
		return ErrConflict
	}
	if _, ok := ParseAPKIndexPath(a.Path); ok {
		var m APKSignedIndex
		if a.MediaType != APKIndexMedia || a.Size > apk.MaxIndexBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || !uploadDigest.MatchString(m.UnsignedSHA256) {
			return ErrConflict
		}
		return nil
	}
	arch, _, ok := apk.ParsePath(a.Path)
	var m APKPackage
	if !ok || a.MediaType != APKMedia || a.Size > apk.MaxPackageBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.Arch != arch || !strings.HasPrefix(m.Stanza, "C:Q1") {
		return ErrConflict
	}
	return nil
}

// PublishAPK commits one immutable package to a hosted repository.
func (s *Store) PublishAPK(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateAPKArtifact(a); err != nil {
		return err
	}
	if _, ok := ParseAPKIndexPath(a.Path); ok {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "apk.package.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != APKFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// apkSources lists a hosted repository, or a group's hosted members, with
// the review each applies.
func apkSources(ctx context.Context, tx pgx.Tx, i Identity, r Repository) ([]string, []bool, error) {
	if r.Format != APKFormat {
		return nil, nil, ErrConflict
	}
	if r.Mode == "hosted" {
		return []string{r.Name}, []bool{r.RequireReview}, nil
	}
	if r.Mode != "group" {
		return nil, nil, ErrConflict
	}
	g, members, err := hostedGroupInTx(ctx, tx, i, r.Name, APKFormat, r.SourceRevision)
	if err != nil {
		return nil, nil, err
	}
	reviews := []bool{}
	for _, m := range g.Settings.Members {
		reviews = append(reviews, g.RequireReview || members[m].RequireReview)
	}
	return g.Settings.Members, reviews, nil
}

// apkUnsignedIndexInTx builds an architecture's unsigned index from the
// consumable packages of that architecture and noarch. A group lists each
// file name once, from the first member holding it; a path an earlier member
// holds in any state, withheld or not, is not listed from a lower member.
func apkUnsignedIndexInTx(ctx context.Context, tx pgx.Tx, i Identity, r Repository, arch string, limit int, byteLimit int64) ([]byte, error) {
	if limit < 1 || byteLimit < 1 || arch == "noarch" || !apk.ValidArch(arch) {
		return nil, ErrNotFound
	}
	sources, reviews, err := apkSources(ctx, tx, i, r)
	if err != nil {
		return nil, err
	}
	stanzas := []string{}
	seen := map[string]bool{}
	var used int64
	for n, source := range sources {
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.media_type=$2 AND (starts_with(a.path,$6) OR starts_with(a.path,'noarch/')) AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')`+heldByEarlierMember(7)+` ORDER BY a.path COLLATE "C" LIMIT $4`,
			source, APKMedia, reviews[n], limit+1, apkMetadataSize, arch+"/", sources[:n])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				rows.Close()
				return nil, err
			}
			if err := ValidateAPKArtifact(a); err != nil {
				rows.Close()
				return nil, err
			}
			_, file, _ := apk.ParsePath(a.Path)
			if seen[file] {
				continue
			}
			seen[file] = true
			var m APKPackage
			json.Unmarshal(a.Metadata, &m)
			used += int64(len(m.Stanza))
			if len(stanzas) >= limit || used > byteLimit {
				rows.Close()
				return nil, ErrMetadataLimit
			}
			stanzas = append(stanzas, m.Stanza)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return apk.UnsignedIndex(stanzas)
}

// APKUnsignedIndex returns the architecture's live unsigned index, which
// the customer signs with abuild-sign.
func (s *Store) APKUnsignedIndex(ctx context.Context, i Identity, repo, arch string, limit int, byteLimit int64) ([]byte, error) {
	var out []byte
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		out, err = apkUnsignedIndexInTx(ctx, tx, i, r, arch, limit, byteLimit)
		return err
	})
	return out, err
}

// PublishAPKIndex records a customer-signed index only while its unsigned
// part is the live index; administrators of hosted and group repositories.
func (s *Store) PublishAPKIndex(ctx context.Context, i Identity, repo, arch string, a Artifact, limit int, byteLimit int64) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if err := ValidateAPKArtifact(a); err != nil || a.Path != APKIndexPath(arch) {
		return ErrConflict
	}
	var binding APKSignedIndex
	json.Unmarshal(a.Metadata, &binding)
	_, err := s.Mutate(ctx, i, "", "", "apk.index.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != APKFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return nil, 0, ErrDenied
		}
		live, err := apkUnsignedIndexInTx(ctx, tx, i, r, arch, limit, byteLimit)
		if err != nil {
			return nil, 0, err
		}
		if crypt.Digest(live) != binding.UnsignedSHA256 || int64(len(live)) != binding.UnsignedSize {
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
		event := map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "unsigned_sha256": binding.UnsignedSHA256}
		if replacement != nil {
			event["reference_replacement"] = replacement
		}
		return event, 201, nil
	})
	return err
}

// APKIndex reads an architecture's signed index while it still signs the
// live index; a stale signature is ErrConflict until it is re-signed.
func (s *Store) APKIndex(ctx context.Context, i Identity, repo, arch string, limit int, byteLimit int64) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != APKFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = apkMetadataSize
		if a, err = readArtifact(ctx, tx, repo, APKIndexPath(arch), r.RequireReview, budget); err != nil {
			return err
		}
		if err = ValidateAPKArtifact(a); err != nil {
			return err
		}
		var binding APKSignedIndex
		json.Unmarshal(a.Metadata, &binding)
		live, err := apkUnsignedIndexInTx(ctx, tx, i, r, arch, limit, byteLimit)
		if err != nil {
			return err
		}
		if crypt.Digest(live) != binding.UnsignedSHA256 {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

// APKGroupPackage reads a package from the first group member holding it
// under the architecture or noarch; a withheld copy there fails closed.
func (s *Store) APKGroupPackage(ctx context.Context, i Identity, group, arch, file string, groupRevision int64) (Artifact, Repository, error) {
	validate := func(a Artifact) error { return ValidateAPKArtifact(a) }
	a, owner, err := s.groupMemberArtifact(ctx, i, group, APKFormat, arch+"/"+file, groupRevision, apkMetadataSize, validate)
	if errors.Is(err, ErrNotFound) && arch != "noarch" {
		return s.groupMemberArtifact(ctx, i, group, APKFormat, "noarch/"+file, groupRevision, apkMetadataSize, validate)
	}
	return a, owner, err
}
