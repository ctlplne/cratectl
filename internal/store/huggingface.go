// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hfhub"
	"github.com/jackc/pgx/v5"
)

const (
	HuggingFaceFormat = "huggingface"
	HFObjectMedia     = "application/octet-stream"
	HFCommitMedia     = "application/vnd.cratectl.hf-commit+json"
	// hfCommitScan bounds how many newer withdrawn commits a branch read
	// passes over before it reports no consumable revision.
	hfCommitScan = 1024
)

// ErrHFParent reports that a commit named a parent other than the branch's
// current revision.
var ErrHFParent = errors.New("the branch moved since the parent commit was read")

// HFPrefix is the stored path prefix of one Hub repository.
func HFPrefix(kind, id string) (string, bool) {
	plural, ok := hfhub.Plural(kind)
	if !ok || !hfhub.ValidRepoID(id) {
		return "", false
	}
	return "hf/" + plural + "/" + id + "/", true
}

func HFObjectPath(prefix, sha256 string) string { return prefix + "objects/" + sha256 }
func HFCommitPath(prefix, oid string) string    { return prefix + "commits/" + oid + ".json" }

// HFRevision is a consumable commit: the commit and every object it names
// are current and allowed for the caller.
type HFRevision struct {
	ID      string
	Commit  hfhub.Commit
	Created time.Time
}

// ValidateHFCommitArtifact checks that a stored commit is canonical: its
// metadata encodes to bytes whose SHA-256 is the artifact digest and whose
// SHA-1 is the commit ID in its path.
func ValidateHFCommitArtifact(prefix string, a Artifact) (hfhub.Commit, string, error) {
	oid, ok := strings.CutPrefix(a.Path, prefix+"commits/")
	oid, ok2 := strings.CutSuffix(oid, ".json")
	if !ok || !ok2 || !hfhub.CommitID.MatchString(oid) || a.MediaType != HFCommitMedia || a.Size < 1 || a.Size > hfhub.MaxCommitBytes {
		return hfhub.Commit{}, "", ErrConflict
	}
	// Metadata is stored as jsonb, which normalizes its text; its canonical
	// re-encoding must be the stored bytes.
	var c hfhub.Commit
	if json.Unmarshal(a.Metadata, &c, json.RejectUnknownMembers(true)) != nil {
		return hfhub.Commit{}, "", ErrConflict
	}
	data, id, err := hfhub.Encode(c)
	if err != nil || id != oid || crypt.Digest(data) != a.Digest || int64(len(data)) != a.Size || HFCommitPath(hfPrefixOf(c), oid) != a.Path {
		return hfhub.Commit{}, "", ErrConflict
	}
	return c, oid, nil
}

// ValidateHFArtifact accepts a stored object or commit of a Hub repository.
func ValidateHFArtifact(a Artifact) error {
	parts := strings.SplitN(a.Path, "/", 6)
	if len(parts) != 6 || parts[0] != "hf" {
		return ErrConflict
	}
	kind := map[string]string{"models": "model", "datasets": "dataset"}[parts[1]]
	prefix, ok := HFPrefix(kind, parts[2]+"/"+parts[3])
	if !ok || parts[4] != "objects" && parts[4] != "commits" {
		return ErrConflict
	}
	if parts[4] == "objects" {
		if a.Path != HFObjectPath(prefix, a.Digest) || !uploadDigest.MatchString(a.Digest) || a.MediaType != HFObjectMedia || a.Size < 0 {
			return ErrConflict
		}
		return nil
	}
	_, _, err := ValidateHFCommitArtifact(prefix, a)
	return err
}

func hfPrefixOf(c hfhub.Commit) string {
	prefix, _ := HFPrefix(c.Type, c.Repo)
	return prefix
}

const hfConsumable = ` AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $2::boolean OR COALESCE(d.decision,a.decision)='allowed')`

// hfComplete reports whether every object a commit names is consumable with
// the digest and size it records.
func hfComplete(ctx context.Context, tx pgx.Tx, repo Repository, prefix string, c hfhub.Commit, review bool) (bool, error) {
	want := map[string]hfhub.File{}
	for _, f := range c.Files {
		want[HFObjectPath(prefix, f.SHA256)] = f
	}
	if len(want) == 0 {
		return true, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=ANY($3) AND a.media_type=$4`+hfConsumable, repo.Name, review, slices.Collect(maps.Keys(want)), HFObjectMedia)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var p, digest string
		var size int64
		if err := rows.Scan(&p, &digest, &size); err != nil {
			return false, err
		}
		if f := want[p]; f.SHA256 == digest && f.Size == size {
			found++
		}
	}
	return found == len(want), rows.Err()
}

// hfRevision resolves a branch or commit ID to a consumable revision. A
// branch is its newest commit, by commit time, whose commit and objects are
// all consumable; withdrawing a commit's bytes moves the branch back. With
// review, only allowed commits and objects are consumable: readers of a
// repository that requires review use it, while writers build on the newest
// commit that is neither deleted nor denied, reviewed or not.
func hfRevision(ctx context.Context, tx pgx.Tx, repo Repository, prefix, revision string, review bool) (HFRevision, error) {
	where := `a.repository=$1 AND a.media_type=$3 AND starts_with(a.path,$4)`
	args := []any{repo.Name, review, HFCommitMedia, prefix + "commits/"}
	switch {
	case hfhub.CommitID.MatchString(revision):
		where = `a.repository=$1 AND a.media_type=$3 AND a.path=$4`
		args[3] = HFCommitPath(prefix, revision)
	case revision == hfhub.Branch:
		where += ` AND a.metadata->>'branch'=$5`
		args = append(args, revision)
	default:
		return HFRevision{}, ErrNotFound
	}
	rows, err := tx.Query(ctx, `SELECT left(a.path,600),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=`+strconv.Itoa(hfhub.MaxCommitBytes*2)+` THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE `+where+hfConsumable+`
ORDER BY a.created_at DESC, a.path COLLATE "C" LIMIT `+strconv.Itoa(hfCommitScan), args...)
	if err != nil {
		return HFRevision{}, err
	}
	var candidates []HFRevision
	for rows.Next() {
		var a Artifact
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
			rows.Close()
			return HFRevision{}, err
		}
		c, oid, err := ValidateHFCommitArtifact(prefix, a)
		if err != nil {
			rows.Close()
			return HFRevision{}, err
		}
		candidates = append(candidates, HFRevision{ID: oid, Commit: c, Created: created})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return HFRevision{}, err
	}
	for _, candidate := range candidates {
		complete, err := hfComplete(ctx, tx, repo, prefix, candidate.Commit, review)
		if err != nil {
			return HFRevision{}, err
		}
		if complete {
			return candidate, nil
		}
	}
	return HFRevision{}, ErrNotFound
}

func hfRepository(ctx context.Context, tx pgx.Tx, i Identity, repo, action string) (Repository, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, action)
	if err != nil {
		return r, err
	}
	if r.Format != HuggingFaceFormat || r.Mode != "hosted" {
		return r, ErrConflict
	}
	return r, nil
}

// HFRevision resolves a revision of one Hub repository for a reader.
func (s *Store) HFRevision(ctx context.Context, i Identity, repo, kind, id, revision string) (HFRevision, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return HFRevision{}, ErrNotFound
	}
	var out HFRevision
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := hfRepository(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		out, err = hfRevision(ctx, tx, r, prefix, revision, r.RequireReview)
		return err
	})
	return out, err
}

// HFHead resolves a branch for a writer: the revision a new commit builds on,
// which in a repository that requires review may not yet be served.
func (s *Store) HFHead(ctx context.Context, i Identity, repo, kind, id, branch string) (HFRevision, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok || branch != hfhub.Branch {
		return HFRevision{}, ErrNotFound
	}
	var out HFRevision
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := hfRepository(ctx, tx, i, repo, "write")
		if err != nil {
			return err
		}
		out, err = hfRevision(ctx, tx, r, prefix, branch, false)
		return err
	})
	return out, err
}

// hfLock serializes writes to one Hub repository within the tenant.
func hfLock(ctx context.Context, tx pgx.Tx, i Identity, repo, prefix string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,7341))`, i.Tenant+"\n"+repo+"\n"+prefix)
	return err
}

// HFCreate creates a Hub repository with its initial, empty commit. A
// repository that has any stored commit, in any state, already exists.
func (s *Store) HFCreate(ctx context.Context, i Identity, repo, kind, id string, initial Artifact) error {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return ErrConflict
	}
	if _, _, err := ValidateHFCommitArtifact(prefix, initial); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "huggingface.repository.created", func(tx pgx.Tx) (any, int, error) {
		if _, err := hfRepository(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		if err := hfLock(ctx, tx, i, repo, prefix); err != nil {
			return nil, 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2))`, repo, prefix+"commits/").Scan(&exists); err != nil {
			return nil, 0, err
		}
		if exists {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{initial}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "type": kind, "id": id, "commit": initial.Path}, 201, nil
	})
	return err
}

// HFExists reports whether a Hub repository has any stored commit.
func (s *Store) HFExists(ctx context.Context, i Identity, repo, kind, id string) (bool, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return false, nil
	}
	var exists bool
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := hfRepository(ctx, tx, i, repo, "write"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2))`, repo, prefix+"commits/").Scan(&exists)
	})
	return exists, err
}

// HFCommitRequest is one commit to a branch. Objects are staged inline file
// contents to record; LFS lists objects the tree names that must already be
// stored. Build receives the branch's current revision and returns the new
// commit artifact, staged.
type HFCommitRequest struct {
	Kind, ID, Branch, Parent string
	Objects                  []Artifact
	LFS                      map[string]int64
	Build                    func(head HFRevision) (Artifact, error)
}

// HFCommit commits to a branch under the repository's write lock. The
// branch must currently resolve to the parent the client named, if any.
func (s *Store) HFCommit(ctx context.Context, i Identity, repo string, request HFCommitRequest) (string, error) {
	prefix, ok := HFPrefix(request.Kind, request.ID)
	if !ok || request.Branch != hfhub.Branch {
		return "", ErrNotFound
	}
	var oid string
	_, err := s.MutateRepository(ctx, i, repo, "", "", "huggingface.commit.created", func(tx pgx.Tx) (any, int, error) {
		r, err := hfRepository(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if err := hfLock(ctx, tx, i, repo, prefix); err != nil {
			return nil, 0, err
		}
		head, err := hfRevision(ctx, tx, r, prefix, request.Branch, false)
		if err != nil {
			return nil, 0, err
		}
		if request.Parent != "" && request.Parent != head.ID {
			return nil, 0, ErrHFParent
		}
		for sha, size := range request.LFS {
			var digest string
			var stored int64
			if err := tx.QueryRow(ctx, `SELECT digest,size FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND media_type=$3`,
				repo, HFObjectPath(prefix, sha), HFObjectMedia).Scan(&digest, &stored); err != nil || digest != sha || stored != size {
				if err == nil || errors.Is(err, pgx.ErrNoRows) {
					return nil, 0, ErrConflict
				}
				return nil, 0, err
			}
		}
		for _, a := range request.Objects {
			if a.Path != HFObjectPath(prefix, a.Digest) || a.MediaType != HFObjectMedia {
				return nil, 0, ErrConflict
			}
		}
		commit, err := request.Build(head)
		if err != nil {
			return nil, 0, err
		}
		c, id, err := ValidateHFCommitArtifact(prefix, commit)
		if err != nil || c.Parent != head.ID || c.Branch != request.Branch {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, append(slices.Clone(request.Objects), commit)); err != nil {
			return nil, 0, err
		}
		oid = id
		return map[string]any{"repository": repo, "path": commit.Path, "parent": head.ID, "files": len(c.Files)}, 201, nil
	})
	return oid, err
}

// HFObject reports a stored object of one Hub repository for an uploader.
func (s *Store) HFObject(ctx context.Context, i Identity, repo, kind, id, sha string) (Artifact, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return Artifact{}, ErrNotFound
	}
	return s.ArtifactForPublication(ctx, i, repo, HFObjectPath(prefix, sha))
}

// PublishHFObject records an uploaded LFS object.
func (s *Store) PublishHFObject(ctx context.Context, i Identity, repo, kind, id string, a Artifact) error {
	prefix, ok := HFPrefix(kind, id)
	if !ok || a.Path != HFObjectPath(prefix, a.Digest) || a.MediaType != HFObjectMedia {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "huggingface.object.published", func(tx pgx.Tx) (any, int, error) {
		if _, err := hfRepository(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// HFListLimit bounds the Hub repositories one listing considers. A listing
// that matches more fails rather than truncates; search and author narrow it.
const HFListLimit = 1000

// HFListing is one Hub repository with its current main revision.
type HFListing struct {
	ID       string
	Revision HFRevision
}

// HFSearch lists the Hub repositories of one type whose ID contains search,
// case-insensitively, under namespace author when it is given, that a reader
// can consume: those whose main branch resolves under the repository's
// policy. Results are ordered by ID.
func (s *Store) HFSearch(ctx context.Context, i Identity, repo, kind, search, author string) ([]HFListing, error) {
	plural, ok := hfhub.Plural(kind)
	if !ok || len(search) > 256 || author != "" && !hfhub.ValidRepoID(author+"/x") {
		return nil, ErrNotFound
	}
	root := "hf/" + plural + "/"
	var out []HFListing
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := hfRepository(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM (SELECT DISTINCT left(split_part(a.path,'/',3)||'/'||split_part(a.path,'/',4),200) AS id
FROM cratectl.artifacts a WHERE a.repository=$1 AND a.media_type=$2 AND starts_with(a.path,$3)
 AND ($4='' OR strpos(lower(split_part(a.path,'/',3)||'/'||split_part(a.path,'/',4)),lower($4))>0)
 AND ($5='' OR split_part(a.path,'/',3)=$5)) hub
ORDER BY id COLLATE "C" LIMIT $6`, repo, HFCommitMedia, root, search, author, HFListLimit+1)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(ids) > HFListLimit {
			return ErrMetadataLimit
		}
		for _, id := range ids {
			prefix, ok := HFPrefix(kind, id)
			if !ok {
				continue
			}
			rev, err := hfRevision(ctx, tx, r, prefix, hfhub.Branch, r.RequireReview)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			out = append(out, HFListing{ID: id, Revision: rev})
		}
		return nil
	})
	return out, err
}
