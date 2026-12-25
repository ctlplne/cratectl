// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// MinPurgeRetiredSeconds is the shortest time content stays retired, and
// restorable, before it may be purged.
const MinPurgeRetiredSeconds = 3600

// MaxPurgeTargets bounds one purge.
const MaxPurgeTargets = 1000

// ErrPurgeInput reports an invalid purge request; ErrPurgeChanged reports an
// apply whose preview no longer describes the repository.
var (
	ErrPurgeInput   = errors.New("invalid purge request")
	ErrPurgeChanged = errors.New("purge preview no longer matches")
)

// PurgeRequest selects retired content for purging (ADR 0156). A dry run
// previews; an apply names the preview's digest.
type PurgeRequest struct {
	RetiredSeconds int64  `json:"retired_seconds"`
	MaxTargets     int    `json:"max_targets"`
	Reason         string `json:"reason"`
	DryRun         bool   `json:"dry_run"`
	PreviewDigest  string `json:"preview_digest,omitempty"`
}

func (r PurgeRequest) validate() error {
	if r.RetiredSeconds < MinPurgeRetiredSeconds || r.RetiredSeconds > 10*365*86400 || r.MaxTargets < 1 || r.MaxTargets > MaxPurgeTargets ||
		!utf8.ValidString(r.Reason) || !validLifecycleReason(r.Reason) || len(r.Reason) == 0 || r.DryRun == (r.PreviewDigest != "") ||
		r.PreviewDigest != "" && !uploadDigest.MatchString(r.PreviewDigest) {
		return ErrPurgeInput
	}
	return nil
}

// PurgeItem is one retired artifact a purge marks. Unnamed is a layer of an
// OCI repository that was not retired but that no kept manifest names;
// RetiredAt is then when it was stored or last changed (ADR 0244).
type PurgeItem struct {
	Path      string    `json:"path"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Revision  int64     `json:"revision"`
	RetiredAt time.Time `json:"retired_at"`
	Unnamed   bool      `json:"unnamed,omitempty"`
}

// PurgePlan is the exact selection an apply marks. Skipped counts retired
// paths left alone due to a hold, recent retirement, incomplete Go version
// or a kept image that names them. More reports eligible content beyond the target limit.
type PurgePlan struct {
	Repository     string         `json:"repository"`
	RetiredSeconds int64          `json:"retired_seconds"`
	Items          []PurgeItem    `json:"items"`
	Skipped        map[string]int `json:"skipped"`
	More           bool           `json:"more"`
	Digest         string         `json:"digest"`
	Purged         int            `json:"purged,omitempty"`
}

// purgeRecord is what the journal records of a purge.
type purgeRecord struct {
	PurgePlan
	MaxTargets int    `json:"max_targets"`
	Reason     string `json:"reason"`
}

// purgeRepository checks the same authority and format for manual and
// scheduled work.
func purgeRepository(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	if i.Role != "admin" {
		return Repository{}, ErrDenied
	}
	record, err := repositoryRecordInTx(ctx, tx, i, repo, "write")
	if err != nil {
		return Repository{}, err
	}
	if record.Mode != "hosted" {
		return Repository{}, ErrPurgeInput
	}
	return record, nil
}

func purgePreview(ctx context.Context, tx pgx.Tx, i Identity, repo string, r PurgeRequest) (PurgePlan, error) {
	record, err := purgeRepository(ctx, tx, i, repo)
	if err != nil {
		return PurgePlan{}, err
	}
	return selectPurge(ctx, tx, record, r)
}

// selectPurge selects retired, unpurged paths old enough for this request
// and free of holds, after purgeRepository has authorized the repository.
func selectPurge(ctx context.Context, tx pgx.Tx, record Repository, r PurgeRequest) (PurgePlan, error) {
	repo := record.Name
	out := PurgePlan{Repository: repo, RetiredSeconds: r.RetiredSeconds, Items: []PurgeItem{}, Skipped: map[string]int{}}
	var e error
	switch record.Format {
	case "go":
		e = selectGoPurge(ctx, tx, r, &out)
	case "oci":
		e = selectOCIPurge(ctx, tx, record, r, &out)
	default:
		e = selectPathPurge(ctx, tx, r, &out)
	}
	if e != nil {
		return out, e
	}
	raw, e := json.Marshal(struct {
		Repository string      `json:"repository"`
		Retired    int64       `json:"retired_seconds"`
		Items      []PurgeItem `json:"items"`
	}{repo, r.RetiredSeconds, out.Items})
	if e != nil {
		return out, e
	}
	out.Digest = crypt.Digest(raw)
	return out, nil
}

// Filter before limiting so a prefix of held, referenced or recent retirements
// can't hide an eligible path indefinitely. Return their counts and at most one
// extra path to distinguish another batch from the end of the selection.
func selectPathPurge(ctx context.Context, tx pgx.Tx, r PurgeRequest, out *PurgePlan) error {
	query := `WITH ` + releasedEver + `,candidates AS (
 SELECT l.path,CASE WHEN (` + legacyHoldActive + `) OR ` + caseHoldActive + ` OR ` + matterHoldActive + ` THEN 'held'
      WHEN ` + releasedFile("l") + ` THEN 'referenced'
      WHEN l.changed_at>statement_timestamp()-make_interval(secs=>$2) THEN 'recent'
      ELSE 'eligible' END AS reason
 FROM cratectl.artifact_lifecycle l
 WHERE l.repository=$1 AND l.deleted AND l.purged_at IS NULL
)
SELECT ARRAY(SELECT path FROM candidates WHERE reason='eligible' ORDER BY path COLLATE "C" LIMIT $3),
 count(*) FILTER(WHERE reason='held'),count(*) FILTER(WHERE reason='referenced'),count(*) FILTER(WHERE reason='recent')
FROM candidates`
	var paths []string
	var held, referenced, recent int
	if err := tx.QueryRow(ctx, query, out.Repository, float64(r.RetiredSeconds), r.MaxTargets+1).Scan(&paths, &held, &referenced, &recent); err != nil {
		return err
	}
	for reason, n := range map[string]int{"held": held, "referenced": referenced, "recent": recent} {
		if n > 0 {
			out.Skipped[reason] = n
		}
	}
	if len(paths) > r.MaxTargets {
		out.More = true
		paths = paths[:r.MaxTargets]
	}
	if len(paths) == 0 {
		return nil
	}
	// Resolve exact artifact bindings in one bounded query. A disappearing
	// or changed path must never silently shorten a confirmed batch.
	rows, err := tx.Query(ctx, `SELECT l.path,l.digest,a.size,l.revision,l.changed_at,octet_length(l.actor)
 FROM unnest($2::text[]) WITH ORDINALITY AS p(path,n)
 JOIN cratectl.artifact_lifecycle l ON l.repository=$1 AND l.path=p.path AND l.deleted AND l.purged_at IS NULL
 JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.digest)=(l.tenant,l.repository,l.path,l.digest)
 WHERE NOT ((`+legacyHoldActive+`) OR `+caseHoldActive+` OR `+matterHoldActive+`)
 AND l.changed_at<=statement_timestamp()-make_interval(secs=>$3)
 ORDER BY p.n LIMIT $4`, out.Repository, paths, float64(r.RetiredSeconds), len(paths))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var item PurgeItem
		var actorBytes int
		if err := rows.Scan(&item.Path, &item.Digest, &item.Size, &item.Revision, &item.RetiredAt, &actorBytes); err != nil {
			return err
		}
		if actorBytes > 256 {
			return ErrMetadataLimit
		}
		if item.Path != paths[len(out.Items)] {
			return ErrPurgeChanged
		}
		item.RetiredAt = item.RetiredAt.UTC()
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(out.Items) != len(paths) {
		return ErrPurgeChanged
	}
	return nil
}

// PurgeRetired previews a purge, or applies an exact previewed one: each
// selected artifact's lifecycle record is marked purged under its previewed
// revision, in one journaled transaction, so an interrupted apply changes
// nothing and can simply run again. CAS reclamation then removes bytes that
// nothing else names.
func (s *Store) PurgeRetired(ctx context.Context, i Identity, repo, key, fp string, r PurgeRequest) (Result, error) {
	if e := r.validate(); e != nil {
		return Result{}, e
	}
	if r.DryRun {
		var out PurgePlan
		e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
			var e error
			out, e = purgePreview(ctx, tx, i, repo, r)
			return e
		})
		return jsonResult(out, 200, e)
	}
	return s.MutateRepository(ctx, i, repo, key, fp, "repository.purge.applied", func(tx pgx.Tx) (any, int, error) {
		out, e := purgePreview(ctx, tx, i, repo, r)
		if e != nil {
			return nil, 0, e
		}
		if out.Digest != r.PreviewDigest {
			return nil, 0, ErrPurgeChanged
		}
		if err := applyPurgeBatch(ctx, tx, i, &out, r.Reason); err != nil {
			return nil, 0, err
		}
		return answered{purgeRecord{out, r.MaxTargets, r.Reason}, out}, 200, nil
	})
}

// applyPurgeBatch runs inside the tenant write transaction that appends
// the purge event. Every selected path must still match. A missing,
// repeated or changed target aborts the transaction, including all other
// updates made by the same statement.
func applyPurgeBatch(ctx context.Context, tx pgx.Tx, i Identity, plan *PurgePlan, reason string) error {
	count := len(plan.Items)
	if count == 0 {
		return nil
	}
	if count > MaxPurgeTargets {
		return ErrPurgeInput
	}
	paths, digests, revisions, unnamed := []string{}, []string{}, []int64{}, []PurgeItem{}
	for _, item := range plan.Items {
		if item.Unnamed {
			unnamed = append(unnamed, item)
			continue
		}
		paths, digests, revisions = append(paths, item.Path), append(digests, item.Digest), append(revisions, item.Revision)
	}
	sequence, err := nextEventSequence(ctx, tx, i)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE cratectl.artifact_lifecycle AS l
SET purged_at=clock_timestamp(),revision=l.revision+1,reason=$6,actor=$7,changed_at=clock_timestamp(),change_sequence=$8
FROM unnest($3::text[],$4::text[],$5::bigint[]) AS target(path,digest,revision)
WHERE l.tenant=$1 AND l.repository=$2 AND l.path=target.path AND l.digest=target.digest
AND l.revision=target.revision AND l.deleted AND l.purged_at IS NULL`,
		i.Tenant, plan.Repository, paths, digests, revisions, reason, i.Actor, sequence)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(paths)) {
		return ErrPurgeChanged
	}
	if len(unnamed) > 0 {
		if err := purgeUnnamedLayers(ctx, tx, i, plan.Repository, unnamed, reason, sequence); err != nil {
			return err
		}
	}
	plan.Purged = count
	return nil
}
