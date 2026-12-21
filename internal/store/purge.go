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

// PurgeItem is one retired artifact a purge marks.
type PurgeItem struct {
	Path      string    `json:"path"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Revision  int64     `json:"revision"`
	RetiredAt time.Time `json:"retired_at"`
}

// PurgePlan is the exact selection an apply marks. Skipped counts retired
// paths left alone due to a hold, recent retirement or incomplete Go
// version. More reports content beyond the applicable scan or target limit.
type PurgePlan struct {
	Repository     string         `json:"repository"`
	RetiredSeconds int64          `json:"retired_seconds"`
	Items          []PurgeItem    `json:"items"`
	Skipped        map[string]int `json:"skipped"`
	More           bool           `json:"more"`
	Digest         string         `json:"digest"`
	Purged         int            `json:"purged,omitempty"`
}

// purgePreview selects, in path order, retired and unpurged content whose
// retirement is older than the request's age and which no hold protects.
// OCI repositories are refused: their bytes are also named by tags and by
// image blob rows, which need reachability collection.
func purgePreview(ctx context.Context, tx pgx.Tx, i Identity, repo string, r PurgeRequest) (PurgePlan, error) {
	out := PurgePlan{Repository: repo, RetiredSeconds: r.RetiredSeconds, Items: []PurgeItem{}, Skipped: map[string]int{}}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	record, e := repositoryRecordInTx(ctx, tx, i, repo, "write")
	if e != nil {
		return out, e
	}
	if record.Format == "oci" || record.Mode != "hosted" {
		return out, ErrPurgeInput
	}
	if record.Format == "go" {
		e = selectGoPurge(ctx, tx, r, &out)
	} else {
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

func selectPathPurge(ctx context.Context, tx pgx.Tx, r PurgeRequest, out *PurgePlan) error {
	repo := out.Repository
	// A bounded scan: enough candidates to find MaxTargets eligible ones
	// among held and recent retirements.
	rows, e := tx.Query(ctx, `SELECT l.path FROM cratectl.artifact_lifecycle l WHERE l.repository=$1 AND l.deleted AND l.purged_at IS NULL ORDER BY l.path LIMIT $2`,
		repo, 10*r.MaxTargets+1)
	if e != nil {
		return e
	}
	var paths []string
	for rows.Next() {
		var p string
		if e = rows.Scan(&p); e != nil {
			rows.Close()
			return e
		}
		paths = append(paths, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if len(paths) > 10*r.MaxTargets {
		paths, out.More = paths[:10*r.MaxTargets], true
	}
	var cutoff time.Time
	if e = tx.QueryRow(ctx, `SELECT clock_timestamp()-make_interval(secs=>$1)`, float64(r.RetiredSeconds)).Scan(&cutoff); e != nil {
		return e
	}
	for _, p := range paths {
		state, e := artifactStateInTx(ctx, tx, repo, p)
		if e != nil {
			return e
		}
		switch {
		case state.Held:
			out.Skipped["held"]++
			continue
		case state.ChangedAt == nil || state.ChangedAt.After(cutoff):
			out.Skipped["recent"]++
			continue
		}
		if len(out.Items) == r.MaxTargets {
			out.More = true
			break
		}
		var size int64
		if e = tx.QueryRow(ctx, `SELECT size FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND digest=$3`, repo, p, state.Digest).Scan(&size); e != nil {
			return e
		}
		out.Items = append(out.Items, PurgeItem{Path: p, Digest: state.Digest, Size: size, Revision: state.Revision, RetiredAt: state.ChangedAt.UTC()})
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
		sequence, e := nextEventSequence(ctx, tx, i)
		if e != nil {
			return nil, 0, e
		}
		for _, item := range out.Items {
			tag, e := tx.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET purged_at=clock_timestamp(),revision=revision+1,reason=$5,actor=$6,changed_at=clock_timestamp(),change_sequence=$7
 WHERE repository=$1 AND path=$2 AND digest=$3 AND revision=$4 AND deleted AND purged_at IS NULL`, repo, item.Path, item.Digest, item.Revision, r.Reason, i.Actor, sequence)
			if e != nil {
				return nil, 0, e
			}
			if tag.RowsAffected() != 1 {
				return nil, 0, ErrPurgeChanged
			}
		}
		out.Purged = len(out.Items)
		return out, 200, nil
	})
}
