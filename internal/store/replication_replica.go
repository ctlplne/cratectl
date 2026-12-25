// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"github.com/jackc/pgx/v5"
)

// ReplicationWithdrawReason marks a lifecycle deletion made by replication,
// so a replica restores only what it withdrew itself.
const ReplicationWithdrawReason = "Replication withdrew this path because its source"

// replicationLifecycleBudget bounds the metadata a replica's lifecycle change
// reads for one path.
const replicationLifecycleBudget = 1000000

// ReplicationPass is one leased run of a replica's reconciliation.
type ReplicationPass struct {
	Repository Repository
	Generation int64
	Cursor     string
	Token      string
}

// ReplicationStatus is a replica's recorded progress.
type ReplicationStatus struct {
	Generation       int64      `json:"generation"`
	Cursor           string     `json:"cursor"`
	PassStartedAt    *time.Time `json:"pass_started_at,omitempty"`
	LastCompleteAt   *time.Time `json:"last_complete_at,omitempty"`
	LastAttemptAt    *time.Time `json:"last_attempt_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	EntriesCopied    int64      `json:"entries_copied"`
	BytesCopied      int64      `json:"bytes_copied"`
	EntriesWithdrawn int64      `json:"entries_withdrawn"`
	Running          bool       `json:"running"`
	Conflicts        int64      `json:"conflicts"`
	ScheduleEnabled  bool       `json:"schedule_enabled"`
	AuthorizedActor  string     `json:"authorized_actor,omitempty"`
	NextDueAt        *time.Time `json:"next_due_at,omitempty"`
}

// ReplicationConflict is a path a pass refused to overwrite.
type ReplicationConflict struct {
	Path         string    `json:"path"`
	LocalDigest  string    `json:"local_digest"`
	SourceDigest string    `json:"source_digest"`
	Generation   int64     `json:"generation"`
	ObservedAt   time.Time `json:"observed_at"`
	// Resolution is an administrator's decision: keep the replica's copy, or
	// adopt the source's bytes on the next pass. Empty means open.
	Resolution       string     `json:"resolution,omitempty"`
	ResolvedBy       string     `json:"resolved_by,omitempty"`
	ResolutionReason string     `json:"resolution_reason,omitempty"`
	ResolvedAt       *time.Time `json:"resolved_at,omitempty"`
}

// ReplicationConflictResolution decides one recorded conflict. The digests
// must still be the recorded ones, so a decision never applies to bytes its
// author did not see.
type ReplicationConflictResolution struct {
	Path         string `json:"path"`
	LocalDigest  string `json:"local_digest"`
	SourceDigest string `json:"source_digest"`
	Resolution   string `json:"resolution"`
	Reason       string `json:"reason"`
}

// scheduledReplicationInTx admits a pull replica or a push source, the two
// repositories whose passes a schedule can run.
func scheduledReplicationInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	if i.Role != "admin" {
		return Repository{}, ErrDenied
	}
	r, err := repositoryInTx(ctx, tx, i, repo, "write")
	if err != nil {
		return r, err
	}
	pull := r.Settings.Replication != nil && r.Settings.Replication.Mode != "push"
	if r.Mode != "hosted" || !ReplicableFormat(r.Format) || !pull && r.Settings.ReplicationPush == nil {
		return r, ErrConflict
	}
	return r, nil
}

func replicaInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	if i.Role != "admin" {
		return Repository{}, ErrDenied
	}
	r, err := repositoryInTx(ctx, tx, i, repo, "write")
	if err != nil {
		return r, err
	}
	if r.Mode != "hosted" || r.Settings.Replication == nil || !ReplicableFormat(r.Format) {
		return r, ErrConflict
	}
	return r, nil
}

// AcquireReplicationPass leases a replica's reconciliation to one runner. A
// pass whose last page committed starts a new generation; otherwise the run
// resumes the interrupted pass from its committed cursor.
func (s *Store) AcquireReplicationPass(ctx context.Context, i Identity, repo, token string, lease time.Duration) (ReplicationPass, error) {
	out := ReplicationPass{Token: token}
	if len(token) < 32 || len(token) > 128 || lease < time.Second || lease > time.Hour {
		return out, ErrConflict
	}
	err := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		r, err := replicaInTx(ctx, tx, i, repo)
		if errors.Is(err, ErrConflict) && r.Settings.ReplicationPush != nil {
			// A push source leases its own row so two pushes never overlap.
			r, err = scheduledReplicationInTx(ctx, tx, i, repo)
		}
		if err != nil {
			return err
		}
		out.Repository = r
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.replication_state(tenant,repository) VALUES($1,$2) ON CONFLICT DO NOTHING`, i.Tenant, repo); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE cratectl.replication_state SET
 generation=CASE WHEN cursor='' AND (pass_started_at IS NULL OR last_complete_at>=pass_started_at) THEN generation+1 ELSE generation END,
 pass_started_at=CASE WHEN cursor='' AND (pass_started_at IS NULL OR last_complete_at>=pass_started_at) THEN clock_timestamp() ELSE pass_started_at END,
 lease_token=$2,lease_until=clock_timestamp()+make_interval(secs=>$3),last_attempt_at=clock_timestamp()
WHERE repository=$1 AND (lease_token='' OR lease_until<=clock_timestamp()) RETURNING generation,cursor`, repo, token, lease.Seconds()).Scan(&out.Generation, &out.Cursor)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrBusy
	}
	return out, err
}

func leasedReplicationInTx(ctx context.Context, tx pgx.Tx, i Identity, pass ReplicationPass) error {
	if _, err := replicaInTx(ctx, tx, i, pass.Repository.Name); err != nil {
		return err
	}
	var generation int64
	err := tx.QueryRow(ctx, `SELECT generation FROM cratectl.replication_state WHERE repository=$1 AND lease_token=$2 AND lease_until>clock_timestamp() FOR UPDATE`, pass.Repository.Name, pass.Token).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && generation != pass.Generation {
		return ErrLeaseLost
	}
	return err
}

// ReplicationLocal is what a replica holds at one path.
type ReplicationLocal struct {
	Exists, Deleted, Withdrawn, Held bool
	Digest                           string
}

func replicationLocalInTx(ctx context.Context, tx pgx.Tx, repo, path string) (ReplicationLocal, error) {
	var l ReplicationLocal
	var reason string
	err := tx.QueryRow(ctx, `SELECT a.digest,COALESCE(l.deleted,false),COALESCE(l.reason,''),COALESCE(l.hold_reason,'')<>'' AND (l.hold_until IS NULL OR l.hold_until>clock_timestamp())
FROM cratectl.artifacts a LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=(a.tenant,a.repository,a.path)
WHERE a.repository=$1 AND a.path=$2`, repo, path).Scan(&l.Digest, &l.Deleted, &reason, &l.Held)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, nil
	}
	l.Exists, l.Withdrawn = err == nil, strings.HasPrefix(reason, ReplicationWithdrawReason)
	return l, err
}

// ReplicationHolds reports what the replica holds at a path.
func (s *Store) ReplicationHolds(ctx context.Context, i Identity, pass ReplicationPass, path string) (ReplicationLocal, error) {
	var l ReplicationLocal
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		l, err = replicationLocalInTx(ctx, tx, pass.Repository.Name, path)
		return err
	})
	return l, err
}

// ApplyReplicationEntry reconciles one feed entry under the pass lease and
// returns what happened: copied, restored, unchanged, conflict, withdrawn,
// held or absent. A present entry the replica lacks commits only with a
// staged object that verified against the entry's digest and size.
func (s *Store) ApplyReplicationEntry(ctx context.Context, i Identity, pass ReplicationPass, e ReplicationEntry, origin []ReplicationHop, staged *blob.Object) (string, error) {
	if len(origin) == 0 || len(origin) > ReplicationOriginHops {
		return "", ErrConflict
	}
	hops, err := json.Marshal(origin)
	if err != nil {
		return "", err
	}
	outcome := ""
	_, err = s.MutateRepository(ctx, i, pass.Repository.Name, "", "", "replication.entry.applied", func(tx pgx.Tx) (any, int, error) {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return nil, 0, err
		}
		local, err := replicationLocalInTx(ctx, tx, pass.Repository.Name, e.Path)
		if err != nil {
			return nil, 0, err
		}
		repo := pass.Repository.Name
		withdraw := func(why string) (any, int, error) {
			if !local.Exists || local.Deleted {
				outcome = "absent"
				return nil, 0, errReplicationUnchanged
			}
			if local.Held {
				outcome = "held"
				return nil, 0, errReplicationUnchanged
			}
			state, err := artifactStateInTx(ctx, tx, repo, e.Path)
			if err != nil {
				return nil, 0, err
			}
			if _, err := changeArtifactStateReferenced(ctx, tx, i, repo, ArtifactStateRequest{Path: e.Path, Digest: local.Digest, Action: "delete", ExpectedRevision: state.Revision,
				Reason: ReplicationWithdrawReason + " " + why + "."}, replicationLifecycleBudget, nil, true); err != nil {
				return nil, 0, err
			}
			outcome = "withdrawn"
			_, err = tx.Exec(ctx, `UPDATE cratectl.replication_state SET entries_withdrawn=entries_withdrawn+1 WHERE repository=$1`, repo)
			return map[string]any{"repository": repo, "path": e.Path, "outcome": outcome}, 200, err
		}
		switch {
		case e.State == "withdrawn" && e.Reason == "policy":
			return withdraw("withdrew it under its policy")
		case e.State == "withdrawn" && pass.Repository.Settings.Replication.Deletion == "mirror":
			return withdraw("deleted it")
		case e.State == "withdrawn":
			outcome = "retained"
			return nil, 0, errReplicationUnchanged
		case local.Exists && local.Digest != e.Digest && e.State == "present":
			resolution, err := replicationResolutionInTx(ctx, tx, repo, e.Path, local.Digest, e.Digest)
			if err != nil {
				return nil, 0, err
			}
			switch {
			case resolution == "keep":
				// The administrator kept the replica's copy of these bytes.
				outcome = "kept"
				return nil, 0, errReplicationBookkeeping
			case resolution == "adopt" && staged != nil && staged.Digest == e.Digest && staged.Size == e.Size && !local.Deleted && !local.Held:
				if _, err := tx.Exec(ctx, `UPDATE cratectl.artifacts SET digest=$3,size=$4,media_type=$5,metadata=$6 WHERE repository=$1 AND path=$2 AND digest=$7`,
					repo, e.Path, e.Digest, e.Size, e.MediaType, replicationMetadata(e.Metadata), local.Digest); err != nil {
					return nil, 0, err
				}
				if _, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET entries_copied=entries_copied+1,bytes_copied=bytes_copied+$2 WHERE repository=$1`, repo, e.Size); err != nil {
					return nil, 0, err
				}
				outcome = "adopted"
			default:
				outcome = "conflict"
				// A conflict over other bytes than a decision named reopens.
				_, err := tx.Exec(ctx, `INSERT INTO cratectl.replication_conflicts AS c(tenant,repository,path,local_digest,source_digest,generation) VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT(tenant,repository,path) DO UPDATE SET generation=excluded.generation,observed_at=clock_timestamp(),
 resolution=CASE WHEN c.local_digest=excluded.local_digest AND c.source_digest=excluded.source_digest THEN c.resolution ELSE '' END,
 resolved_by=CASE WHEN c.local_digest=excluded.local_digest AND c.source_digest=excluded.source_digest THEN c.resolved_by ELSE '' END,
 resolution_reason=CASE WHEN c.local_digest=excluded.local_digest AND c.source_digest=excluded.source_digest THEN c.resolution_reason ELSE '' END,
 resolved_at=CASE WHEN c.local_digest=excluded.local_digest AND c.source_digest=excluded.source_digest THEN c.resolved_at END,
 local_digest=excluded.local_digest,source_digest=excluded.source_digest`,
					i.Tenant, repo, e.Path, local.Digest, e.Digest, pass.Generation)
				return map[string]any{"repository": repo, "path": e.Path, "outcome": outcome}, 200, err
			}
		case local.Exists && local.Deleted && !local.Withdrawn:
			// An administrator deleted the replica's copy: keep that decision.
			outcome = "retained"
		case local.Exists && local.Deleted:
			graph, err := restorationGraph(ctx, tx, repo, e.Path)
			if err != nil {
				return nil, 0, err
			}
			state, err := artifactStateInTx(ctx, tx, repo, e.Path)
			if err != nil {
				return nil, 0, err
			}
			if _, err := changeArtifactState(ctx, tx, i, repo, ArtifactStateRequest{Path: e.Path, Digest: local.Digest, Action: "restore", ExpectedRevision: state.Revision,
				Reason: "Replication restored this path because its source presents it again."}, replicationLifecycleBudget, graph); err != nil {
				return nil, 0, err
			}
			outcome = "restored"
		case local.Exists:
			outcome = "unchanged"
			if pass.Repository.Format == "nuget" {
				changed, held, err := syncReplicationNuGetListing(ctx, tx, repo, e)
				if err != nil {
					return nil, 0, err
				}
				if held {
					outcome = "held"
				} else if changed {
					outcome = "updated"
				}
			}
			if pass.Repository.Format == "pypi" {
				changed, err := syncReplicationYank(ctx, tx, i, repo, e)
				if err != nil {
					return nil, 0, err
				}
				if changed {
					outcome = "updated"
				}
			}
		default:
			if staged == nil || staged.Digest != e.Digest || staged.Size != e.Size {
				return nil, 0, ErrConflict
			}
			if err := insertReplicatedArtifact(ctx, tx, i, pass.Repository, e); err != nil {
				return nil, 0, err
			}
			// Keep the source's publication time, never a future one.
			if e.Created != nil {
				if _, err := tx.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=least($3::timestamptz,created_at) WHERE repository=$1 AND path=$2`, repo, e.Path, *e.Created); err != nil {
					return nil, 0, err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET entries_copied=entries_copied+1,bytes_copied=bytes_copied+$2 WHERE repository=$1`, repo, e.Size); err != nil {
				return nil, 0, err
			}
			if pass.Repository.Format == "pypi" {
				if _, err := syncReplicationYank(ctx, tx, i, repo, e); err != nil {
					return nil, 0, err
				}
			}
			outcome = "copied"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.replication_entries(tenant,repository,path,origin,generation) VALUES($1,$2,$3,$4,$5)
ON CONFLICT(tenant,repository,path) DO UPDATE SET origin=excluded.origin,generation=excluded.generation`, i.Tenant, repo, e.Path, hops, pass.Generation); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.replication_conflicts WHERE repository=$1 AND path=$2`, repo, e.Path); err != nil {
			return nil, 0, err
		}
		if outcome == "unchanged" || outcome == "retained" || outcome == "held" {
			// Bookkeeping only: commit it, but record no journal event.
			return nil, 0, errReplicationBookkeeping
		}
		return map[string]any{"repository": repo, "path": e.Path, "outcome": outcome}, 200, nil
	})
	if errors.Is(err, errReplicationUnchanged) {
		return outcome, nil
	}
	if errors.Is(err, errReplicationDeferred) {
		// Nothing committed; the pass applies it once its children arrive.
		return "deferred", nil
	}
	if errors.Is(err, errReplicationBookkeeping) {
		return outcome, s.Tx(ctx, i, true, func(tx pgx.Tx) error {
			if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO cratectl.replication_entries(tenant,repository,path,origin,generation) VALUES($1,$2,$3,$4,$5)
ON CONFLICT(tenant,repository,path) DO UPDATE SET origin=excluded.origin,generation=excluded.generation`, i.Tenant, pass.Repository.Name, e.Path, hops, pass.Generation)
			return err
		})
	}
	return outcome, err
}

// insertReplicatedArtifact commits one verified entry the way its format
// publishes it: an OCI manifest through the OCI publication rules with the
// metadata the replica derived from its bytes, an OCI blob as an OCI object,
// and anything else as an artifact row.
func insertReplicatedArtifact(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, e ReplicationEntry) error {
	a := Artifact{Path: e.Path, Digest: e.Digest, Size: e.Size, MediaType: e.MediaType, Metadata: e.Metadata}
	if repo.Format == AgentPluginsFormat {
		if _, err := ValidateAgentPlugin(a); err != nil {
			return err
		}
	}
	if repo.Format == VSIXFormat {
		if _, err := ValidateVSIXArtifact(a); err != nil {
			return err
		}
	}
	if repo.Format == JetBrainsFormat {
		p, err := ValidateJetBrainsArtifact(a)
		if err != nil {
			return err
		}
		if err := jetBrainsTarget(ctx, tx, repo.Name, p.Coordinate); err != nil {
			return err
		}
	}
	if repo.Format != "oci" {
		return InsertArtifacts(ctx, tx, i, repo.Name, []Artifact{a})
	}
	if image, ok := OCIManifestImage(e.Path); ok {
		var metadata OCIManifestMetadata
		if json.Unmarshal(e.Metadata, &metadata) != nil || !metadata.Validated {
			return ErrConflict
		}
		a.Metadata = nil
		err := PublishOCI(ctx, tx, i, repo.Name, image, "", a, metadata)
		if errors.Is(err, ErrNotFound) {
			// The feed is ordered by path, so an index can precede the
			// manifests it names; it waits for them instead of failing.
			return errReplicationDeferred
		}
		return err
	}
	return insertOCIObject(ctx, tx, i, repo.Name, a)
}

// errReplicationDeferred marks a replicated OCI manifest whose referenced
// manifests are not yet present; ApplyReplicationEntry reports it deferred.
var errReplicationDeferred = errors.New("replicated manifest waits for its referenced manifests")

// OCIManifestImage returns the image of an OCI manifest path.
func OCIManifestImage(p string) (string, bool) {
	n := strings.LastIndex(p, "/manifests/sha256:")
	return p[:max(n, 0)], n > 0
}

// syncReplicationYank sets a replicated Python distribution's yank state to
// the source's and reports whether it changed.
func syncReplicationYank(ctx context.Context, tx pgx.Tx, i Identity, repo string, e ReplicationEntry) (bool, error) {
	var yanked bool
	var reason string
	err := tx.QueryRow(ctx, `SELECT yanked,reason FROM cratectl.python_yanks WHERE repository=$1 AND filename=$2`, repo, e.Path).Scan(&yanked, &reason)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	want, why := e.Yank != nil, ""
	if want {
		why = e.Yank.Reason
	}
	if yanked == want && (!want || reason == why) {
		return false, nil
	}
	if len(why) > 4096 {
		return false, ErrConflict
	}
	_, err = tx.Exec(ctx, `INSERT INTO cratectl.python_yanks(tenant,repository,filename,yanked,reason) VALUES($1,$2,$3,$4,$5)
ON CONFLICT(tenant,repository,filename) DO UPDATE SET yanked=excluded.yanked,reason=excluded.reason,revision=cratectl.python_yanks.revision+1,updated_at=now()`, i.Tenant, repo, e.Path, want, why)
	return err == nil, err
}

// syncReplicationNuGetListing carries the source's NuGet listing state, the
// one part of a replicated package's metadata the source may change. A held
// package keeps its state, as a local listing change would be refused.
func syncReplicationNuGetListing(ctx context.Context, tx pgx.Tx, repo string, e ReplicationEntry) (changed, held bool, err error) {
	var claimed NuGetPackage
	if len(e.Metadata) > MaxNuGetMetadataBytes || json.Unmarshal(e.Metadata, &claimed) != nil {
		return false, false, ErrConflict
	}
	var listed bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE((metadata->'listed')::boolean,true) FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, e.Path).Scan(&listed); err != nil {
		return false, false, err
	}
	if listed == claimed.IsListed() {
		return false, false, nil
	}
	state, err := artifactStateInTx(ctx, tx, repo, e.Path)
	if err != nil {
		return false, false, err
	}
	if state.Held {
		return false, true, nil
	}
	_, err = tx.Exec(ctx, `UPDATE cratectl.artifacts SET metadata=jsonb_set(metadata,'{listed}',to_jsonb($3::boolean),true) WHERE repository=$1 AND path=$2`, repo, e.Path, claimed.IsListed())
	return err == nil, false, err
}

// replicationMetadata stores absent metadata as an empty object, as
// InsertArtifacts does.
func replicationMetadata(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`)
	}
	return raw
}

// replicationResolutionInTx reads the decision recorded for a conflict over
// exactly these local and source digests, or "" when none applies.
func replicationResolutionInTx(ctx context.Context, tx pgx.Tx, repo, path, local, source string) (string, error) {
	var resolution string
	err := tx.QueryRow(ctx, `SELECT resolution FROM cratectl.replication_conflicts WHERE repository=$1 AND path=$2 AND local_digest=$3 AND source_digest=$4`,
		repo, path, local, source).Scan(&resolution)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return resolution, err
}

// ReplicationAdopts reports whether an administrator chose to adopt the
// source's bytes for a path the replica holds with other bytes, so the pass
// fetches them.
func (s *Store) ReplicationAdopts(ctx context.Context, i Identity, pass ReplicationPass, path, local, source string) (bool, error) {
	adopt := false
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		resolution, err := replicationResolutionInTx(ctx, tx, pass.Repository.Name, path, local, source)
		adopt = resolution == "adopt"
		return err
	})
	return adopt, err
}

// ResolveReplicationConflict records an administrator's decision on one
// conflict, journaled with its reason. Choosing "" reopens it.
func (s *Store) ResolveReplicationConflict(ctx context.Context, i Identity, repo string, r ReplicationConflictResolution) error {
	if r.Resolution != "" && r.Resolution != "keep" && r.Resolution != "adopt" || !validLifecycleReason(r.Reason) || strings.TrimSpace(r.Reason) == "" ||
		!uploadDigest.MatchString(r.LocalDigest) || !uploadDigest.MatchString(r.SourceDigest) || len(r.Path) > 2048 {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "replication.conflict.resolved", func(tx pgx.Tx) (any, int, error) {
		if _, err := replicaInTx(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		tag, err := tx.Exec(ctx, `UPDATE cratectl.replication_conflicts SET resolution=$5,resolved_by=CASE WHEN $5='' THEN '' ELSE $6 END,
 resolution_reason=CASE WHEN $5='' THEN '' ELSE $7 END,resolved_at=CASE WHEN $5='' THEN NULL ELSE clock_timestamp() END
 WHERE repository=$1 AND path=$2 AND local_digest=$3 AND source_digest=$4`, repo, r.Path, r.LocalDigest, r.SourceDigest, r.Resolution, i.Actor, r.Reason)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, ErrConflict
		}
		answer, err := replicationAnswerInTx(ctx, tx, i, repo)
		return answered{map[string]any{"repository": repo, "path": r.Path, "local_digest": r.LocalDigest, "source_digest": r.SourceDigest,
			"resolution": r.Resolution, "reason": r.Reason}, answer}, 200, err
	})
	return err
}

var errReplicationUnchanged = errors.New("replication entry needs no change")
var errReplicationBookkeeping = errors.New("replication entry needs bookkeeping only")

// AdvanceReplicationPass commits the cursor after a page, or ends the pass.
func (s *Store) AdvanceReplicationPass(ctx context.Context, i Identity, pass *ReplicationPass, cursor string, complete bool) error {
	if len(cursor) > 2048 {
		return ErrConflict
	}
	return s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if err := leasedReplicationInTx(ctx, tx, i, *pass); err != nil {
			return err
		}
		if complete {
			cursor = ""
		}
		_, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET cursor=$2,last_complete_at=CASE WHEN $3 THEN clock_timestamp() ELSE last_complete_at END,last_error='' WHERE repository=$1`,
			pass.Repository.Name, cursor, complete)
		if err == nil {
			pass.Cursor = cursor
		}
		return err
	})
}

// StaleReplicationPaths lists held paths the completed listing of this pass
// did not include, so a mirror replica can withdraw them.
func (s *Store) StaleReplicationPaths(ctx context.Context, i Identity, pass ReplicationPass, after string, limit int) ([]string, error) {
	out := []string{}
	err := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.path FROM cratectl.replication_entries e WHERE e.repository=$1 AND e.generation<$2 AND e.path COLLATE "C" > $3 COLLATE "C"
 AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE l.repository=e.repository AND l.path=e.path AND l.deleted) ORDER BY e.path COLLATE "C" LIMIT $4`,
			pass.Repository.Name, pass.Generation, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// ReleaseReplicationPass ends the lease and records the run's failure, if any.
func (s *Store) ReleaseReplicationPass(ctx context.Context, i Identity, pass ReplicationPass, failure string) error {
	return s.AnswerReplicationRun(apart(ctx), i, pass, failure, nil)
}

// AnswerReplicationRun ends the lease of a run and records its answer for the
// request that asked for it.
func (s *Store) AnswerReplicationRun(ctx context.Context, i Identity, pass ReplicationPass, failure string, answer any) error {
	if len(failure) > 200 {
		failure = failure[:200]
	}
	return s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET lease_token='',lease_until='epoch',last_error=CASE WHEN $3<>'' THEN $3 ELSE last_error END WHERE repository=$1 AND lease_token=$2`,
			pass.Repository.Name, pass.Token, failure); err != nil {
			return err
		}
		return recordAnswerInTx(ctx, tx, i, 200, answer)
	})
}

// ReplicationConflictList is how many conflicts a status shows.
const ReplicationConflictList = 100

// replicationAnswerInTx is the status that a change of a replica answers with.
func replicationAnswerInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (map[string]any, error) {
	status, conflicts, err := replicationStateInTx(ctx, tx, i, repo, ReplicationConflictList)
	return map[string]any{"status": status, "conflicts": conflicts}, err
}

// ReplicationState reads a replica's status and up to limit conflicts.
func (s *Store) ReplicationState(ctx context.Context, i Identity, repo string, limit int) (ReplicationStatus, []ReplicationConflict, error) {
	var st ReplicationStatus
	var conflicts []ReplicationConflict
	if limit < 0 || limit > 1000 {
		return st, nil, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		st, conflicts, err = replicationStateInTx(ctx, tx, i, repo, limit)
		return err
	})
	return st, conflicts, err
}

func replicationStateInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string, limit int) (ReplicationStatus, []ReplicationConflict, error) {
	var st ReplicationStatus
	conflicts := []ReplicationConflict{}
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return st, nil, err
	}
	if r.Settings.Replication == nil && r.Settings.ReplicationPush == nil {
		return st, nil, ErrNotFound
	}
	err = tx.QueryRow(ctx, `SELECT generation,cursor,pass_started_at,last_complete_at,last_attempt_at,last_error,entries_copied,bytes_copied,entries_withdrawn,
 lease_token<>'' AND lease_until>clock_timestamp(),(SELECT count(*) FROM cratectl.replication_conflicts c WHERE c.repository=s.repository AND c.resolution<>'keep'),
 schedule_enabled,authorized_actor,CASE WHEN schedule_enabled THEN next_due_at END
FROM cratectl.replication_state s WHERE repository=$1`, repo).Scan(&st.Generation, &st.Cursor, &st.PassStartedAt, &st.LastCompleteAt, &st.LastAttemptAt, &st.LastError,
		&st.EntriesCopied, &st.BytesCopied, &st.EntriesWithdrawn, &st.Running, &st.Conflicts, &st.ScheduleEnabled, &st.AuthorizedActor, &st.NextDueAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return st, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT path,local_digest,source_digest,generation,observed_at,resolution,resolved_by,resolution_reason,resolved_at FROM cratectl.replication_conflicts WHERE repository=$1 ORDER BY path COLLATE "C" LIMIT $2`, repo, limit)
	if err != nil {
		return st, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c ReplicationConflict
		if err := rows.Scan(&c.Path, &c.LocalDigest, &c.SourceDigest, &c.Generation, &c.ObservedAt, &c.Resolution, &c.ResolvedBy, &c.ResolutionReason, &c.ResolvedAt); err != nil {
			return st, nil, err
		}
		conflicts = append(conflicts, c)
	}
	return st, conflicts, rows.Err()
}

// SetReplicationSchedule enables or disables a replica's scheduled passes.
// Enabling records the administrator and their credential; scheduled passes
// run as that administrator only while the credential stays valid.
func (s *Store) SetReplicationSchedule(ctx context.Context, i Identity, repo string, enabled bool) error {
	if enabled && i.CredentialHash == "" {
		return ErrUnauthenticated
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "replication.schedule.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := scheduledReplicationInTx(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.replication_state(tenant,repository) VALUES($1,$2) ON CONFLICT DO NOTHING`, i.Tenant, repo); err != nil {
			return nil, 0, err
		}
		actor, hash := "", ""
		if enabled {
			actor, hash = i.Actor, i.CredentialHash
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET schedule_enabled=$2,authorized_actor=$3,authorized_hash=$4,
 next_due_at=CASE WHEN $2 THEN clock_timestamp() ELSE 'infinity' END,last_error=CASE WHEN $2 THEN '' ELSE last_error END WHERE repository=$1`, repo, enabled, actor, hash); err != nil {
			return nil, 0, err
		}
		answer, err := replicationAnswerInTx(ctx, tx, i, repo)
		return answered{map[string]any{"repository": repo, "enabled": enabled, "authorized_actor": actor}, answer}, 200, err
	})
	return err
}

// ErrReplicationAuthorization reports that a schedule's authorizing
// credential is no longer valid; the schedule was disabled.
var ErrReplicationAuthorization = errors.New("replication schedule authorization is unavailable")

// DueReplication claims the next due scheduled replica of the worker's
// tenant, moves its next due time one interval ahead, and returns the
// identity its pass runs as.
func (s *Store) DueReplication(ctx context.Context, wi WorkerIdentity) (string, Identity, error) {
	var repo string
	var requester Identity
	// A lapsed authorization disables the schedule; that change commits
	// before the caller learns of it.
	lapsed := false
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		var actor, hash string
		err := tx.QueryRow(ctx, `SELECT repository,authorized_actor,authorized_hash FROM cratectl.replication_state
WHERE schedule_enabled AND next_due_at<=clock_timestamp() AND (lease_token='' OR lease_until<=clock_timestamp())
ORDER BY next_due_at,repository LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&repo, &actor, &hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		requester = Identity{Tenant: wi.Tenant, Actor: actor, Role: "admin", CredentialHash: hash}
		disable := func(code string) error {
			_, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET schedule_enabled=false,next_due_at='infinity',last_error=$2 WHERE repository=$1`, repo, code)
			return err
		}
		if hash == "" || checkIdentity(ctx, tx, requester) != nil {
			lapsed = true
			return disable("schedule_authorization_unavailable")
		}
		r, err := repositoryRecordInTx(ctx, tx, requester, repo, "write")
		if err == nil && r.Settings.Replication == nil && r.Settings.ReplicationPush != nil {
			// A push source's schedule advances by its own interval.
			r.Settings.Replication = &ReplicationSettings{IntervalSeconds: r.Settings.ReplicationPush.IntervalSeconds}
		}
		if err != nil || r.Mode != "hosted" || r.Settings.Replication == nil || r.Settings.Replication.Mode == "push" {
			lapsed = true
			return disable("schedule_repository_unavailable")
		}
		_, err = tx.Exec(ctx, `UPDATE cratectl.replication_state SET next_due_at=clock_timestamp()+make_interval(secs=>$2) WHERE repository=$1`, repo, r.Settings.Replication.IntervalSeconds)
		return err
	})
	if err == nil && lapsed {
		return repo, Identity{}, ErrReplicationAuthorization
	}
	return repo, requester, err
}

// ReplicationPending is the page a push source submitted and whose missing
// bytes it is still uploading; the cursor advances past it only once every
// entry in it is held (ADR 0109).
type ReplicationPending struct {
	Entries []ReplicationEntry `json:"entries"`
	More    bool               `json:"more"`
	Source  string             `json:"source"`
	Last    string             `json:"last"`
}

// ResumeReplicationPass finds the pass a lease token holds and extends its
// lease, so a push source's calls keep one pass alive between pages.
func (s *Store) ResumeReplicationPass(ctx context.Context, i Identity, repo, token string, lease time.Duration) (ReplicationPass, error) {
	out := ReplicationPass{Token: token}
	if len(token) < 32 || len(token) > 128 || lease < time.Second || lease > time.Hour {
		return out, ErrLeaseLost
	}
	err := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		r, err := replicaInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		out.Repository = r
		err = tx.QueryRow(ctx, `UPDATE cratectl.replication_state SET lease_until=clock_timestamp()+make_interval(secs=>$3)
WHERE repository=$1 AND lease_token=$2 AND lease_until>clock_timestamp() RETURNING generation,cursor`, repo, token, lease.Seconds()).Scan(&out.Generation, &out.Cursor)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		return err
	})
	return out, err
}

// SetReplicationPending records, or with nil clears, the pass's pending page.
func (s *Store) SetReplicationPending(ctx context.Context, i Identity, pass ReplicationPass, pending *ReplicationPending) error {
	raw := []byte("null")
	if pending != nil {
		var err error
		if raw, err = json.Marshal(pending); err != nil {
			return err
		}
	}
	if len(raw) > 16<<20 {
		return ErrMetadataLimit
	}
	return s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE cratectl.replication_state SET pending=$2 WHERE repository=$1`, pass.Repository.Name, raw)
		return err
	})
}

// ReplicationPendingPage reads the pass's pending page, or nil.
func (s *Store) ReplicationPendingPage(ctx context.Context, i Identity, pass ReplicationPass) (*ReplicationPending, error) {
	var out *ReplicationPending
	err := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT pending FROM cratectl.replication_state WHERE repository=$1`, pass.Repository.Name).Scan(&raw); err != nil {
			return err
		}
		if string(raw) == "null" {
			return nil
		}
		out = &ReplicationPending{}
		return json.Unmarshal(raw, out)
	})
	return out, err
}

// ReplicationTag is one npm dist-tag a source holds (ADR 0109 side state).
type ReplicationTag struct {
	Package string `json:"package"`
	Tag     string `json:"tag"`
	Version string `json:"version"`
}

// ValidReplicationTag bounds a tag a source presents.
func ValidReplicationTag(t ReplicationTag) bool {
	return t.Package != "" && len(t.Package) <= 512 && t.Tag != "" && len(t.Tag) <= 128 && t.Version != "" && len(t.Version) <= 256 &&
		!strings.ContainsAny(t.Package+t.Tag+t.Version, " \t\r\n\x00")
}

// ReplicationTagKey identifies a dist-tag by package and tag.
func ReplicationTagKey(t ReplicationTag) string { return t.Package + "\x00" + t.Tag }

// ReplicationTagLimit bounds the dist-tags one pass carries.
const ReplicationTagLimit = 200000

// ReplicationTags reads a page of a source npm repository's dist-tags,
// ordered by package and tag after the given package and tag.
func (s *Store) ReplicationTags(ctx context.Context, i Identity, repo, afterPackage, afterTag string, limit int) ([]ReplicationTag, bool, error) {
	out := []ReplicationTag{}
	more := false
	if limit < 1 || limit > ReplicationPageLimit || len(afterPackage) > 512 || len(afterTag) > 512 {
		return nil, false, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		query := `SELECT package,tag,version FROM cratectl.npm_tags WHERE repository=$1 AND NOT deleted
 AND (package COLLATE "C",tag COLLATE "C") > ($2 COLLATE "C",$3 COLLATE "C") ORDER BY package COLLATE "C",tag COLLATE "C" LIMIT $4`
		switch {
		case r.Mode != "hosted":
			return nil
		case r.Format == "oci":
			// An OCI tag is carried as image, tag and manifest digest.
			query = `SELECT image,tag,digest FROM cratectl.tags WHERE repository=$1 AND NOT deleted
 AND (image COLLATE "C",tag COLLATE "C") > ($2 COLLATE "C",$3 COLLATE "C") ORDER BY image COLLATE "C",tag COLLATE "C" LIMIT $4`
		case r.Format != "npm":
			return nil
		}
		rows, err := tx.Query(ctx, query, repo, afterPackage, afterTag, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t ReplicationTag
			if err := rows.Scan(&t.Package, &t.Tag, &t.Version); err != nil {
				return err
			}
			if len(out) == limit {
				more = true
				break
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, more, err
}

// ApplyReplicationTags sets a replica's dist-tags to the source's for the
// given tags, skipping tags whose version the replica never received, and
// returns how many it set.
func (s *Store) ApplyReplicationTags(ctx context.Context, i Identity, pass ReplicationPass, tags []ReplicationTag) (int, error) {
	applied := 0
	if len(tags) == 0 {
		return 0, nil
	}
	_, err := s.MutateRepository(ctx, i, pass.Repository.Name, "", "", "replication.tags.applied", func(tx pgx.Tx) (any, int, error) {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return nil, 0, err
		}
		for _, t := range tags {
			if pass.Repository.Format == "oci" {
				changed, err := setReplicationOCITag(ctx, tx, i, pass.Repository.Name, t)
				if err != nil {
					return nil, 0, err
				}
				if changed {
					applied++
				}
				continue
			}
			var current string
			err := tx.QueryRow(ctx, `SELECT version FROM cratectl.npm_tags WHERE repository=$1 AND package=$2 AND tag=$3 AND NOT deleted`, pass.Repository.Name, t.Package, t.Tag).Scan(&current)
			if err == nil && current == t.Version {
				continue
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, 0, err
			}
			if err := npmTag(ctx, tx, i, pass.Repository.Name, t.Package, t.Tag, t.Version, false, 128); errors.Is(err, ErrNotFound) || errors.Is(err, ErrMetadataLimit) {
				continue
			} else if err != nil {
				return nil, 0, err
			}
			applied++
		}
		if applied == 0 {
			return nil, 0, errReplicationUnchanged
		}
		return map[string]any{"repository": pass.Repository.Name, "tags": applied}, 200, nil
	})
	if errors.Is(err, errReplicationUnchanged) {
		err = nil
	}
	return applied, err
}

// PruneReplicationTags removes a replica's dist-tags the source no longer
// holds, after a complete pass listed every source tag in keep.
func (s *Store) PruneReplicationTags(ctx context.Context, i Identity, pass ReplicationPass, keep map[string]bool) (int, error) {
	return s.PruneReplicationTagRange(ctx, i, pass, ReplicationTag{}, nil, keep)
}

// PruneReplicationTagRange removes the replica's tags ordered after the tag
// after, and up to and including through when it is given, that keep omits.
// A push sends tags in ordered pages, so each page settles its own range.
func (s *Store) PruneReplicationTagRange(ctx context.Context, i Identity, pass ReplicationPass, after ReplicationTag, through *ReplicationTag, keep map[string]bool) (int, error) {
	removed := 0
	bounded, last := through != nil, ReplicationTag{}
	if bounded {
		last = *through
	}
	_, err := s.MutateRepository(ctx, i, pass.Repository.Name, "", "", "replication.tags.pruned", func(tx pgx.Tx) (any, int, error) {
		if err := leasedReplicationInTx(ctx, tx, i, pass); err != nil {
			return nil, 0, err
		}
		query := `SELECT package,tag FROM cratectl.npm_tags WHERE repository=$1 AND NOT deleted
 AND (package COLLATE "C",tag COLLATE "C") > ($3 COLLATE "C",$4 COLLATE "C") AND (NOT $5 OR (package COLLATE "C",tag COLLATE "C") <= ($6 COLLATE "C",$7 COLLATE "C")) LIMIT $2`
		if pass.Repository.Format == "oci" {
			query = `SELECT image,tag FROM cratectl.tags WHERE repository=$1 AND NOT deleted
 AND (image COLLATE "C",tag COLLATE "C") > ($3 COLLATE "C",$4 COLLATE "C") AND (NOT $5 OR (image COLLATE "C",tag COLLATE "C") <= ($6 COLLATE "C",$7 COLLATE "C")) LIMIT $2`
		}
		rows, err := tx.Query(ctx, query, pass.Repository.Name, ReplicationTagLimit+1, after.Package, after.Tag, bounded, last.Package, last.Tag)
		if err != nil {
			return nil, 0, err
		}
		var stale []ReplicationTag
		for rows.Next() {
			var t ReplicationTag
			if err := rows.Scan(&t.Package, &t.Tag); err != nil {
				rows.Close()
				return nil, 0, err
			}
			if !keep[ReplicationTagKey(t)] {
				stale = append(stale, t)
			}
		}
		rows.Close()
		for _, t := range stale {
			if pass.Repository.Format == "oci" {
				sequence, err := nextEventSequence(ctx, tx, i)
				if err != nil {
					return nil, 0, err
				}
				if _, err := tx.Exec(ctx, `UPDATE cratectl.tags SET deleted=true,version=version+1,changed_at=clock_timestamp(),change_sequence=$4 WHERE repository=$1 AND image=$2 AND tag=$3`,
					pass.Repository.Name, t.Package, t.Tag, sequence); err != nil {
					return nil, 0, err
				}
			} else if err := npmTag(ctx, tx, i, pass.Repository.Name, t.Package, t.Tag, "", true, 128); err != nil && !errors.Is(err, ErrNotFound) {
				return nil, 0, err
			}
			removed++
		}
		if removed == 0 {
			return nil, 0, errReplicationUnchanged
		}
		return map[string]any{"repository": pass.Repository.Name, "removed": removed}, 200, nil
	})
	if errors.Is(err, errReplicationUnchanged) {
		err = nil
	}
	return removed, err
}

// setReplicationOCITag points an OCI tag at the source's manifest when the
// replica holds that manifest, and reports whether it changed.
func setReplicationOCITag(ctx context.Context, tx pgx.Tx, i Identity, repo string, t ReplicationTag) (bool, error) {
	if !strings.HasPrefix(t.Version, "sha256:") || !uploadDigest.MatchString(strings.TrimPrefix(t.Version, "sha256:")) {
		return false, ErrConflict
	}
	var held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, t.Package+"/manifests/"+t.Version).Scan(&held); err != nil || !held {
		return false, err
	}
	var current string
	err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.tags WHERE repository=$1 AND image=$2 AND tag=$3 AND NOT deleted`, repo, t.Package, t.Tag).Scan(&current)
	if err == nil && current == t.Version {
		return false, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	sequence, err := nextEventSequence(ctx, tx, i)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest,change_sequence) VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT(tenant,repository,image,tag) DO UPDATE SET digest=excluded.digest,deleted=false,version=cratectl.tags.version+1,changed_at=clock_timestamp(),change_sequence=excluded.change_sequence`,
		i.Tenant, repo, t.Package, t.Tag, t.Version, sequence)
	return err == nil, err
}
