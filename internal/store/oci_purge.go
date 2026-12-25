// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"regexp"

	"github.com/jackc/pgx/v5"
)

// ociLayerGrace is how long a stored layer may stay unnamed before a purge
// takes it: a push stores its layers first and its manifest last, and no
// transfer lasts longer.
const ociLayerGrace = CASReclaimMinimumAge

var ociLayerPath = regexp.MustCompile(`^(.+)/blobs/sha256:([a-f0-9]{64})$`)

// ociPurgeCandidates classifies, for a hosted OCI repository, its retired
// references and the layers that no kept manifest names (ADR 0244). A retired
// manifest that a kept index names stays until that index is purged, because
// restoring the index needs it, and one that a release needs stays with it. A
// manifest stored before its structure was checked does not tell what it names,
// so while one is kept no layer goes.
var ociPurgeCandidates = `WITH ` + releasedEver + `,kept AS MATERIALIZED (
 SELECT a.path,a.metadata FROM cratectl.artifacts a
 LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=(a.tenant,a.repository,a.path)
 WHERE a.repository=$1 AND l.purged_at IS NULL AND a.path ~ '/manifests/sha256:[a-f0-9]{64}$'
), named AS MATERIALIZED (
 SELECT DISTINCT jsonb_array_elements_text(metadata->'oci_references') AS path FROM kept WHERE jsonb_typeof(metadata->'oci_references')='array'
), opaque AS (
 SELECT EXISTS(SELECT 1 FROM kept WHERE metadata->'oci_validated' IS DISTINCT FROM 'true'::jsonb OR jsonb_typeof(metadata->'oci_references') IS DISTINCT FROM 'array') AS any
), candidates AS (
 SELECT a.path,a.digest,a.size,COALESCE(l.revision,0) AS revision,greatest(a.created_at,l.changed_at) AS since,NOT COALESCE(l.deleted,false) AS layer,octet_length(l.actor) AS actor,
  CASE WHEN l.path IS NOT NULL AND ((` + legacyHoldActive + `) OR ` + caseHoldActive + ` OR ` + matterHoldActive + `) THEN 'held'
   WHEN n.path IS NOT NULL THEN CASE WHEN l.deleted THEN 'referenced' ELSE 'used' END
   WHEN l.deleted AND ` + releasedFile("a") + ` THEN 'referenced'
   WHEN NOT COALESCE(l.deleted,false) AND o.any THEN 'unvalidated'
   WHEN greatest(a.created_at,l.changed_at)>statement_timestamp()-make_interval(secs=>CASE WHEN l.deleted THEN $2::double precision ELSE greatest($2::double precision,$3::double precision) END) THEN 'recent'
   ELSE 'eligible' END AS reason
 FROM cratectl.artifacts a CROSS JOIN opaque o
 LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=(a.tenant,a.repository,a.path)
 LEFT JOIN named n ON n.path=a.path
 WHERE a.repository=$1 AND l.purged_at IS NULL AND (l.deleted OR $4 AND a.path ~ '/blobs/sha256:[a-f0-9]{64}$')
)
`

// selectOCIPurge selects retired references first, then unnamed layers. The
// layers of a manifest purged now are found by the next purge. A replica takes
// its layers from its source, so its unnamed layers stay.
func selectOCIPurge(ctx context.Context, tx pgx.Tx, record Repository, r PurgeRequest, out *PurgePlan) error {
	arguments := []any{out.Repository, float64(r.RetiredSeconds), ociLayerGrace.Seconds(), record.Settings.Replication == nil}
	rows, err := tx.Query(ctx, ociPurgeCandidates+`SELECT reason,count(*) FROM candidates WHERE reason IN ('held','referenced','unvalidated','recent') GROUP BY reason`, arguments...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var reason string
		var count int
		if err := rows.Scan(&reason, &count); err != nil {
			rows.Close()
			return err
		}
		out.Skipped[reason] = count
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, ociPurgeCandidates+`SELECT path,digest,size,revision,since,layer,COALESCE(actor,0) FROM candidates WHERE reason='eligible' ORDER BY layer,path COLLATE "C" LIMIT $5`, append(arguments, r.MaxTargets+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var item PurgeItem
		var actorBytes int
		if err := rows.Scan(&item.Path, &item.Digest, &item.Size, &item.Revision, &item.RetiredAt, &item.Unnamed, &actorBytes); err != nil {
			return err
		}
		if actorBytes > 256 {
			return ErrMetadataLimit
		}
		if len(out.Items) == r.MaxTargets {
			out.More = true
			continue
		}
		item.RetiredAt = item.RetiredAt.UTC()
		out.Items = append(out.Items, item)
	}
	return rows.Err()
}

// purgeUnnamedLayers retires and purges live layers in one step. A layer whose
// lifecycle moved since the preview aborts the transaction.
func purgeUnnamedLayers(ctx context.Context, tx pgx.Tx, i Identity, repo string, items []PurgeItem, reason string, sequence int64) error {
	paths, digests, revisions := make([]string, len(items)), make([]string, len(items)), make([]int64, len(items))
	for n, item := range items {
		paths[n], digests[n], revisions[n] = item.Path, item.Digest, item.Revision
	}
	tag, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_lifecycle AS l(tenant,repository,path,digest,deleted,purged_at,revision,reason,actor,change_sequence)
SELECT $1,$2,target.path,target.digest,true,clock_timestamp(),target.revision+1,$6,$7,$8 FROM unnest($3::text[],$4::text[],$5::bigint[]) AS target(path,digest,revision)
ON CONFLICT(tenant,repository,path) DO UPDATE SET deleted=true,purged_at=excluded.purged_at,revision=excluded.revision,reason=excluded.reason,actor=excluded.actor,change_sequence=excluded.change_sequence,changed_at=clock_timestamp()
WHERE l.digest=excluded.digest AND l.revision=excluded.revision-1 AND NOT l.deleted`, i.Tenant, repo, paths, digests, revisions, reason, i.Actor, sequence)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(items)) {
		return ErrPurgeChanged
	}
	return nil
}

// reopenPurgedLayer lets a layer that a purge took be stored again. Its name
// is its digest, so it can never name other bytes, and images share layers. A
// purged manifest stays closed, like any purged version, and a denied digest
// stays denied. The caller stored the bytes before this transaction; one that
// saw the bytes being collected meanwhile must try again.
func reopenPurgedLayer(ctx context.Context, tx pgx.Tx, i Identity, repo string, a Artifact) error {
	match := ociLayerPath.FindStringSubmatch(a.Path)
	if match == nil || match[2] != a.Digest {
		return nil
	}
	var purged bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle WHERE repository=$1 AND path=$2 AND digest=$3 AND purged_at IS NOT NULL)`, repo, a.Path, a.Digest).Scan(&purged); err != nil || !purged {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext('cratectl.cas_reclamation'), hashtext($1))`, i.Tenant); err != nil {
		return err
	}
	var collected bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.cas_reclamations WHERE digest=$1 AND recorded_at>=transaction_timestamp())`, a.Digest).Scan(&collected); err != nil {
		return err
	}
	if collected {
		return ErrBusy
	}
	sequence, err := nextEventSequence(ctx, tx, i)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET deleted=false,purged_at=NULL,revision=revision+1,reason='This layer was stored again.',actor=$4,change_sequence=$5,changed_at=clock_timestamp()
WHERE repository=$1 AND path=$2 AND digest=$3 AND purged_at IS NOT NULL`, repo, a.Path, a.Digest, i.Actor, sequence)
	return err
}
