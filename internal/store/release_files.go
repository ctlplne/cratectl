// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// A release can be promoted, distributed or rolled back to only while the
// files that it names are served (ADR 0257). Each of the two queries below
// starts with a list of the files that releases need in the repository $1: the
// path and digest of a file that a release names there, and the digest of a
// copy that a promotion made there for a stage.
const (
	// releasedNow has the copies of the releases that stages serve now. A policy
	// may retire those of earlier ones, which can be restored.
	releasedNow = releasedList + `SELECT 1 FROM cratectl.release_stage_current p JOIN cratectl.release_stages s ON s.name=p.stage
  WHERE (p.name,p.version)=(r.name,r.version) AND s.targets->>(m->>'repository')=$1))`
	// releasedEver has the copies of every release that was promoted, because a
	// purge is for good and a stage can go back to any of them.
	releasedEver = releasedList + `SELECT 1 FROM cratectl.release_promotions p JOIN cratectl.release_stages s ON s.name=p.stage
  WHERE (p.name,p.version)=(r.name,r.version) AND p.state='promoted' AND s.targets->>(m->>'repository')=$1))`

	releasedList = `released AS MATERIALIZED (
 SELECT DISTINCT m->>'digest' AS digest,CASE WHEN m->>'repository'=$1 THEN m->>'path' END AS path
 FROM cratectl.releases r CROSS JOIN LATERAL jsonb_array_elements(r.manifest) m
 WHERE m->>'repository'=$1 OR EXISTS(`
)

// releasedFile is the condition that a release needs the file that a row of
// the alias names.
func releasedFile(alias string) string {
	return `(` + alias + `.digest IN(SELECT digest FROM released WHERE path IS NULL) OR (` + alias + `.path,` + alias + `.digest) IN(SELECT path,digest FROM released WHERE path IS NOT NULL))`
}

// versionReleasedInTx reports whether a release began to need any file of a
// version since a policy was applied to it. A run asks this for each version,
// so it reads only the manifests of releases that were made, or that a stage
// began to serve, since then.
func versionReleasedInTx(ctx context.Context, tx pgx.Tx, repo string, units retentionUnits, key, version string, since time.Time) (released bool, err error) {
	err = tx.QueryRow(ctx, `WITH released AS MATERIALIZED (
 SELECT m->>'digest' AS digest,m->>'path' AS path FROM cratectl.releases r CROSS JOIN LATERAL jsonb_array_elements(r.manifest) m
 WHERE r.created_at>=$4 AND m->>'repository'=$1
 UNION SELECT m->>'digest',NULL FROM cratectl.release_stage_current p JOIN cratectl.release_stages s ON s.name=p.stage
  JOIN cratectl.releases r ON (r.name,r.version)=(p.name,p.version) CROSS JOIN LATERAL jsonb_array_elements(r.manifest) m
 WHERE p.changed_at>=$4 AND s.targets->>(m->>'repository')=$1)
SELECT EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.repository=$1 AND `+units.where+` AND `+units.key+`=$2 AND `+units.versionOf()+`=$3 AND `+releasedFile("a")+`)`,
		repo, key, version, since).Scan(&released)
	return released, err
}

// releasesNamingInTx counts the releases that need a file, so that whoever
// deletes it knows. Some of them may be hidden from the caller.
func releasesNamingInTx(ctx context.Context, tx pgx.Tx, repo, path, digest string) (count int, err error) {
	err = tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.releases r WHERE r.manifest @> jsonb_build_array(jsonb_build_object('digest',$3::text)) AND EXISTS(
 SELECT 1 FROM jsonb_array_elements(r.manifest) m WHERE m->>'digest'=$3 AND (m->>'repository'=$1 AND m->>'path'=$2 OR EXISTS(
  SELECT 1 FROM cratectl.release_promotions p JOIN cratectl.release_stages s ON s.name=p.stage
  WHERE (p.name,p.version)=(r.name,r.version) AND p.state='promoted' AND s.targets->>(m->>'repository')=$1)))`, repo, path, digest).Scan(&count)
	return count, err
}
