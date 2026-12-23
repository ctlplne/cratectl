// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/hfhub"
	"github.com/jackc/pgx/v5"
)

// downloadSchema is migration 23 (ADR 0240). download_records holds one row
// for each file, digest and caller of a day, artifact_downloads each file's
// lifetime total, and download_recording since when a tenant's downloads are
// recorded.
const downloadSchema = `
CREATE TABLE cratectl.download_records (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL, day date NOT NULL,
 digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'), actor text NOT NULL,
 downloads bigint NOT NULL CHECK (downloads>0),
 first_at timestamptz NOT NULL, last_at timestamptz NOT NULL CHECK (last_at>=first_at),
 PRIMARY KEY (tenant,repository,path,day,digest,actor)
);
CREATE INDEX download_records_day ON cratectl.download_records(tenant,day);
CREATE TABLE cratectl.artifact_downloads (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 downloads bigint NOT NULL CHECK (downloads>0), last_at timestamptz NOT NULL,
 PRIMARY KEY (tenant,repository,path)
);
CREATE TABLE cratectl.download_recording (
 tenant text PRIMARY KEY, since timestamptz NOT NULL
);
ALTER TABLE cratectl.retention_observations DROP CONSTRAINT retention_observations_status_check;
ALTER TABLE cratectl.retention_observations ADD CONSTRAINT retention_observations_status_check CHECK(status IN ('retired','held','tagged','referenced','newest','young','in_use','unvalidated','changed','already_retired'));
`

var downloadTables = schemaTablesV23[len(schemaTablesV22):]

func downloadGrants() string {
	var b strings.Builder
	for _, table := range downloadTables {
		q := pgx.Identifier{"cratectl", table}.Sanitize()
		b.WriteString(`ALTER TABLE ` + q + ` ENABLE ROW LEVEL SECURITY; ALTER TABLE ` + q + ` FORCE ROW LEVEL SECURITY; CREATE POLICY tenant_scope ON ` + q + ` USING (tenant=current_setting('cratectl.tenant',true)) WITH CHECK (tenant=current_setting('cratectl.tenant',true)); GRANT SELECT,INSERT ON ` + q + ` TO cratectl_app;`)
	}
	// Counts grow in place. Only daily records end, after their time.
	b.WriteString(`GRANT UPDATE(downloads,first_at,last_at),DELETE ON cratectl.download_records TO cratectl_app; GRANT UPDATE(downloads,last_at) ON cratectl.artifact_downloads TO cratectl_app;`)
	return b.String()
}

var downloadSchemaStateBody = strings.Replace(frozenSchemaStateBody, migrationSafetySQL(), downloadSafetySQL(), 1)

func downloadSafetySQL() string {
	checks := []string{}
	for _, table := range downloadTables {
		q := "cratectl." + table
		checks = append(checks, `has_table_privilege('cratectl_app','`+q+`','SELECT') AND has_table_privilege('cratectl_app','`+q+`','INSERT') AND NOT has_table_privilege('cratectl_app','`+q+`','UPDATE,TRUNCATE,REFERENCES,TRIGGER')`)
	}
	return `SELECT (` + replicationSafetySQL() + `) AND (` + migrationSafetySQLFor(schemaTablesV23) + `) AND
 has_table_privilege('cratectl_app','cratectl.download_records','DELETE') AND
 NOT has_table_privilege('cratectl_app','cratectl.artifact_downloads','DELETE') AND
 NOT has_table_privilege('cratectl_app','cratectl.download_recording','DELETE') AND
 NOT has_any_column_privilege('cratectl_app','cratectl.download_recording','UPDATE') AND
 has_function_privilege('cratectl_app','` + recoveryHealthFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + recoveryHealthFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 ` + strings.Join(checks, " AND\n ")
}

// Download counts one caller's downloads of one file's exact bytes on a day.
type Download struct {
	Repository string    `json:"repository"`
	Path       string    `json:"path"`
	Day        string    `json:"day"`
	Digest     string    `json:"digest"`
	Actor      string    `json:"actor"`
	Downloads  int64     `json:"downloads"`
	First      time.Time `json:"first_at"`
	Last       time.Time `json:"last_at"`
}

// downloadBatch bounds the rows of one statement.
const downloadBatch = 500

// RecordDownloads adds a tenant's downloads to its records and totals. It
// does not take the tenant's write lock: downloads must not wait for
// publications. Rows are written in one order, so two servers cannot block
// each other.
func (s *Store) RecordDownloads(ctx context.Context, tenant string, records []Download) error {
	if !Name.MatchString(tenant) || len(records) == 0 {
		return ErrConflict
	}
	records = slices.Clone(records)
	slices.SortFunc(records, func(a, b Download) int {
		return cmp.Or(cmp.Compare(a.Repository, b.Repository), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Day, b.Day), cmp.Compare(a.Digest, b.Digest), cmp.Compare(a.Actor, b.Actor))
	})
	return s.downloadTx(ctx, tenant, func(tx pgx.Tx) error {
		first := records[0].First
		for _, r := range records {
			if r.First.Before(first) {
				first = r.First
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.download_recording(tenant,since) VALUES($1,$2) ON CONFLICT DO NOTHING`, tenant, first); err != nil {
			return err
		}
		for batch := range slices.Chunk(records, downloadBatch) {
			var repositories, paths, days, digests, actors []string
			var counts []int64
			var firsts, lasts []time.Time
			for _, r := range batch {
				repositories, paths, days, digests, actors = append(repositories, r.Repository), append(paths, r.Path), append(days, r.Day), append(digests, r.Digest), append(actors, r.Actor)
				counts, firsts, lasts = append(counts, r.Downloads), append(firsts, r.First), append(lasts, r.Last)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.download_records AS d(tenant,repository,path,day,digest,actor,downloads,first_at,last_at)
SELECT $1,v.* FROM unnest($2::text[],$3::text[],$4::date[],$5::text[],$6::text[],$7::bigint[],$8::timestamptz[],$9::timestamptz[]) v
ON CONFLICT(tenant,repository,path,day,digest,actor) DO UPDATE SET downloads=d.downloads+excluded.downloads,first_at=LEAST(d.first_at,excluded.first_at),last_at=GREATEST(d.last_at,excluded.last_at)`,
				tenant, repositories, paths, days, digests, actors, counts, firsts, lasts); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_downloads AS d(tenant,repository,path,downloads,last_at)
SELECT $1,v.repository,v.path,sum(v.downloads),max(v.last_at) FROM unnest($2::text[],$3::text[],$4::bigint[],$5::timestamptz[]) v(repository,path,downloads,last_at) GROUP BY v.repository,v.path ORDER BY v.repository,v.path
ON CONFLICT(tenant,repository,path) DO UPDATE SET downloads=d.downloads+excluded.downloads,last_at=GREATEST(d.last_at,excluded.last_at)`,
				tenant, repositories, paths, counts, lasts); err != nil {
				return err
			}
		}
		return nil
	})
}

// ExpireDownloads removes a tenant's daily records older than the given
// number of days, at most limit of them. Totals stay.
func (s *Store) ExpireDownloads(ctx context.Context, tenant string, days, limit int) (int64, error) {
	if !Name.MatchString(tenant) || days < 1 || limit < 1 {
		return 0, ErrConflict
	}
	var removed int64
	err := s.downloadTx(ctx, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM cratectl.download_records WHERE ctid=ANY(ARRAY(SELECT ctid FROM cratectl.download_records WHERE day<(clock_timestamp() AT TIME ZONE 'UTC')::date-$1::int LIMIT $2 FOR UPDATE SKIP LOCKED))`, days, limit)
		removed = tag.RowsAffected()
		return err
	})
	return removed, err
}

func (s *Store) downloadTx(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	tx, release, err := s.schemaTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true),set_config('lock_timeout','5s',true),set_config('statement_timeout','30s',true)`, tenant); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DownloadQuery selects daily records; empty fields match everything.
type DownloadQuery struct {
	Repository, Path, Digest, Actor, From, To string
	After                                     *Download
	Limit                                     int
}

// Downloads lists daily records, newest day first; administrators only.
func (s *Store) Downloads(ctx context.Context, i Identity, q DownloadQuery) ([]Download, bool, error) {
	out := []Download{}
	if i.Role != "admin" {
		return out, false, ErrDenied
	}
	if q.Limit < 1 || q.Limit > 1000 || q.Digest != "" && !uploadDigest.MatchString(q.Digest) {
		return out, false, ErrConflict
	}
	for _, day := range []string{q.From, q.To} {
		if _, err := time.Parse(time.DateOnly, day); day != "" && err != nil {
			return out, false, ErrConflict
		}
	}
	after := Download{}
	if q.After != nil {
		after = *q.After
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT repository,path,to_char(day,'YYYY-MM-DD'),digest,actor,downloads,first_at,last_at FROM cratectl.download_records
WHERE ($1='' OR repository=$1) AND ($2='' OR path=$2) AND ($3='' OR digest=$3) AND ($4='' OR actor=$4) AND ($5='' OR day>=NULLIF($5,'')::date) AND ($6='' OR day<=NULLIF($6,'')::date)
 AND ($7='' OR day<NULLIF($7,'')::date OR day=NULLIF($7,'')::date AND (repository,path,digest,actor)>($8,$9,$10,$11))
ORDER BY day DESC,repository,path,digest,actor LIMIT $12`, q.Repository, q.Path, q.Digest, q.Actor, q.From, q.To, after.Day, after.Repository, after.Path, after.Digest, after.Actor, q.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Download
			if err := rows.Scan(&d.Repository, &d.Path, &d.Day, &d.Digest, &d.Actor, &d.Downloads, &d.First, &d.Last); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if len(out) > q.Limit {
		return out[:q.Limit], true, err
	}
	return out, false, err
}

// DownloadTotal is how often a file was downloaded since recording began.
type DownloadTotal struct {
	Repository string     `json:"repository"`
	Path       string     `json:"path"`
	Downloads  int64      `json:"downloads"`
	Last       *time.Time `json:"last_at,omitempty"`
	Since      *time.Time `json:"recorded_since,omitempty"`
}

// DownloadTotal reports a file's total to a reader of its repository.
func (s *Store) DownloadTotal(ctx context.Context, i Identity, repo, path string) (DownloadTotal, error) {
	out := DownloadTotal{Repository: repo, Path: path}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		var last, since *time.Time
		err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT downloads FROM cratectl.artifact_downloads WHERE repository=$1 AND path=$2),0),(SELECT last_at FROM cratectl.artifact_downloads WHERE repository=$1 AND path=$2),(SELECT since FROM cratectl.download_recording)`, repo, path).Scan(&out.Downloads, &last, &since)
		out.Last, out.Since = last, since
		return err
	})
	return out, err
}

// HFDownloads counts, for each Hub repository of one type, the downloads of
// its most downloaded file in the last 30 days: about how often the whole
// repository was fetched.
func (s *Store) HFDownloads(ctx context.Context, i Identity, repo, kind string) (map[string]int64, error) {
	plural, ok := hfhub.Plural(kind)
	if !ok {
		return nil, ErrNotFound
	}
	out := map[string]int64{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,max(n)::bigint FROM (SELECT split_part(path,'/',3)||'/'||split_part(path,'/',4) AS id,sum(downloads) AS n FROM cratectl.download_records
WHERE repository=$1 AND starts_with(path,$2) AND day>(clock_timestamp() AT TIME ZONE 'UTC')::date-30 GROUP BY 1,path) files GROUP BY id`, repo, "hf/"+plural+"/")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int64
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			out[id] = n
		}
		return rows.Err()
	})
	return out, err
}

// lastUse is when a version of a package was last known to be used: the last
// download of any of its files, or when recording began, whichever is later.
// Without recording it is now, so nothing counts as idle.
func lastUse(ctx context.Context, tx pgx.Tx, repo string, units retentionUnits, key, version string) (time.Time, error) {
	var used time.Time
	err := tx.QueryRow(ctx, `SELECT GREATEST(COALESCE((SELECT since FROM cratectl.download_recording),clock_timestamp()),(SELECT max(d.last_at) FROM cratectl.artifacts a JOIN cratectl.artifact_downloads d ON (d.tenant,d.repository,d.path)=(a.tenant,a.repository,a.path) WHERE a.repository=$1 AND `+units.where+` AND `+units.key+`=$2 AND `+units.versionOf()+`=$3))`, repo, key, version).Scan(&used)
	return used, err
}

// startRecording marks that a tenant's downloads are recorded from now on.
func startRecording(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `INSERT INTO cratectl.download_recording(tenant,since) VALUES($1,clock_timestamp()) ON CONFLICT DO NOTHING`, tenant)
	return err
}
