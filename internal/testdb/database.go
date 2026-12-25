//go:build integration

// SPDX-License-Identifier: BUSL-1.1
// Package testdb owns disposable databases within the cratectl test cluster.
package testdb

import (
	"context"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

type Database struct{ OwnerDSN, RuntimeDSN string }

// ExecDeleteFault corrupts only a newly created cratectl test database. Runtime
// connections deliberately cannot delete durable artifact rows. Do not grant
// them extra privileges merely to simulate missing-reference/cache faults.
func (d Database) ExecDeleteFault(t *testing.T, tenant, query string) {
	t.Helper()
	cfg, e := pgx.ParseConfig(d.OwnerDSN)
	if e != nil || !strings.HasPrefix(cfg.Database, "cratectl_init_") || tenant == "" || !(strings.HasPrefix(query, "DELETE FROM cratectl.artifacts WHERE ") || strings.HasPrefix(query, "DELETE FROM cratectl.retrievals WHERE ")) {
		t.Fatal("deletion fault requires an owned disposable database and a tenant-scoped artifact/cache query")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, e := pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		t.Fatal("connect owned deletion-fault fixture")
	}
	defer c.Close(ctx)
	table, predicate, _ := strings.Cut(query, " WHERE ")
	if strings.ContainsAny(predicate, "$;") {
		t.Fatal("deletion-fault predicate must be a fixed single fixture statement")
	}
	tx, e := c.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, tenant); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.Exec(ctx, table+" WHERE tenant=$1 AND ("+predicate+")", tenant); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
}

// PublicJourney names the environment variable that marks a journey through a
// public registry, and PublicSourceFailed starts each line about a source that
// failed for a moment during it.
const (
	PublicJourney      = "CRATECTL_PUBLIC_JOURNEY"
	PublicSourceFailed = "PUBLIC SOURCE FAILED: "
)

// reportPublicSourceFailures prints what cratectl itself recorded as temporary
// failures of a proxy's source in the database of a failed journey.
func reportPublicSourceFailures(ctx context.Context, t *testing.T, owner *pgx.ConnConfig, name string) {
	config := owner.Copy()
	config.Database = name
	c, e := pgx.ConnectConfig(ctx, config)
	if e != nil {
		return
	}
	defer c.Close(ctx)
	rows, _ := c.Query(ctx, `SELECT DISTINCT repository FROM cratectl.retrievals WHERE last_error='transient_upstream_failure' ORDER BY 1 LIMIT 5`)
	repositories, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, repository := range repositories {
		t.Log(PublicSourceFailed + "transient_upstream_failure in " + repository)
	}
}

// tenantRecords matches the kinds of journal records that are not about one
// repository: about identities, releases, storage and other things of a tenant,
// and the records that fixtures make up.
var tenantRecords = regexp.MustCompile(`^(identity|release|build|hold\.matter|intelligence|queue|scim|tenant|maintenance|projections|job|notification|storage|repository\.template|go\.export-set|go\.requirement-export|go\.checksum\.legacy|owned|words)\.`)

// checkRecords fails a test whose journal has a record about a repository that
// does not name it at the top of its data, or in each published artifact. The
// index of activity and webhooks for single repositories look for it there.
func checkRecords(ctx context.Context, t *testing.T, owner *pgx.ConnConfig, name string) {
	config := owner.Copy()
	config.Database = name
	c, e := pgx.ConnectConfig(ctx, config)
	if e != nil {
		t.Error("connect to read the journal")
		return
	}
	defer c.Close(ctx)
	var journal bool
	if e = c.QueryRow(ctx, `SELECT to_regclass('cratectl.events') IS NOT NULL`).Scan(&journal); e != nil || !journal {
		return
	}
	rows, _ := c.Query(ctx, `SELECT kind,min(left(data::text,300)) FROM (SELECT payload::jsonb->>'kind' AS kind,payload::jsonb->'data' AS data FROM cratectl.events) e
 WHERE kind IS NOT NULL AND CASE jsonb_typeof(data) WHEN 'object' THEN NOT data ? 'repository' AND NOT (kind='repository.created' AND data ? 'name') WHEN 'array' THEN NOT COALESCE(data->0 ? 'repository',false) ELSE true END GROUP BY kind ORDER BY kind`)
	var kind, data string
	if _, e = pgx.ForEachRow(rows, []any{&kind, &data}, func() error {
		if !tenantRecords.MatchString(kind) {
			t.Errorf("a journal record %s does not name its repository: %s", kind, data)
		}
		return nil
	}); e != nil {
		t.Error("read the journal", e)
	}
}

func New(t *testing.T) Database {
	t.Helper()
	owner, e := pgx.ParseConfig(os.Getenv("CRATECTL_OWNER_DSN"))
	if e != nil || os.Getenv("CRATECTL_OWNER_DSN") == "" {
		t.Fatal("real owned database owner configuration required")
	}
	runtime, e := pgx.ParseConfig(os.Getenv("CRATECTL_DSN"))
	if e != nil || os.Getenv("CRATECTL_DSN") == "" {
		t.Fatal("real runtime database configuration required")
	}
	token, e := crypt.Token()
	if e != nil {
		t.Fatal(e)
	}
	name := "cratectl_init_" + crypt.Digest([]byte(token))[:16]
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, e := pgx.ConnectConfig(ctx, owner)
	if e != nil {
		t.Fatal("connect owned fixture cluster")
	}
	defer c.Close(ctx)
	if _, e = c.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, e := pgx.ConnectConfig(ctx, owner)
		if e != nil {
			t.Error("connect for owned fixture cleanup")
			return
		}
		defer c.Close(ctx)
		if t.Failed() && os.Getenv(PublicJourney) != "" {
			reportPublicSourceFailures(ctx, t, owner, name)
		}
		if !t.Failed() {
			checkRecords(ctx, t, owner, name)
		}
		if _, e = c.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
	})
	withDatabase := func(dsn string) string {
		u, e := url.Parse(dsn)
		if e == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			u.Path = "/" + name
			u.RawPath = ""
			return u.String()
		}
		return dsn + " dbname=" + name
	}
	return Database{OwnerDSN: withDatabase(owner.ConnString()), RuntimeDSN: withDatabase(runtime.ConnString())}
}

// Snapshot copies an owned test database, as a physical backup taken at this
// instant would. Every connection to the source must be closed first. The
// copy is dropped when the test ends.
func (d Database) Snapshot(t *testing.T) Database {
	t.Helper()
	cfg, e := pgx.ParseConfig(d.OwnerDSN)
	if e != nil || !strings.HasPrefix(cfg.Database, "cratectl_init_") {
		t.Fatal("snapshot requires an owned disposable database")
	}
	source := cfg.Database
	token, e := crypt.Token()
	if e != nil {
		t.Fatal(e)
	}
	name := "cratectl_init_" + crypt.Digest([]byte(token))[:16]
	admin := cfg.Copy()
	admin.Database = "postgres"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, e := pgx.ConnectConfig(ctx, admin)
	if e != nil {
		t.Fatal("connect owned fixture cluster for snapshot", e)
	}
	defer c.Close(ctx)
	if _, e = c.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE "+pgx.Identifier{source}.Sanitize()); e != nil {
		t.Fatal("snapshot owned database", e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, e := pgx.ConnectConfig(ctx, admin)
		if e != nil {
			t.Error("connect for owned snapshot cleanup")
			return
		}
		defer c.Close(ctx)
		if _, e = c.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
	})
	swap := func(dsn string) string {
		u, e := url.Parse(dsn)
		if e == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			u.Path = "/" + name
			u.RawPath = ""
			return u.String()
		}
		return strings.Replace(dsn, "dbname="+source, "dbname="+name, 1)
	}
	return Database{OwnerDSN: swap(d.OwnerDSN), RuntimeDSN: swap(d.RuntimeDSN)}
}
