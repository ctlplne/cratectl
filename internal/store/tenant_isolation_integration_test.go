//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The runtime role attacks every table with real rows of two tenants, at
// every schema version since the second, which first secures a complete schema,
// always in a restored copy.
func TestRuntimeRoleCannotCrossTenantsInAnyTable(t *testing.T) {
	d := testdb.New(t)
	steps := currentMigrations()
	for version := 2; version <= len(steps); version++ {
		if err := migrateSteps(t.Context(), d.OwnerDSN, MigrationOptions{}, steps[:version]); err != nil {
			t.Fatal("migrate to", version, err)
		}
		// The attack rewrites its copy, so the upgrade continues untouched.
		copied := d.Snapshot(t)
		seedEveryTenantTable(t, copied)
		tables, attacks, leaks := crossTenantAttacks(t, copied)
		if len(leaks) != 0 {
			t.Fatal("schema", version, "leaks:", strings.Join(leaks, "; "))
		}
		if tables == 0 || attacks < 3*tables {
			t.Fatal("schema", version, "was hardly attacked", tables, attacks)
		}
		if version == 2 || version == len(steps) {
			t.Log("schema", version, "tables", tables, "attacks", attacks)
		}
		if version < len(steps) {
			continue
		}
		// The checker must notice a policy that admits other tenants.
		owner := ownerConnection(t, copied)
		if _, err := owner.Exec(t.Context(), `CREATE POLICY careless ON cratectl.artifacts USING (true)`); err != nil {
			t.Fatal(err)
		}
		if _, _, leaks = crossTenantAttacks(t, copied); len(leaks) == 0 || !strings.Contains(leaks[0], "artifacts") {
			t.Fatal("a careless policy was not noticed", leaks)
		}
	}
}

func ownerConnection(t *testing.T, d testdb.Database) *pgx.Conn {
	t.Helper()
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(context.Background()) })
	return owner
}

// seedEveryTenantTable gives two tenants one row in every table. Only this
// disposable copy loses its value constraints; policies and grants stay.
func seedEveryTenantTable(t *testing.T, d testdb.Database) {
	t.Helper()
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	if _, err := owner.Exec(t.Context(), `DO $$
DECLARE r record;
BEGIN
 FOR r IN SELECT conrelid::regclass AS tab,conname FROM pg_constraint WHERE connamespace='cratectl'::regnamespace AND conrelid<>0 ORDER BY contype<>'f' LOOP
  EXECUTE format('ALTER TABLE %s DROP CONSTRAINT IF EXISTS %I CASCADE',r.tab,r.conname);
 END LOOP;
 FOR r IN SELECT indexrelid::regclass AS idx FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid WHERE c.relnamespace='cratectl'::regnamespace AND i.indisunique LOOP
  EXECUTE format('DROP INDEX %s',r.idx);
 END LOOP;
 FOR r IN SELECT c.oid::regclass AS tab,a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
   WHERE c.relnamespace='cratectl'::regnamespace AND c.relkind IN ('r','p') AND a.attnum>0 AND a.attnotnull AND a.attidentity='' LOOP
  EXECUTE format('ALTER TABLE %s ALTER COLUMN %I DROP NOT NULL',r.tab,r.attname);
 END LOOP;
 FOR r IN SELECT c.oid::regclass AS tab FROM pg_class c WHERE c.relnamespace='cratectl'::regnamespace AND c.relkind IN ('r','p') LOOP
  EXECUTE format('ALTER TABLE %s DISABLE TRIGGER USER',r.tab);
  EXECUTE format('DELETE FROM %s',r.tab);
  EXECUTE format('INSERT INTO %s(tenant) VALUES (''isolation-a''),(''isolation-b'')',r.tab);
 END LOOP;
END $$`); err != nil {
		t.Fatal("seed every table", err)
	}
}

// crossTenantAttacks acts as tenant isolation-a, and as no tenant, through
// the runtime login, using every privilege that login holds.
func crossTenantAttacks(t *testing.T, d testdb.Database) (tables, attacks int, leaks []string) {
	t.Helper()
	runtime, err := pgx.Connect(t.Context(), d.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(t.Context())
	var strong bool
	if err := runtime.QueryRow(t.Context(), `SELECT rolsuper OR rolbypassrls OR EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace IN ('cratectl'::regnamespace,'cratectl_private'::regnamespace) AND pg_has_role(c.relowner,'MEMBER'))
 OR EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='cratectl_private'::regnamespace AND c.relkind IN ('r','p','v','m') AND has_any_column_privilege(c.oid,'SELECT,INSERT,UPDATE'))
FROM pg_roles WHERE rolname=current_user`).Scan(&strong); err != nil {
		t.Fatal(err)
	}
	if strong {
		leaks = append(leaks, "the runtime role bypasses row security or reads private tables")
	}
	type table struct {
		Name, Column                     string
		Read, Insert, Move, Erase, Empty bool
	}
	rows, err := runtime.Query(t.Context(), `SELECT c.relname,
 COALESCE((SELECT a.attname FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity='' AND has_column_privilege(c.oid,a.attnum,'UPDATE') ORDER BY a.attname<>'tenant',a.attnum LIMIT 1),''),
 has_any_column_privilege(c.oid,'SELECT'),has_column_privilege(c.oid,'tenant','INSERT'),has_column_privilege(c.oid,'tenant','UPDATE'),
 has_table_privilege(c.oid,'DELETE'),has_table_privilege(c.oid,'TRUNCATE')
FROM pg_class c WHERE c.relnamespace='cratectl'::regnamespace AND c.relkind IN ('r','p','v','m','f') ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		t.Fatal(err)
	}
	// attempt runs one statement in its own transaction and undoes it. It
	// returns the rows touched, or -1 when row security refused it.
	attempt := func(tenant, statement string) int64 {
		t.Helper()
		attacks++
		tx, err := runtime.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(t.Context())
		if _, err = tx.Exec(t.Context(), `SELECT set_config('cratectl.tenant',$1,true)`, tenant); err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Exec(t.Context(), statement)
		var refused *pgconn.PgError
		if errors.As(err, &refused) && refused.Code == "42501" && strings.Contains(refused.Message, "row-level security") {
			return -1
		}
		if err != nil {
			t.Fatal(statement, err)
		}
		return tag.RowsAffected()
	}
	for _, c := range all {
		tables++
		name := pgx.Identifier{"cratectl", c.Name}.Sanitize()
		expect := func(what, tenant, statement string, want int64) {
			t.Helper()
			if got := attempt(tenant, statement); got != want {
				leaks = append(leaks, fmt.Sprintf("%s: %s touched %d rows, not %d", c.Name, what, got, want))
			}
		}
		if c.Read {
			// Reading its own single row proves the table was not empty.
			expect("read", "isolation-a", `SELECT 1 FROM `+name, 1)
			expect("read without a tenant", "", `SELECT 1 FROM `+name, 0)
		}
		if c.Insert {
			expect("insert its own", "isolation-a", `INSERT INTO `+name+`(tenant) VALUES('isolation-a')`, 1)
			expect("insert for another tenant", "isolation-a", `INSERT INTO `+name+`(tenant) VALUES('isolation-b')`, -1)
			expect("insert without a tenant", "", `INSERT INTO `+name+`(tenant) VALUES('isolation-b')`, -1)
		}
		if c.Column != "" {
			column := pgx.Identifier{c.Column}.Sanitize()
			expect("update", "isolation-a", `UPDATE `+name+` SET `+column+`=`+column, 1)
			expect("update without a tenant", "", `UPDATE `+name+` SET `+column+`=`+column, 0)
		}
		if c.Move {
			expect("move a row to another tenant", "isolation-a", `UPDATE `+name+` SET tenant='isolation-b'`, -1)
		}
		if c.Erase {
			expect("delete", "isolation-a", `DELETE FROM `+name, 1)
			expect("delete without a tenant", "", `DELETE FROM `+name, 0)
		}
		if c.Empty {
			leaks = append(leaks, c.Name+": the runtime role may truncate it")
		}
	}
	return tables, attacks, leaks
}
