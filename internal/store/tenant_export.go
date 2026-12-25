// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// ErrExportExpired reports files asked for without an export that has begun lately.
var ErrExportExpired = errors.New("no such export of this caller in the last week")

// TenantExportVersion is the version of the form in which a tenant leaves
// cratectl (ADR 0264).
const TenantExportVersion = 1

// tenantExportLeftOut names the tables that an export does not carry, and why.
// Every other table of a tenant is a kind of record in it.
var tenantExportLeftOut = map[string]string{
	"tenants":                          "the header names the tenant",
	"events":                           "the journal is a file of its own",
	"mutations":                        "answers kept for repeated requests",
	"jobs":                             "work of this installation",
	"uploads":                          "unfinished uploads",
	"upload_parts":                     "unfinished uploads",
	"retrievals":                       "what a proxy last heard from its source",
	"event_projections":                "an index of the journal",
	"integrity_observations":           "checks of this installation's storage",
	"sweep_items":                      "checks of this installation's storage",
	"inventory_entries":                "checks of this installation's storage",
	"inventory_observations":           "checks of this installation's storage",
	"cas_reclamations":                 "checks of this installation's storage",
	"bootstrap_receipts":               "digests of credentials",
	"workload_credentials":             "digests of credentials",
	"replication_state":                "the progress of a replica",
	"replication_entries":              "the progress of a replica",
	"artifact_exports":                 "sessions of Go exports",
	"artifact_export_items":            "sessions of Go exports",
	"artifact_export_sets":             "sessions of Go exports",
	"artifact_export_set_roots":        "sessions of Go exports",
	"artifact_export_set_items":        "sessions of Go exports",
	"artifact_export_set_requirements": "sessions of Go exports",
	"artifact_export_set_requirement_sources": "sessions of Go exports",
	"download_records":                        "read them at /api/v1/downloads",
	"artifact_downloads":                      "read them at /api/v1/downloads",
	"download_recording":                      "read them at /api/v1/downloads",
}

// tenantExportKinds are the tables that an export carries, in a fixed order.
func tenantExportKinds() []string {
	kinds := []string{}
	for _, table := range schemaTablesV23 {
		if tenantExportLeftOut[table] == "" {
			kinds = append(kinds, table)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// TenantExportHeader is the first line of an export's records. They show the
// tenant as it was when the journal had this head. Export is the number of the
// journal's entry that says who took them. The files are asked for with it.
type TenantExportHeader struct {
	Kind          string              `json:"kind"` // "export"
	Version       int                 `json:"version"`
	Tenant        string              `json:"tenant"`
	Export        int64               `json:"export"`
	SchemaVersion int                 `json:"schema_version"`
	Journal       crypt.JournalAnchor `json:"journal"`
	TakenAt       time.Time           `json:"taken_at"`
	Kinds         []string            `json:"kinds"`
	LeftOut       map[string]string   `json:"left_out"`
}

// TenantExportEnd is the last line. Without it the records are incomplete.
type TenantExportEnd struct {
	Kind   string           `json:"kind"` // "end"
	Counts map[string]int64 `json:"counts"`
}

// ExportTenant writes every record of the caller's tenant from one snapshot, one
// JSON document at a time. The journal names the caller first. Administrators only.
func (s *Store) ExportTenant(ctx context.Context, i Identity, write func(line []byte) error) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	var started int64
	if _, err := s.mutateIntent(apart(ctx), i, "", "", tenantExportStarted, true, func(tx pgx.Tx) (any, int, error) {
		err := tx.QueryRow(ctx, `SELECT COALESCE(max(sequence),0)+1 FROM cratectl.events`).Scan(&started)
		return map[string]any{"kinds": len(tenantExportKinds())}, 200, err
	}); err != nil {
		return err
	}
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('TimeZone','UTC',true)`); err != nil {
			return err
		}
		header := TenantExportHeader{Kind: "export", Version: TenantExportVersion, Tenant: i.Tenant, Export: started, SchemaVersion: frozenMigrations[len(frozenMigrations)-1].Version,
			Journal: crypt.JournalAnchor{Tenant: i.Tenant}, Kinds: tenantExportKinds(), LeftOut: tenantExportLeftOut}
		if err := tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&header.TakenAt); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT sequence,hash FROM cratectl.events ORDER BY sequence DESC LIMIT 1`).Scan(&header.Journal.Sequence, &header.Journal.Hash); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		line, err := json.Marshal(header)
		if err != nil {
			return err
		}
		if err := write(line); err != nil {
			return err
		}
		end := TenantExportEnd{Kind: "end", Counts: map[string]int64{}}
		for _, kind := range header.Kinds {
			if end.Counts[kind], err = exportKind(ctx, tx, kind, write); err != nil {
				return err
			}
		}
		if line, err = json.Marshal(end); err != nil {
			return err
		}
		return write(line)
	})
}

func exportKind(ctx context.Context, tx pgx.Tx, kind string, write func([]byte) error) (int64, error) {
	table := pgx.Identifier{"cratectl", kind}.Sanitize()
	rows, err := tx.Query(ctx, `SELECT quote_ident(a.attname) FROM pg_index x CROSS JOIN LATERAL unnest(x.indkey::int2[]) WITH ORDINALITY k(number,position)
 JOIN pg_attribute a ON a.attrelid=x.indrelid AND a.attnum=k.number WHERE x.indrelid=$1::regclass AND x.indisprimary ORDER BY k.position`, table)
	if err != nil {
		return 0, err
	}
	order, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(order) == 0 {
		return 0, errors.Join(err, errors.New("a table without a primary key: "+kind))
	}
	query := `SELECT jsonb_build_object('kind','` + kind + `','record',` + exportedRecord + `)::text FROM ` + table + ` a`
	if kind == "artifacts" {
		query = `SELECT jsonb_build_object('kind','artifacts','available',` + fileAvailable + `,'record',` + exportedRecord + `)::text FROM ` + table + ` a` + availabilityJoin
	}
	// A cursor keeps each statement short however long the reader takes.
	if _, err := tx.Exec(ctx, `DECLARE tenant_export NO SCROLL CURSOR FOR `+query+` ORDER BY a.`+strings.Join(order, ",a.")); err != nil {
		return 0, err
	}
	total := int64(0)
	for {
		rows, err := tx.Query(ctx, `FETCH FORWARD 200 FROM tenant_export`)
		if err != nil {
			return 0, err
		}
		n := int64(0)
		for rows.Next() {
			if err := write(rows.RawValues()[0]); err != nil {
				rows.Close()
				return 0, err
			}
			n++
		}
		if rows.Close(); rows.Err() != nil {
			return 0, rows.Err()
		}
		if total += n; n < 200 {
			break
		}
	}
	_, err = tx.Exec(ctx, `CLOSE tenant_export`)
	return total, err
}

// exportedRecord is a row without its tenant, which the header names, and without
// the digests of the credentials with which somebody asked for something.
const exportedRecord = `to_jsonb(a)-'tenant'-'requester_hash'-'approver_hash'`

// A file is available at its path if policy lets people have it there, and neither
// the file nor its repository was deleted.
const (
	fileAllowed      = `COALESCE(d.decision,a.decision)<>'denied' AND (NOT r.require_review OR COALESCE(d.decision,a.decision)='allowed')`
	fileKept         = `NOT COALESCE(nl.deleted,false) AND COALESCE(rl.state,'active')<>'removed'`
	fileAvailable    = fileAllowed + ` AND ` + fileKept
	availabilityJoin = ` JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository) LEFT JOIN cratectl.repository_lifecycle rl ON (rl.tenant,rl.repository)=(a.tenant,a.repository) ` + decisionJoin + nativeLifecycleJoin
)

// tenantExportStarted is the journal's entry for an export. Its files can be read
// for a week.
const (
	tenantExportStarted = "tenant.export.started"
	tenantExportDays    = 7
)

// ExportableObject returns the size of stored bytes that an export may carry: a
// file that current policy lets people have in at least one place. A file that was
// deleted is one if a release keeps it. The caller's own export must have begun
// within a week, so that the journal names everybody who read files this way. It
// returns ErrDenied for bytes that nobody may have or that were deleted everywhere,
// and ErrNotFound for others. Administrators only.
func (s *Store) ExportableObject(ctx context.Context, i Identity, export int64, digest string) (int64, error) {
	if i.Role != "admin" {
		return 0, ErrDenied
	}
	if !uploadDigest.MatchString(digest) || export < 1 {
		return 0, ErrNotFound
	}
	var size int64
	var allowed bool
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var payload string
		err := tx.QueryRow(ctx, `SELECT payload FROM cratectl.events WHERE sequence=$1 AND created_at>statement_timestamp()-make_interval(days=>$2) AND octet_length(payload)<=4096`, export, tenantExportDays).Scan(&payload)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var entry struct{ Kind, Actor string }
		if err != nil || json.Unmarshal([]byte(payload), &entry) != nil || entry.Kind != tenantExportStarted || entry.Actor != i.Actor {
			return ErrExportExpired
		}
		err = tx.QueryRow(ctx, `SELECT a.size,`+fileAllowed+` AND (`+fileKept+` OR EXISTS(SELECT 1 FROM cratectl.release_closure_objects c WHERE (c.tenant,c.digest,c.repository,c.path)=(a.tenant,a.digest,a.repository,a.path))) AS allowed
 FROM cratectl.artifacts a`+availabilityJoin+` WHERE a.digest=$1 ORDER BY allowed DESC LIMIT 1`, digest).Scan(&size, &allowed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err == nil && !allowed {
		err = ErrDenied
	}
	return size, err
}
