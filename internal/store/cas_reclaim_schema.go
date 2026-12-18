// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"

	"github.com/jackc/pgx/v5"
)

// casReferenceColumns names every column whose value can name tenant CAS
// bytes. Reclamation treats any of them as a reference, and the fence trigger
// guards each of them (ADR 0077). A test enumerates the live schema so a new
// digest-bearing column cannot be forgotten.
var casReferenceColumns = []struct {
	Table   string
	Columns []string
}{
	{"artifacts", []string{"digest"}},
	{"artifact_lifecycle", []string{"digest"}},
	{"tags", []string{"digest"}},
	{"upload_parts", []string{"digest"}},
	{"artifact_exports", []string{"manifest_digest"}},
	{"artifact_export_items", []string{"digest"}},
	{"artifact_export_sets", []string{"manifest_digest"}},
	{"artifact_export_set_items", []string{"digest"}},
	{"artifact_export_set_requirements", []string{"manifest_digest", "main_digest", "proof_digest"}},
	{"artifact_export_set_requirement_sources", []string{"manifest_digest", "mod_digest"}},
	{"artifact_hold_cases", []string{"digest"}},
	{"hold_matter_members", []string{"digest"}},
	{"go_module_checksum_receipts", []string{"proof_digest", "zip_digest", "mod_digest", "info_digest"}},
	{"go_checksum_failures", []string{"evidence_digest"}},
	{"go_checksum_legacy_reviews", []string{"review_reference_sha256"}},
}

// casReclaimSchema records each reclaimed digest and fences every reference
// insert or digest change: a transaction that began before a reclamation of
// that digest was recorded fails with a serialization failure and retries.
func casReclaimSchema() string {
	var b strings.Builder
	b.WriteString(`
CREATE TABLE cratectl.cas_reclamations (
 tenant text NOT NULL REFERENCES cratectl.tenants(tenant),
 digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 job text NOT NULL CHECK (length(job) BETWEEN 1 AND 160),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, digest, job)
);
CREATE INDEX cas_reclamations_recent ON cratectl.cas_reclamations(tenant,digest,recorded_at);
ALTER TABLE cratectl.cas_reclamations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cratectl.cas_reclamations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON cratectl.cas_reclamations USING (tenant=current_setting('cratectl.tenant',true)) WITH CHECK (tenant=current_setting('cratectl.tenant',true));
GRANT SELECT,INSERT ON cratectl.cas_reclamations TO cratectl_app;
CREATE FUNCTION cratectl.cas_reference_fence() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
 name text;
 value text;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  -- A snapshot taken before the lock could miss a committed reclamation.
  RAISE EXCEPTION 'stored object references require read committed transactions' USING ERRCODE = '0A000';
 END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtext('cratectl.cas_reclamation'), hashtext(NEW.tenant));
 FOREACH name IN ARRAY TG_ARGV LOOP
  value := regexp_replace(COALESCE(to_jsonb(NEW)->>name, ''), '^sha256:', '');
  IF value <> '' AND (TG_OP = 'INSERT' OR value IS DISTINCT FROM regexp_replace(COALESCE(to_jsonb(OLD)->>name, ''), '^sha256:', ''))
   AND EXISTS (SELECT 1 FROM cratectl.cas_reclamations r WHERE r.tenant = NEW.tenant AND r.digest = value AND r.recorded_at >= transaction_timestamp()) THEN
   RAISE EXCEPTION 'stored object was reclaimed while this transaction was open' USING ERRCODE = '40001';
  END IF;
 END LOOP;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION cratectl.cas_reference_fence() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cratectl.cas_reference_fence() TO cratectl_app;
`)
	for _, t := range casReferenceColumns {
		q := pgx.Identifier{"cratectl", t.Table}.Sanitize()
		args := make([]string, len(t.Columns))
		for n, c := range t.Columns {
			args[n] = "'" + c + "'"
		}
		b.WriteString(`CREATE TRIGGER cas_reference_fence BEFORE INSERT OR UPDATE OF ` + strings.Join(t.Columns, ",") + ` ON ` + q + ` FOR EACH ROW EXECUTE FUNCTION cratectl.cas_reference_fence(` + strings.Join(args, ",") + `);` + "\n")
	}
	return b.String()
}

var schemaTablesV20 = append(append([]string(nil), schemaTablesV19...), "cas_reclamations")

var casReclaimSchemaStateBody = strings.Replace(frozenSchemaStateBody, migrationSafetySQL(), casReclaimSafetySQL(), 1)

func casReclaimSafetySQL() string {
	triggers := []string{}
	for _, t := range casReferenceColumns {
		triggers = append(triggers, `EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid='cratectl.`+t.Table+`'::regclass AND g.tgname='cas_reference_fence' AND g.tgenabled='O' AND NOT g.tgisinternal)`)
	}
	return `SELECT (` + cargoOwnershipSafetySQL() + `) AND (` + migrationSafetySQLFor(schemaTablesV20) + `) AND
 has_table_privilege('cratectl_app','cratectl.cas_reclamations','SELECT') AND
 has_table_privilege('cratectl_app','cratectl.cas_reclamations','INSERT') AND
 NOT has_table_privilege('cratectl_app','cratectl.cas_reclamations','UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND
 NOT has_any_column_privilege('cratectl_app','cratectl.cas_reclamations','UPDATE,REFERENCES') AND
 ` + strings.Join(triggers, " AND\n ")
}

// casReferenceColumnsV22 are reference columns of tables migration 22
// creates, with their fence triggers; migration 20 fenced the others.
var casReferenceColumnsV22 = []struct {
	Table   string
	Columns []string
}{
	{"release_closure_objects", []string{"digest"}},
}

// CASReferenceColumns returns each table and the columns the reclamation
// fence treats as references to stored bytes.
func CASReferenceColumns() map[string][]string {
	out := map[string][]string{}
	for _, t := range casReferenceColumns {
		out[t.Table] = append([]string(nil), t.Columns...)
	}
	for _, t := range casReferenceColumnsV22 {
		out[t.Table] = append([]string(nil), t.Columns...)
	}
	return out
}
