// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"

	"github.com/jackc/pgx/v5"
)

// replicationSchema records each replica's resumable pass, the origin of each
// replicated path and the conflicts a pass refused to overwrite (ADR 0109).
// Replicated bytes are referenced only through cratectl.artifacts; the
// digests in a conflict record are history and keep no bytes alive.
const replicationSchema = `
CREATE TABLE cratectl.replication_state (
 tenant text NOT NULL, repository text NOT NULL,
 generation bigint NOT NULL DEFAULT 0 CHECK (generation>=0),
 cursor text NOT NULL DEFAULT '' CHECK (octet_length(cursor)<=2048),
 pass_started_at timestamptz, last_complete_at timestamptz, last_attempt_at timestamptz,
 lease_token text NOT NULL DEFAULT '' CHECK (octet_length(lease_token)<=128),
 lease_until timestamptz NOT NULL DEFAULT 'epoch',
 last_error text NOT NULL DEFAULT '' CHECK (octet_length(last_error)<=200),
 entries_copied bigint NOT NULL DEFAULT 0 CHECK (entries_copied>=0),
 bytes_copied bigint NOT NULL DEFAULT 0 CHECK (bytes_copied>=0),
 entries_withdrawn bigint NOT NULL DEFAULT 0 CHECK (entries_withdrawn>=0),
 schedule_enabled boolean NOT NULL DEFAULT false,
 authorized_actor text NOT NULL DEFAULT '' CHECK (octet_length(authorized_actor)<=128),
 authorized_hash text NOT NULL DEFAULT '' CHECK (authorized_hash='' OR authorized_hash ~ '^[a-f0-9]{64}$'),
 next_due_at timestamptz NOT NULL DEFAULT 'infinity',
 pending jsonb NOT NULL DEFAULT 'null' CHECK (octet_length(pending::text)<=16777216),
 PRIMARY KEY (tenant, repository),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE INDEX replication_state_due ON cratectl.replication_state(tenant, next_due_at) WHERE schedule_enabled;
CREATE TABLE cratectl.replication_entries (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 origin jsonb NOT NULL CHECK (jsonb_typeof(origin)='array' AND jsonb_array_length(origin) BETWEEN 1 AND 16),
 generation bigint NOT NULL CHECK (generation>0),
 PRIMARY KEY (tenant, repository, path),
 FOREIGN KEY (tenant, repository, path) REFERENCES cratectl.artifacts(tenant, repository, path)
);
CREATE INDEX replication_entries_generation ON cratectl.replication_entries(tenant, repository, generation, path COLLATE "C");
CREATE TABLE cratectl.replication_conflicts (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 local_digest text NOT NULL CHECK (local_digest ~ '^[a-f0-9]{64}$'),
 source_digest text NOT NULL CHECK (source_digest ~ '^[a-f0-9]{64}$'),
 generation bigint NOT NULL CHECK (generation>0),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolution text NOT NULL DEFAULT '' CHECK (resolution IN ('', 'keep', 'adopt')),
 resolved_by text NOT NULL DEFAULT '' CHECK (length(resolved_by) <= 256),
 resolution_reason text NOT NULL DEFAULT '' CHECK (length(resolution_reason) <= 1024),
 resolved_at timestamptz,
 CHECK ((resolution = '') = (resolved_at IS NULL)),
 PRIMARY KEY (tenant, repository, path),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE TABLE cratectl.repository_labels (
 tenant text NOT NULL, repository text NOT NULL,
 key text NOT NULL CHECK (key ~ '^[a-z][a-z0-9._-]{0,63}$'),
 value text NOT NULL CHECK (octet_length(value)<=256),
 PRIMARY KEY (tenant, repository, key),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE INDEX repository_labels_value ON cratectl.repository_labels(tenant, key, value);
CREATE TABLE cratectl.artifact_properties (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 key text NOT NULL CHECK (key ~ '^[a-z][a-z0-9._-]{0,63}$'),
 value text NOT NULL CHECK (octet_length(value)<=1024),
 PRIMARY KEY (tenant, repository, path, key),
 FOREIGN KEY (tenant, repository, path) REFERENCES cratectl.artifacts(tenant, repository, path)
);
CREATE INDEX artifact_properties_value ON cratectl.artifact_properties(tenant, key, value);
CREATE TABLE cratectl.repository_owners (
 tenant text NOT NULL, repository text NOT NULL,
 actor text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9-]{0,62}$'),
 PRIMARY KEY (tenant, repository, actor),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
ALTER TABLE cratectl.repository_lifecycle DROP CONSTRAINT repository_lifecycle_state_check;
ALTER TABLE cratectl.repository_lifecycle ADD CONSTRAINT repository_lifecycle_state_check CHECK(state IN ('active','suspended','removed','archived'));
CREATE TABLE cratectl.repository_path_grants (
 tenant text NOT NULL, repository text NOT NULL,
 actor text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9-]{0,62}$'),
 selector text NOT NULL CHECK (octet_length(selector) BETWEEN 1 AND 1024),
 can_write boolean NOT NULL,
 PRIMARY KEY (tenant, repository, actor, selector),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE TABLE cratectl.repository_templates (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 definition jsonb NOT NULL CHECK (octet_length(definition::text) <= 65536),
 labels jsonb NOT NULL DEFAULT '{}' CHECK (octet_length(labels::text) <= 65536),
 revision bigint NOT NULL CHECK (revision > 0),
 PRIMARY KEY (tenant, name)
);
CREATE TABLE cratectl.release_stages (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 position integer NOT NULL CHECK (position BETWEEN 1 AND 64),
 required_approvals integer NOT NULL CHECK (required_approvals BETWEEN 0 AND 16),
 targets jsonb NOT NULL CHECK (octet_length(targets::text) <= 65536),
 PRIMARY KEY (tenant, name),
 UNIQUE (tenant, position)
);
CREATE TABLE cratectl.releases (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 version text NOT NULL CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'),
 manifest jsonb NOT NULL CHECK (octet_length(manifest::text) <= 1048576),
 manifest_digest text NOT NULL CHECK (manifest_digest ~ '^[a-f0-9]{64}$'),
 creator text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version)
);
CREATE TABLE cratectl.release_approvals (
 tenant text NOT NULL, name text NOT NULL, version text NOT NULL,
 stage text NOT NULL, approver text NOT NULL,
 decision text NOT NULL CHECK (decision IN ('approve','reject')),
 reason text NOT NULL CHECK (octet_length(reason) <= 1024),
 decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version, stage, approver),
 FOREIGN KEY (tenant, name, version) REFERENCES cratectl.releases(tenant, name, version),
 FOREIGN KEY (tenant, stage) REFERENCES cratectl.release_stages(tenant, name)
);
CREATE TABLE cratectl.release_promotions (
 tenant text NOT NULL, name text NOT NULL, version text NOT NULL, stage text NOT NULL,
 state text NOT NULL CHECK (state IN ('promoted','denied','failed')),
 actor text NOT NULL,
 detail text NOT NULL CHECK (octet_length(detail) <= 4096),
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version, stage),
 FOREIGN KEY (tenant, name, version) REFERENCES cratectl.releases(tenant, name, version),
 FOREIGN KEY (tenant, stage) REFERENCES cratectl.release_stages(tenant, name)
);
CREATE TABLE cratectl.release_stage_current (
 tenant text NOT NULL, stage text NOT NULL, name text NOT NULL, version text NOT NULL,
 actor text NOT NULL, changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, stage, name),
 FOREIGN KEY (tenant, name, version, stage) REFERENCES cratectl.release_promotions(tenant, name, version, stage)
);
CREATE TABLE cratectl.builds (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,127}$'),
 number text NOT NULL CHECK (number ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'),
 started timestamptz,
 info jsonb NOT NULL CHECK (octet_length(info::text) <= 262144),
 dropped_properties integer NOT NULL CHECK (dropped_properties >= 0),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, number)
);
CREATE TABLE cratectl.build_artifacts (
 tenant text NOT NULL, name text NOT NULL, number text NOT NULL,
 role text NOT NULL CHECK (role IN ('output','dependency')),
 ordinal integer NOT NULL CHECK (ordinal >= 0),
 module text NOT NULL CHECK (octet_length(module) <= 512),
 identifier text NOT NULL CHECK (octet_length(identifier) <= 1024),
 repository text NOT NULL, path text NOT NULL CHECK (octet_length(path) <= 2048),
 digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY (tenant, name, number, role, ordinal),
 FOREIGN KEY (tenant, name, number) REFERENCES cratectl.builds(tenant, name, number)
);
CREATE INDEX build_artifacts_digest ON cratectl.build_artifacts(tenant, digest, role);
`

var replicationTables = schemaTablesV22[len(schemaTablesV20):]

func replicationGrants() string {
	var b strings.Builder
	for _, table := range replicationTables {
		q := pgx.Identifier{"cratectl", table}.Sanitize()
		b.WriteString(`ALTER TABLE ` + q + ` ENABLE ROW LEVEL SECURITY; ALTER TABLE ` + q + ` FORCE ROW LEVEL SECURITY; CREATE POLICY tenant_scope ON ` + q + ` USING (tenant=current_setting('cratectl.tenant',true)) WITH CHECK (tenant=current_setting('cratectl.tenant',true)); GRANT SELECT,INSERT,UPDATE ON ` + q + ` TO cratectl_app;`)
	}
	// A resolved conflict is removed, and label and property sets are
	// replaced whole; no other replication row is deleted.
	b.WriteString(`GRANT DELETE ON cratectl.replication_conflicts,cratectl.repository_labels,cratectl.artifact_properties,cratectl.repository_owners,cratectl.repository_path_grants,cratectl.repository_templates TO cratectl_app;`)
	return b.String()
}

var replicationSchemaStateBody = strings.Replace(frozenSchemaStateBody, migrationSafetySQL(), replicationSafetySQL(), 1)

// replicationSafetySQL extends the previous migration's safety check: the
// replication tables are tenant-scoped with forced row-level security, and
// the runtime role cannot truncate, delete state or origins, or reference
// them.
func replicationSafetySQL() string {
	checks := []string{}
	for _, table := range replicationTables {
		q := "cratectl." + table
		checks = append(checks, `has_table_privilege('cratectl_app','`+q+`','SELECT,INSERT,UPDATE') AND NOT has_table_privilege('cratectl_app','`+q+`','TRUNCATE,REFERENCES,TRIGGER')`)
	}
	return `SELECT (` + credentialSafetySQL() + `) AND (` + migrationSafetySQLFor(schemaTablesV22) + `) AND
 NOT has_table_privilege('cratectl_app','cratectl.replication_state','DELETE') AND
 NOT has_table_privilege('cratectl_app','cratectl.replication_entries','DELETE') AND
 ` + strings.Join(checks, " AND\n ")
}
