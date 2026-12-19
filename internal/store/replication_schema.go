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
-- Teams that own a repository: the active members of the SCIM group of that
-- name (ADR 0169).
CREATE TABLE cratectl.repository_owner_teams (
 tenant text NOT NULL, repository text NOT NULL,
 team_key text NOT NULL CHECK (octet_length(team_key) BETWEEN 1 AND 1024 AND team_key = lower(team_key)),
 PRIMARY KEY (tenant, repository, team_key),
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
 -- Grants and owners each repository created from the template receives.
 access jsonb NOT NULL DEFAULT '{}' CHECK (octet_length(access::text) <= 65536),
 revision bigint NOT NULL CHECK (revision > 0),
 PRIMARY KEY (tenant, name)
);
CREATE TABLE cratectl.release_stages (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 position integer NOT NULL CHECK (position BETWEEN 1 AND 64),
 required_approvals integer NOT NULL CHECK (required_approvals BETWEEN 0 AND 16),
 targets jsonb NOT NULL CHECK (octet_length(targets::text) <= 65536),
 -- Evidence every manifest artifact must have before promotion to the stage.
 required_evidence jsonb NOT NULL DEFAULT '[]' CHECK (octet_length(required_evidence::text) <= 1024),
 PRIMARY KEY (tenant, name),
 UNIQUE (tenant, position)
);
CREATE TABLE cratectl.releases (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 version text NOT NULL CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'),
 manifest jsonb NOT NULL CHECK (octet_length(manifest::text) <= 8388608),
 manifest_digest text NOT NULL CHECK (manifest_digest ~ '^[a-f0-9]{64}$'),
 creator text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version)
);
-- A release manifest names exact bytes. Like any reference insert, it must
-- not commit after those bytes were reclaimed during its transaction
-- (ADR 0077, ADR 0135).
CREATE FUNCTION cratectl.cas_release_fence() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'stored object references require read committed transactions' USING ERRCODE = '0A000';
 END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtext('cratectl.cas_reclamation'), hashtext(NEW.tenant));
 IF EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.manifest) m JOIN cratectl.cas_reclamations r
   ON r.tenant = NEW.tenant AND r.digest = m->>'digest' AND r.recorded_at >= transaction_timestamp()) THEN
  RAISE EXCEPTION 'stored object was reclaimed while this transaction was open' USING ERRCODE = '40001';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER cas_release_fence BEFORE INSERT ON cratectl.releases FOR EACH ROW EXECUTE FUNCTION cratectl.cas_release_fence();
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
-- The objects a release's VCS tag reaches, which the release keeps beside its
-- manifest (ADR 0183). They name stored bytes, so they are fenced references.
CREATE TABLE cratectl.release_closure_objects (
 tenant text NOT NULL, name text NOT NULL, version text NOT NULL,
 repository text NOT NULL,
 -- The manifest entry, a VCS tag's reference, whose closure holds the object.
 entry text NOT NULL CHECK (octet_length(entry) BETWEEN 1 AND 2048),
 path text NOT NULL CHECK (octet_length(path) BETWEEN 1 AND 2048),
 digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 size bigint NOT NULL CHECK (size > 0),
 PRIMARY KEY (tenant, name, version, repository, entry, path),
 FOREIGN KEY (tenant, name, version) REFERENCES cratectl.releases(tenant, name, version)
);
CREATE INDEX release_closure_objects_digest ON cratectl.release_closure_objects(tenant, digest);
CREATE TRIGGER cas_reference_fence BEFORE INSERT OR UPDATE OF digest ON cratectl.release_closure_objects FOR EACH ROW EXECUTE FUNCTION cratectl.cas_reference_fence('digest');
CREATE TABLE cratectl.builds (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,127}$'),
 number text NOT NULL CHECK (number ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'),
 started timestamptz,
 info jsonb NOT NULL CHECK (octet_length(info::text) <= 262144),
 dropped_properties integer NOT NULL CHECK (dropped_properties >= 0),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 -- The workload identity whose exchanged credential recorded the build.
 workload jsonb CHECK (workload IS NULL OR octet_length(workload::text) <= 32768),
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
CREATE TABLE cratectl.workload_trust_policies (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 512),
 audience text NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 512),
 public_keys jsonb NOT NULL CHECK (octet_length(public_keys::text) <= 65536),
 claims jsonb NOT NULL CHECK (octet_length(claims::text) <= 16384),
 actor text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9-]{0,62}$'),
 role text NOT NULL CHECK (role IN ('reader','writer')),
 max_ttl_seconds integer NOT NULL CHECK (max_ttl_seconds BETWEEN 60 AND 3600),
 enabled boolean NOT NULL,
 revision bigint NOT NULL CHECK (revision > 0),
 -- A discovering policy reads the issuer's signing keys from its OpenID
 -- discovery document, through the networks named here (ADR 0168).
 discover_keys boolean NOT NULL DEFAULT false,
 networks jsonb NOT NULL DEFAULT '[]' CHECK (octet_length(networks::text) <= 4096),
 PRIMARY KEY (tenant, name)
);
-- Each exchanged credential's workload identity, so that what it records,
-- such as a build, is attributed to that identity (ADR 0168).
CREATE TABLE cratectl.workload_credentials (
 tenant text NOT NULL,
 credential_hash text NOT NULL CHECK (credential_hash ~ '^[a-f0-9]{64}$'),
 credential_id text NOT NULL CHECK (octet_length(credential_id) <= 128),
 policy text NOT NULL CHECK (policy ~ '^[a-z][a-z0-9-]{0,62}$'),
 issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 512),
 subject text NOT NULL CHECK (octet_length(subject) <= 256),
 claims jsonb NOT NULL CHECK (octet_length(claims::text) <= 16384),
 expires_at timestamptz NOT NULL,
 exchanged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, credential_hash)
);
CREATE INDEX workload_credentials_expiry ON cratectl.workload_credentials(tenant, expires_at);
CREATE FUNCTION cratectl.credential_exchange(exchange_tenant text, policy_name text, token_hash text, new_expires timestamptz, new_description text)
 RETURNS TABLE(id text, actor text, role text, expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE p record;
BEGIN
 -- The runtime verified the workload token; this function only mints a
 -- credential inside an enabled policy's actor, role and lifetime.
 IF exchange_tenant IS DISTINCT FROM current_setting('cratectl.tenant',true) THEN
  RAISE EXCEPTION 'exchange tenant mismatch' USING ERRCODE='42501';
 END IF;
 SELECT w.actor,w.role,w.max_ttl_seconds INTO p FROM cratectl.workload_trust_policies w
  WHERE w.tenant=exchange_tenant AND w.name=policy_name AND w.enabled;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'no enabled workload trust policy' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_expires<=clock_timestamp()
  OR new_expires>clock_timestamp()+make_interval(secs=>p.max_ttl_seconds) OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid exchange request' USING ERRCODE='22023';
 END IF;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,exchange_tenant,p.actor,p.role,new_expires,'workload:'||policy_name,new_description)
  RETURNING k.id,k.actor,k.role,k.expires_at;
END $$;
CREATE TABLE cratectl.artifact_sboms (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 artifact_digest text NOT NULL CHECK (artifact_digest ~ '^[a-f0-9]{64}$'),
 format text NOT NULL CHECK (format IN ('spdx','cyclonedx')),
 spec_version text NOT NULL CHECK (octet_length(spec_version) <= 32),
 document bytea NOT NULL CHECK (octet_length(document) <= 16777216),
 document_sha256 text NOT NULL CHECK (document_sha256 ~ '^[a-f0-9]{64}$'),
 components jsonb NOT NULL CHECK (octet_length(components::text) <= 8388608),
 component_count integer NOT NULL CHECK (component_count >= 0),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, repository, path, format),
 FOREIGN KEY (tenant, repository, path) REFERENCES cratectl.artifacts(tenant, repository, path)
);
CREATE TABLE cratectl.intelligence_feeds (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 public_keys jsonb NOT NULL CHECK (octet_length(public_keys::text) <= 65536),
 repository text NOT NULL,
 max_age_seconds integer NOT NULL CHECK (max_age_seconds BETWEEN 3600 AND 31536000),
 PRIMARY KEY (tenant, name),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE TABLE cratectl.intelligence_snapshots (
 tenant text NOT NULL, feed text NOT NULL,
 version bigint NOT NULL CHECK (version > 0),
 published_at timestamptz NOT NULL,
 archives jsonb NOT NULL CHECK (octet_length(archives::text) <= 65536),
 manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[a-f0-9]{64}$'),
 imported_by text NOT NULL,
 imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, feed, version),
 FOREIGN KEY (tenant, feed) REFERENCES cratectl.intelligence_feeds(tenant, name)
);
CREATE TABLE cratectl.artifact_scans (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 feed text NOT NULL,
 artifact_digest text NOT NULL CHECK (artifact_digest ~ '^[a-f0-9]{64}$'),
 snapshot_version bigint NOT NULL,
 scanner text NOT NULL CHECK (octet_length(scanner) <= 128),
 status text NOT NULL CHECK (status IN ('pending','complete','failed')),
 findings jsonb NOT NULL CHECK (octet_length(findings::text) <= 8388608),
 error text NOT NULL CHECK (octet_length(error) <= 1024),
 isolation text NOT NULL CHECK (octet_length(isolation) <= 512),
 decision text NOT NULL CHECK (decision IN ('allowed','denied','unassessed')),
 policy_sha256 text NOT NULL,
 reasons jsonb NOT NULL CHECK (octet_length(reasons::text) <= 1048576),
 scanned_by text NOT NULL,
 scanned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 evaluated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, repository, path, feed),
 FOREIGN KEY (tenant, repository, path) REFERENCES cratectl.artifacts(tenant, repository, path)
);
-- The worker's scheduled evaluations read unassessed scans, and allowed scans
-- of a feed whose snapshot went stale, by evaluation time.
CREATE INDEX artifact_scans_unassessed ON cratectl.artifact_scans(tenant, evaluated_at) WHERE decision='unassessed';
CREATE INDEX artifact_scans_allowed ON cratectl.artifact_scans(tenant, feed, evaluated_at) WHERE decision='allowed';
CREATE TABLE cratectl.vulnerability_waivers (
 tenant text NOT NULL,
 id text NOT NULL CHECK (id ~ '^[a-z][a-z0-9-]{0,62}$'),
 repository text NOT NULL,
 vulnerability text NOT NULL CHECK (octet_length(vulnerability) BETWEEN 1 AND 256),
 purl_prefix text NOT NULL CHECK (octet_length(purl_prefix) <= 1024),
 reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024),
 expires_at timestamptz NOT NULL,
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 -- Set once the worker has evaluated again every scan the expired waiver
 -- suppressed a finding in.
 expiry_applied boolean NOT NULL DEFAULT false,
 PRIMARY KEY (tenant, id),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE INDEX vulnerability_waivers_due ON cratectl.vulnerability_waivers(tenant, expires_at) WHERE NOT expiry_applied;
-- A repository's scheduled purge (ADR 0165) runs as the administrator who
-- enabled it, while that credential still authenticates as one.
CREATE TABLE cratectl.purge_schedules (
 tenant text NOT NULL, repository text NOT NULL,
 configuration jsonb NOT NULL CHECK (octet_length(configuration::text) <= 4096),
 enabled boolean NOT NULL,
 requester_actor text NOT NULL CHECK (octet_length(requester_actor) <= 128),
 requester_hash text NOT NULL CHECK (requester_hash ~ '^[a-f0-9]{64}$'),
 revision bigint NOT NULL CHECK (revision > 0),
 configured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 next_due_at timestamptz NOT NULL,
 last_run_at timestamptz,
 last_purged integer NOT NULL DEFAULT 0 CHECK (last_purged >= 0),
 last_error text NOT NULL DEFAULT '' CHECK (octet_length(last_error) <= 128),
 PRIMARY KEY (tenant, repository),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE INDEX purge_schedules_due ON cratectl.purge_schedules(tenant, next_due_at) WHERE enabled;
-- A tenant's scheduled CAS reclamation (ADR 0170) runs as the administrator
-- who enabled it, through an inventory and an admitted reclamation job.
CREATE TABLE cratectl.cas_reclaim_schedules (
 tenant text NOT NULL PRIMARY KEY,
 configuration jsonb NOT NULL CHECK (octet_length(configuration::text) <= 4096),
 limits jsonb NOT NULL CHECK (octet_length(limits::text) <= 1024),
 enabled boolean NOT NULL,
 requester_actor text NOT NULL CHECK (octet_length(requester_actor) <= 128),
 requester_hash text NOT NULL CHECK (requester_hash ~ '^[a-f0-9]{64}$'),
 revision bigint NOT NULL CHECK (revision > 0),
 configured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 next_due_at timestamptz NOT NULL,
 phase text NOT NULL DEFAULT 'idle' CHECK (phase IN ('idle','inventory','reclaim')),
 run bigint NOT NULL DEFAULT 0 CHECK (run >= 0),
 inventory_job text NOT NULL DEFAULT '' CHECK (octet_length(inventory_job) <= 256),
 preview_digest text NOT NULL DEFAULT '' CHECK (preview_digest = '' OR preview_digest ~ '^[a-f0-9]{64}$'),
 reclaim_job text NOT NULL DEFAULT '' CHECK (octet_length(reclaim_job) <= 256),
 last_run_at timestamptz,
 last_reclaimed integer NOT NULL DEFAULT 0 CHECK (last_reclaimed >= 0),
 last_error text NOT NULL DEFAULT '' CHECK (octet_length(last_error) <= 128)
);
-- A tenant's scheduled tiering (ADR 0191) runs in a worker that has the
-- object store, as the administrator who configured it.
CREATE TABLE cratectl.tier_schedules (
 tenant text NOT NULL PRIMARY KEY REFERENCES cratectl.tenants(tenant),
 older_than_days integer NOT NULL CHECK (older_than_days BETWEEN 1 AND 36500),
 batch_limit integer NOT NULL CHECK (batch_limit BETWEEN 1 AND 10000),
 interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 3600 AND 2592000),
 enabled boolean NOT NULL,
 requester_actor text NOT NULL CHECK (octet_length(requester_actor) <= 128),
 requester_hash text NOT NULL CHECK (requester_hash ~ '^[a-f0-9]{64}$'),
 revision bigint NOT NULL CHECK (revision > 0),
 configured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 next_due_at timestamptz NOT NULL,
 last_run_at timestamptz,
 last_evicted integer NOT NULL DEFAULT 0 CHECK (last_evicted >= 0),
 last_kept integer NOT NULL DEFAULT 0 CHECK (last_kept >= 0),
 last_bytes bigint NOT NULL DEFAULT 0 CHECK (last_bytes >= 0),
 last_error text NOT NULL DEFAULT '' CHECK (octet_length(last_error) <= 128)
);
CREATE TABLE cratectl.artifact_vex (
 tenant text NOT NULL, repository text NOT NULL, path text NOT NULL,
 artifact_digest text NOT NULL CHECK (artifact_digest ~ '^[a-f0-9]{64}$'),
 document bytea NOT NULL CHECK (octet_length(document) <= 4194304),
 statements jsonb NOT NULL CHECK (octet_length(statements::text) <= 4194304),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, repository, path),
 FOREIGN KEY (tenant, repository, path) REFERENCES cratectl.artifacts(tenant, repository, path)
);
CREATE TABLE cratectl.ldap_directories (
 tenant text NOT NULL PRIMARY KEY,
 config jsonb NOT NULL CHECK (octet_length(config::text) <= 131072),
 enabled boolean NOT NULL,
 revision bigint NOT NULL CHECK (revision > 0)
);
CREATE TABLE cratectl.emergency_access (
 tenant text NOT NULL,
 credential_id text NOT NULL,
 operator text NOT NULL CHECK (operator ~ '^[a-z][a-z0-9-]{0,62}$'),
 actor text NOT NULL,
 reason text NOT NULL CHECK (octet_length(reason) BETWEEN 10 AND 1024),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, credential_id)
);
CREATE TABLE cratectl.notification_endpoints (
 tenant text NOT NULL,
 name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
 config jsonb NOT NULL CHECK (octet_length(config::text) <= 16384),
 revision bigint NOT NULL CHECK (revision > 0),
 updated_by text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name)
);
CREATE TABLE cratectl.git_lfs_locks (
 tenant text NOT NULL, repository text NOT NULL,
 id text NOT NULL CHECK (id ~ '^[A-Za-z0-9_-]{43}$'),
 path text NOT NULL CHECK (octet_length(path) BETWEEN 1 AND 1024),
 ref text CHECK (ref IS NULL OR octet_length(ref) BETWEEN 1 AND 1024),
 owner text NOT NULL,
 locked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, repository, id),
 UNIQUE (tenant, repository, path),
 FOREIGN KEY (tenant, repository) REFERENCES cratectl.repositories(tenant, name)
);
CREATE TABLE cratectl.release_bundle_signatures (
 tenant text NOT NULL, name text NOT NULL, version text NOT NULL,
 envelope jsonb NOT NULL CHECK (octet_length(envelope::text) <= 8388608),
 signed_by text NOT NULL,
 signed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version),
 FOREIGN KEY (tenant, name, version) REFERENCES cratectl.releases(tenant, name, version)
);
CREATE TABLE cratectl.release_distributions (
 tenant text NOT NULL, name text NOT NULL, version text NOT NULL,
 destination text NOT NULL CHECK (destination ~ '^[a-z][a-z0-9-]{0,62}$'),
 wave integer NOT NULL CHECK (wave BETWEEN 1 AND 100),
 state text NOT NULL CHECK (state IN ('pending','acknowledged','withdrawn')),
 receipt jsonb,
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, name, version, destination),
 FOREIGN KEY (tenant, name, version) REFERENCES cratectl.releases(tenant, name, version)
);
CREATE TABLE cratectl.scim_resources (
 tenant text NOT NULL,
 kind text NOT NULL CHECK (kind IN ('User','Group')),
 id text NOT NULL CHECK (id ~ '^[a-f0-9]{32}$'),
 name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 1024),
 name_key text NOT NULL CHECK (name_key = lower(name)),
 document jsonb NOT NULL CHECK (octet_length(document::text) <= 1048576),
 revision bigint NOT NULL CHECK (revision > 0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant, kind, id),
 UNIQUE (tenant, kind, name_key)
);
CREATE TABLE cratectl.scim_role_mappings (
 tenant text NOT NULL,
 group_key text NOT NULL CHECK (octet_length(group_key) BETWEEN 1 AND 1024 AND group_key = lower(group_key)),
 role text NOT NULL CHECK (role IN ('reader','writer','admin')),
 PRIMARY KEY (tenant, group_key)
);
CREATE TABLE cratectl.oidc_providers (
 tenant text NOT NULL PRIMARY KEY,
 config jsonb NOT NULL CHECK (octet_length(config::text) <= 65536),
 enabled boolean NOT NULL,
 max_session_seconds integer NOT NULL CHECK (max_session_seconds BETWEEN 300 AND 43200),
 allowed_roles text[] NOT NULL CHECK (allowed_roles <@ ARRAY['reader','writer','admin']::text[]),
 revision bigint NOT NULL CHECK (revision > 0)
);
-- OIDC sign-in (ADR 0139): the runtime verified the ID token; this
-- function only mints a credential within the provider's roles and session
-- lifetime.
CREATE FUNCTION cratectl.oidc_session_issue(issue_tenant text, new_actor text, new_role text, token_hash text, new_expires timestamptz, new_description text)
 RETURNS TABLE(id text, expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE p record;
BEGIN
 IF issue_tenant IS DISTINCT FROM current_setting('cratectl.tenant',true) THEN
  RAISE EXCEPTION 'sign-in tenant mismatch' USING ERRCODE='42501';
 END IF;
 SELECT o.max_session_seconds,o.allowed_roles INTO p FROM cratectl.oidc_providers o WHERE o.tenant=issue_tenant AND o.enabled;
 IF NOT FOUND OR NOT new_role = ANY(p.allowed_roles) THEN
  RAISE EXCEPTION 'no enabled identity provider grants that role' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_actor !~ '^[a-z][a-z0-9-]{0,62}$' OR new_expires<=clock_timestamp()
  OR new_expires>clock_timestamp()+make_interval(secs=>p.max_session_seconds) OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid sign-in request' USING ERRCODE='22023';
 END IF;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,issue_tenant,new_actor,new_role,new_expires,'oidc',new_description) RETURNING k.id,k.expires_at;
END $$;
-- The schema fingerprint (ADR 0148) is each covered catalog's and the
-- ledger's row count and sum of row versions: any insert, update or delete
-- changes it, so a runtime transaction repeats the full check whenever
-- anything it covers has changed. PL/pgSQL keeps the query's plan for the
-- session instead of planning it on every call.
CREATE FUNCTION cratectl.schema_fingerprint() RETURNS text
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$BEGIN RETURN (SELECT concat_ws('|',
 (SELECT count(*)::text||':'||COALESCE(sum(c.xmin::text::bigint),0)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(p.xmin::text::bigint),0)::text FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(f.xmin::text::bigint),0)::text FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(t.xmin::text::bigint),0)::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(n.xmin::text::bigint),0)::text FROM pg_namespace n WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(m.xmin::text::bigint),0)::text FROM cratectl_private.schema_migrations m),
 (SELECT r.rolsuper::text||r.rolbypassrls::text||r.rolinherit::text||r.rolcreaterole::text FROM pg_roles r WHERE r.rolname=session_user),
 (SELECT count(*)::text||':'||COALESCE(sum(a.xmin::text::bigint),0)::text FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.member WHERE r.rolname=session_user))); END$$;
CREATE TABLE cratectl_private.sign_in_challenges (
 tenant text NOT NULL,
 challenge text NOT NULL CHECK (challenge ~ '^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY (tenant, challenge)
);
-- Sign-in ceremonies (ADR 0146) spend each challenge once across every node.
CREATE FUNCTION cratectl.spend_sign_in_challenge(spend_tenant text, challenge_hash text, until timestamptz)
 RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF spend_tenant IS DISTINCT FROM current_setting('cratectl.tenant',true) THEN
  RAISE EXCEPTION 'sign-in tenant mismatch' USING ERRCODE='42501';
 END IF;
 IF challenge_hash !~ '^[a-f0-9]{64}$' OR until <= clock_timestamp() OR until > clock_timestamp()+interval '15 minutes' THEN
  RAISE EXCEPTION 'invalid sign-in challenge' USING ERRCODE='22023';
 END IF;
 DELETE FROM cratectl_private.sign_in_challenges c WHERE c.tenant=spend_tenant AND c.expires_at < clock_timestamp();
 INSERT INTO cratectl_private.sign_in_challenges(tenant,challenge,expires_at) VALUES(spend_tenant,challenge_hash,until) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $$;
CREATE TABLE cratectl.saml_providers (
 tenant text NOT NULL PRIMARY KEY,
 config jsonb NOT NULL CHECK (octet_length(config::text) <= 65536),
 enabled boolean NOT NULL,
 max_session_seconds integer NOT NULL CHECK (max_session_seconds BETWEEN 300 AND 43200),
 allowed_roles text[] NOT NULL CHECK (allowed_roles <@ ARRAY['reader','writer','admin']::text[]),
 revision bigint NOT NULL CHECK (revision > 0)
);
-- SAML sign-in (ADR 0144): the runtime verified the signed assertion; this
-- function only mints a credential within the provider's roles and session
-- lifetime.
CREATE FUNCTION cratectl.saml_session_issue(issue_tenant text, new_actor text, new_role text, token_hash text, new_expires timestamptz, new_description text)
 RETURNS TABLE(id text, expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE p record;
BEGIN
 IF issue_tenant IS DISTINCT FROM current_setting('cratectl.tenant',true) THEN
  RAISE EXCEPTION 'sign-in tenant mismatch' USING ERRCODE='42501';
 END IF;
 SELECT o.max_session_seconds,o.allowed_roles INTO p FROM cratectl.saml_providers o WHERE o.tenant=issue_tenant AND o.enabled;
 IF NOT FOUND OR NOT new_role = ANY(p.allowed_roles) THEN
  RAISE EXCEPTION 'no enabled identity provider grants that role' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_actor !~ '^[a-z][a-z0-9-]{0,62}$' OR new_expires<=clock_timestamp()
  OR new_expires>clock_timestamp()+make_interval(secs=>p.max_session_seconds) OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid sign-in request' USING ERRCODE='22023';
 END IF;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,issue_tenant,new_actor,new_role,new_expires,'saml',new_description) RETURNING k.id,k.expires_at;
END $$;
CREATE TABLE cratectl.passkeys (
 tenant text NOT NULL,
 id text NOT NULL CHECK (id ~ '^[A-Za-z0-9_-]+$' AND length(id) BETWEEN 16 AND 1366),
 actor text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9-]{0,62}$'),
 role text NOT NULL CHECK (role IN ('reader','writer','admin')),
 label text NOT NULL CHECK (octet_length(label) <= 128),
 public_key bytea NOT NULL CHECK (octet_length(public_key) <= 2048),
 algorithm integer NOT NULL CHECK (algorithm IN (-7,-8,-257)),
 sign_count bigint NOT NULL CHECK (sign_count >= 0),
 max_session_seconds integer NOT NULL CHECK (max_session_seconds BETWEEN 300 AND 43200),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_used_at timestamptz,
 PRIMARY KEY (tenant, id)
);
-- Passkey sign-in (ADR 0143): the runtime verified the assertion; this
-- function refuses a regressed authenticator counter and mints a credential
-- with the passkey's role within its session lifetime.
CREATE FUNCTION cratectl.passkey_session_issue(issue_tenant text, credential text, new_count bigint, token_hash text, new_expires timestamptz, new_description text)
 RETURNS TABLE(actor text, role text, expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE p record;
BEGIN
 IF issue_tenant IS DISTINCT FROM current_setting('cratectl.tenant',true) THEN
  RAISE EXCEPTION 'sign-in tenant mismatch' USING ERRCODE='42501';
 END IF;
 SELECT k.actor,k.role,k.sign_count,k.max_session_seconds INTO p FROM cratectl.passkeys k WHERE k.tenant=issue_tenant AND k.id=credential FOR UPDATE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'unknown passkey' USING ERRCODE='42501';
 END IF;
 IF (new_count <> 0 OR p.sign_count <> 0) AND new_count <= p.sign_count THEN
  RAISE EXCEPTION 'the authenticator counter did not advance' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_expires<=clock_timestamp() OR new_expires>clock_timestamp()+make_interval(secs=>p.max_session_seconds) OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid sign-in request' USING ERRCODE='22023';
 END IF;
 UPDATE cratectl.passkeys k SET sign_count=new_count,last_used_at=clock_timestamp() WHERE k.tenant=issue_tenant AND k.id=credential;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,issue_tenant,p.actor,p.role,new_expires,'passkey',new_description) RETURNING k.actor,k.role,k.expires_at;
END $$;
CREATE FUNCTION cratectl.scim_revoke_actor(caller text, target_actor text, max_role text)
 RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE admin record; ranks text[] := ARRAY['none','reader','writer','admin']; n integer;
BEGIN
 -- SCIM deprovisioning: revoke the account's credentials above the role its
 -- groups still grant. The provisioning credential itself is never revoked.
 -- The caller is an administrator or a provisioning credential of the
 -- tenant in scope.
 SELECT k.tenant,k.actor INTO admin FROM cratectl_private.tokens k
  WHERE k.hash=caller AND k.role IN ('admin','provisioner') AND NOT k.revoked AND k.expires_at>clock_timestamp()
   AND k.tenant=current_setting('cratectl.tenant',true);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'SCIM provisioning requires an active admin or provisioning credential' USING ERRCODE='42501';
 END IF;
 IF target_actor !~ '^[a-z][a-z0-9-]{0,62}$' OR NOT max_role = ANY(ranks) THEN
  RAISE EXCEPTION 'invalid deprovisioning request' USING ERRCODE='22023';
 END IF;
 UPDATE cratectl_private.tokens t SET revoked=true,revoked_at=clock_timestamp(),revoked_by='scim:'||admin.actor
  WHERE t.tenant=admin.tenant AND t.actor=target_actor AND NOT t.revoked AND t.hash<>caller
   AND t.role IN ('reader','writer','admin') AND array_position(ranks,t.role) > array_position(ranks,max_role);
 GET DIAGNOSTICS n = ROW_COUNT;
 RETURN n;
END $$;
-- A purged lifecycle record keeps the artifact's row as its tombstone, and
-- its bytes no longer count as referenced (ADR 0156). Only retired content
-- is purged, and purged content is never restored.
ALTER TABLE cratectl.artifact_lifecycle ADD COLUMN purged_at timestamptz;
ALTER TABLE cratectl.artifact_lifecycle ADD CONSTRAINT artifact_lifecycle_purged_retired CHECK (purged_at IS NULL OR deleted);
-- An upstream's publication time of a proxied version, which a maturity
-- policy may measure from instead of the time cratectl stored it (ADR 0173).
ALTER TABLE cratectl.native_sources ADD COLUMN published_at timestamptz;
-- Where an index serves a version's provenance (PEP 740), outside the
-- source's identity (ADR 0175).
ALTER TABLE cratectl.native_sources ADD COLUMN provenance_url text CHECK (provenance_url IS NULL OR octet_length(provenance_url) BETWEEN 1 AND 2048);
ALTER TABLE cratectl.artifacts ADD COLUMN published_at timestamptz;
-- A provisioning credential reaches SCIM alone (ADR 0123): ordinary
-- authentication refuses it, and only authenticate_provisioner accepts it.
ALTER TABLE cratectl_private.tokens DROP CONSTRAINT token_roles_v2;
ALTER TABLE cratectl_private.tokens ADD CONSTRAINT token_roles_v3 CHECK (role IN ('admin','writer','reader','worker','provisioner'));
CREATE OR REPLACE FUNCTION cratectl.authenticate(token_hash text)
 RETURNS TABLE(tenant text, actor text, role text)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.tenant,t.actor,t.role FROM cratectl_private.tokens t
 WHERE t.hash=token_hash AND t.role NOT IN ('worker','provisioner') AND NOT t.revoked AND t.expires_at>clock_timestamp()
$$;
CREATE FUNCTION cratectl.authenticate_provisioner(token_hash text)
 RETURNS TABLE(tenant text, actor text)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.tenant,t.actor FROM cratectl_private.tokens t
 WHERE t.hash=token_hash AND t.role='provisioner' AND NOT t.revoked AND t.expires_at>clock_timestamp()
$$;
CREATE OR REPLACE FUNCTION cratectl.credential_issue(caller text, token_hash text, new_actor text, new_role text,
 new_expires timestamptz, new_description text)
 RETURNS TABLE(id text, created_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE admin record;
BEGIN
 SELECT * INTO admin FROM cratectl_private.credential_admin(caller);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'credential administration requires an active admin credential' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_actor !~ '^[a-z][a-z0-9-]{0,62}$' OR new_role NOT IN ('reader','writer','admin','provisioner')
  OR new_expires<=clock_timestamp() OR new_expires>clock_timestamp()+interval '400 days' OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
 END IF;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,admin.tenant,new_actor,new_role,new_expires,admin.actor,new_description) RETURNING k.id,k.created_at;
END $$;

-- The metrics endpoint's projection backlog across tenants: only a count of
-- pending event projection jobs and the oldest one's age leave the function,
-- read through the partial index of pending jobs.
CREATE FUNCTION cratectl.projection_backlog() RETURNS TABLE(pending bigint, lag_seconds double precision)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT count(*), COALESCE(GREATEST(extract(epoch FROM clock_timestamp()-min(j.available_at))::double precision,0),0)
 FROM cratectl.jobs j WHERE j.queue='events' AND j.state IN ('pending','retry','running','cancel_requested')
$$;
-- The metrics endpoint's operational health across tenants (ADR 0196): counts
-- and ages of replicas, replication conflicts, intelligence feeds (each by its
-- current, highest-version snapshot), content awaiting assessment and waiting
-- jobs per queue; no tenant, repository or path leaves the function.
-- Unassessed scans and waiting jobs are read through their partial indexes.
CREATE FUNCTION cratectl.operations_health() RETURNS TABLE(replicas bigint, replicas_failing bigint, replicas_without_pass bigint,
 replication_lag_seconds double precision, replication_conflicts bigint, feeds bigint, feeds_stale bigint, feed_age_seconds double precision,
 scans_unassessed bigint, queues jsonb)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT
  (SELECT count(*) FROM cratectl.repositories r WHERE r.settings ? 'replication'),
  (SELECT count(*) FROM cratectl.replication_state s WHERE s.last_error <> ''),
  (SELECT count(*) FROM cratectl.repositories r WHERE r.settings ? 'replication' AND NOT EXISTS
   (SELECT 1 FROM cratectl.replication_state s WHERE s.tenant=r.tenant AND s.repository=r.name AND s.last_complete_at IS NOT NULL)),
  (SELECT COALESCE(GREATEST(extract(epoch FROM clock_timestamp()-min(s.last_complete_at))::double precision,0),0)
   FROM cratectl.replication_state s JOIN cratectl.repositories r ON r.tenant=s.tenant AND r.name=s.repository WHERE r.settings ? 'replication'),
  (SELECT count(*) FROM cratectl.replication_conflicts c WHERE c.resolution <> 'keep'),
  (SELECT count(*) FROM cratectl.intelligence_feeds),
  (SELECT count(*) FROM cratectl.intelligence_feeds f LEFT JOIN LATERAL (SELECT n.published_at FROM cratectl.intelligence_snapshots n
   WHERE n.tenant=f.tenant AND n.feed=f.name ORDER BY n.version DESC LIMIT 1) c ON true
   WHERE c.published_at IS NULL OR c.published_at < clock_timestamp()-make_interval(secs => f.max_age_seconds)),
  (SELECT COALESCE(GREATEST(max(extract(epoch FROM clock_timestamp()-c.published_at))::double precision,0),0) FROM cratectl.intelligence_feeds f
   JOIN LATERAL (SELECT n.published_at FROM cratectl.intelligence_snapshots n WHERE n.tenant=f.tenant AND n.feed=f.name ORDER BY n.version DESC LIMIT 1) c ON true),
  (SELECT count(*) FROM cratectl.artifact_scans WHERE decision='unassessed'),
  (SELECT COALESCE(jsonb_object_agg(q.queue, q.waiting),'{}'::jsonb) FROM (SELECT j.queue, count(*) AS waiting FROM cratectl.jobs j
   WHERE j.state IN ('pending','retry') GROUP BY j.queue) q)
$$;
-- Release evidence (ADR 0167) selects a release's journal events, and the
-- assessment events of its artifacts, through these partial expression
-- indexes rather than by reading the whole journal.
CREATE INDEX events_release_selection ON cratectl.events(tenant, ((payload::jsonb->'data')->>'name'), ((payload::jsonb->'data')->>'version'))
 WHERE (payload::jsonb->>'kind') IN ('release.created','release.decided','release.promoted','release.promotion.denied','release.promotion.failed','release.rolled_back');
CREATE INDEX events_assessment_selection ON cratectl.events(tenant, ((payload::jsonb->'data')->>'repository'), ((payload::jsonb->'data')->>'path'))
 WHERE (payload::jsonb->>'kind') IN ('artifact.scanned','artifact.sbom.attached','artifact.vex.attached');
`

var replicationTables = schemaTablesV22[len(schemaTablesV20):]

func replicationGrants() string {
	var b strings.Builder
	for _, table := range replicationTables {
		q := pgx.Identifier{"cratectl", table}.Sanitize()
		b.WriteString(`ALTER TABLE ` + q + ` ENABLE ROW LEVEL SECURITY; ALTER TABLE ` + q + ` FORCE ROW LEVEL SECURITY; CREATE POLICY tenant_scope ON ` + q + ` USING (tenant=current_setting('cratectl.tenant',true)) WITH CHECK (tenant=current_setting('cratectl.tenant',true)); GRANT SELECT,INSERT,UPDATE ON ` + q + ` TO cratectl_app;`)
	}
	// A resolved conflict and a released Git LFS lock are removed, label,
	// property and owner sets are replaced whole, and an exchanged credential's
	// workload identity is removed a day after the credential expires; no
	// other replication row is deleted.
	b.WriteString(`GRANT DELETE ON cratectl.git_lfs_locks,cratectl.replication_conflicts,cratectl.repository_labels,cratectl.artifact_properties,cratectl.repository_owners,cratectl.repository_path_grants,cratectl.repository_templates,cratectl.vulnerability_waivers,cratectl.scim_resources,cratectl.scim_role_mappings,cratectl.passkeys,cratectl.notification_endpoints,cratectl.workload_credentials,cratectl.repository_owner_teams TO cratectl_app;`)
	b.WriteString(`REVOKE ALL ON FUNCTION cratectl.cas_release_fence() FROM PUBLIC; GRANT EXECUTE ON FUNCTION cratectl.cas_release_fence() TO cratectl_app;`)
	for _, f := range []string{exchangeFunction, scimRevokeFunction, oidcIssueFunction, passkeyIssueFunction, samlIssueFunction, challengeFunction, fingerprintFunction, provisionerFunction,
		projectionBacklogFunction, operationsHealthFunction} {
		b.WriteString(`REVOKE ALL ON FUNCTION ` + f + ` FROM PUBLIC; GRANT EXECUTE ON FUNCTION ` + f + ` TO cratectl_app;`)
	}
	return b.String()
}

const exchangeFunction = "cratectl.credential_exchange(text,text,text,timestamp with time zone,text)"

const scimRevokeFunction = "cratectl.scim_revoke_actor(text,text,text)"

const oidcIssueFunction = "cratectl.oidc_session_issue(text,text,text,text,timestamp with time zone,text)"

const passkeyIssueFunction = "cratectl.passkey_session_issue(text,text,bigint,text,timestamp with time zone,text)"

const samlIssueFunction = "cratectl.saml_session_issue(text,text,text,text,timestamp with time zone,text)"

const challengeFunction = "cratectl.spend_sign_in_challenge(text,text,timestamp with time zone)"

const fingerprintFunction = "cratectl.schema_fingerprint()"

const provisionerFunction = "cratectl.authenticate_provisioner(text)"

const projectionBacklogFunction = "cratectl.projection_backlog()"

const operationsHealthFunction = "cratectl.operations_health()"

// schemaFingerprintQuery is the query schema_fingerprint returns.
const schemaFingerprintQuery = `SELECT concat_ws('|',
 (SELECT count(*)::text||':'||COALESCE(sum(c.xmin::text::bigint),0)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(p.xmin::text::bigint),0)::text FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(f.xmin::text::bigint),0)::text FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(t.xmin::text::bigint),0)::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(n.xmin::text::bigint),0)::text FROM pg_namespace n WHERE n.nspname IN ('cratectl','cratectl_private')),
 (SELECT count(*)::text||':'||COALESCE(sum(m.xmin::text::bigint),0)::text FROM cratectl_private.schema_migrations m),
 (SELECT r.rolsuper::text||r.rolbypassrls::text||r.rolinherit::text||r.rolcreaterole::text FROM pg_roles r WHERE r.rolname=session_user),
 (SELECT count(*)::text||':'||COALESCE(sum(a.xmin::text::bigint),0)::text FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.member WHERE r.rolname=session_user))`

// SchemaFingerprintBody is schema_fingerprint's exact PL/pgSQL body, which
// every full schema check and every transaction's gate verifies.
const SchemaFingerprintBody = "BEGIN RETURN (" + schemaFingerprintQuery + "); END"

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
 EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid='cratectl.release_closure_objects'::regclass AND g.tgname='cas_reference_fence' AND g.tgenabled='O' AND NOT g.tgisinternal) AND
 NOT has_table_privilege('cratectl_app','cratectl.release_closure_objects','DELETE') AND
 NOT has_table_privilege('cratectl_app','cratectl.replication_state','DELETE') AND
 NOT has_table_privilege('cratectl_app','cratectl.replication_entries','DELETE') AND
 has_function_privilege('cratectl_app','` + exchangeFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + exchangeFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + scimRevokeFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + scimRevokeFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + oidcIssueFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + oidcIssueFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + passkeyIssueFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + passkeyIssueFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + samlIssueFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + samlIssueFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + challengeFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + challengeFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + fingerprintFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + fingerprintFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + provisionerFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + provisionerFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + projectionBacklogFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + projectionBacklogFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 has_function_privilege('cratectl_app','` + operationsHealthFunction + `','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='` + operationsHealthFunction + `'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']) AND
 ` + strings.Join(checks, " AND\n ")
}
