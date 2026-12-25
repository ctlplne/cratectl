// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

//go:embed jobs.sql
var jobSchema string

//go:embed sweeps.sql
var sweepSchema string

//go:embed inventory.sql
var inventorySchema string

//go:embed bootstrap.sql
var bootstrapSchema string

//go:embed lifecycle.sql
var lifecycleSchema string

//go:embed source_configuration.sql
var sourceConfigurationSchema string

//go:embed integrity_schedules.sql
var integrityScheduleSchema string

//go:embed retention.sql
var retentionSchema string

//go:embed retention_schedules.sql
var retentionScheduleSchema string

//go:embed hold_management.sql
var holdManagementSchema string

//go:embed hold_cases.sql
var holdCasesSchema string

//go:embed hold_matters.sql
var holdMattersSchema string

//go:embed go_checksum.sql
var goChecksumSchema string

//go:embed go_checksum_failures.sql
var goChecksumFailureSchema string

//go:embed go_checksum_legacy.sql
var goChecksumLegacySchema string

//go:embed go_exports.sql
var goExportSchema string

//go:embed go_export_expiry.sql
var goExportExpirySchema string

//go:embed go_export_sets.sql
var goExportSetSchema string

//go:embed go_requirement_exports.sql
var goRequirementExportSchema string

var Name = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var ErrConflict = errors.New("conflict")
var ErrDenied = errors.New("policy denied")

// withheld is an ErrDenied that policy caused, not the caller's permissions.
type withheld string

func (w withheld) Error() string        { return "policy denied: " + string(w) }
func (w withheld) Is(target error) bool { return target == ErrDenied }

// ErrContentDenied refuses content whose decision is denied, and
// ErrReviewRequired content not yet allowed where review is required. Both
// are ErrDenied.
var (
	ErrContentDenied  error = withheld("denied")
	ErrReviewRequired error = withheld("review_required")
)

// WithheldReason names why policy withheld content, or is empty when err is
// another refusal.
func WithheldReason(err error) string {
	var w withheld
	if errors.As(err, &w) {
		return string(w)
	}
	return ""
}

var ErrNotFound = errors.New("not found")
var ErrUnauthenticated = errors.New("credential expired or revoked")

type Identity struct {
	Tenant, Actor, Role string
	CredentialHash      string
	// Path is the artifact path a path-addressed request (generic and Maven
	// /r/) names, or the one package an npm request names. Only such requests can use path-selector grants; every
	// other protocol, listing and search leaves it empty and so denies an
	// actor whose access to a restricted repository is only path-selected.
	Path string
}

func (i Identity) CanWrite() bool { return i.Role == "writer" || i.Role == "admin" }

type Store struct {
	Pool *pgxpool.Pool
	// validSchema is the schema fingerprint key of the last full schema
	// check that passed (ADR 0148).
	validSchema atomic.Value
}

func Open(ctx context.Context, dsn string) (*Store, error) {
	p, e := openPool(ctx, dsn)
	if e != nil {
		return nil, errors.New("invalid runtime database configuration")
	}
	var unsafe bool
	e = p.QueryRow(ctx, unsafeRuntimeSQL).Scan(&unsafe)
	if e != nil || unsafe {
		p.Close()
		return nil, errors.New("runtime requires nonowner role without superuser or BYPASSRLS")
	}
	store := &Store{Pool: p}
	if e = store.Ready(ctx); e != nil {
		p.Close()
		return nil, e
	}
	return store, nil
}

var schemaTablesV1 = []string{"tenants", "repositories", "artifacts", "events", "mutations", "jobs", "uploads", "tags", "repository_grants", "retrievals", "content_decisions", "npm_tags", "npm_sources", "native_sources", "python_yanks", "queue_policies", "event_projections", "integrity_observations", "upload_parts", "sweep_items", "inventory_entries", "inventory_observations", "bootstrap_receipts"}

var schemaTablesV3 = append(append([]string(nil), schemaTablesV1...), "artifact_lifecycle", "repository_lifecycle")
var schemaTablesV4 = append(append([]string(nil), schemaTablesV3...), "repository_configurations")
var schemaTablesV6 = append(append([]string(nil), schemaTablesV4...), "integrity_schedules", "integrity_schedule_revisions", "integrity_schedule_runs")
var schemaTablesV7 = append(append([]string(nil), schemaTablesV6...), "retention_policies", "retention_revisions", "retention_runs", "retention_items", "retention_observations")
var schemaTablesV8 = append(append([]string(nil), schemaTablesV7...), "retention_schedules", "retention_schedule_revisions", "retention_schedule_runs")
var schemaTablesV10 = append(append([]string(nil), schemaTablesV8...), "artifact_hold_cases")
var schemaTablesV11 = append(append([]string(nil), schemaTablesV10...), "hold_matters", "hold_matter_members", "hold_matter_operations", "hold_matter_targets", "hold_matter_outcomes")
var schemaTablesV12 = append(append([]string(nil), schemaTablesV11...), "go_checksum_checkpoint_revisions", "go_checksum_checkpoints", "go_module_checksum_receipts")
var schemaTablesV13 = append(append([]string(nil), schemaTablesV12...), "go_checksum_failures", "go_checksum_forks")
var schemaTablesV14 = append(append([]string(nil), schemaTablesV13...), "go_checksum_legacy_incidents", "go_checksum_legacy_reviews")
var schemaTablesV15 = append(append([]string(nil), schemaTablesV14...), "artifact_exports", "artifact_export_items")

var schemaTablesV17 = append(append([]string(nil), schemaTablesV15...), "artifact_export_sets", "artifact_export_set_roots", "artifact_export_set_items")

var schemaTablesV18 = append(append([]string(nil), schemaTablesV17...), "artifact_export_set_requirements", "artifact_export_set_requirement_sources")

var schemaTablesV19 = append(append([]string(nil), schemaTablesV18...), "cargo_owner_actors", "cargo_crate_owners")

// schemaTablesV22 adds repository replication state (ADR 0109) and repository
// labels and artifact properties.
var schemaTablesV22 = append(append([]string(nil), schemaTablesV20...), "replication_state", "replication_entries", "replication_conflicts", "repository_labels", "artifact_properties", "repository_owners", "repository_path_grants", "repository_templates", "release_stages", "releases", "release_approvals", "release_promotions", "release_stage_current", "builds", "build_artifacts", "workload_trust_policies", "artifact_sboms", "intelligence_feeds", "intelligence_snapshots", "artifact_scans", "vulnerability_waivers", "artifact_vex", "ldap_directories", "emergency_access", "notification_endpoints", "git_lfs_locks", "release_bundle_signatures", "release_distributions", "scim_resources", "scim_role_mappings", "oidc_providers", "passkeys", "saml_providers", "purge_schedules", "workload_credentials", "repository_owner_teams", "cas_reclaim_schedules", "release_closure_objects", "tier_schedules")

// schemaTablesV23 adds download records (ADR 0240).
var schemaTablesV23 = append(append([]string(nil), schemaTablesV22...), "download_records", "artifact_downloads", "download_recording")

// legacySchemaSQL is migration 1. Freeze it and the five embedded SQL files;
// subsequent schema changes belong in new checksummed steps.
func legacySchemaSQL() string {
	parts := []string{schema, jobSchema, sweepSchema, inventorySchema, bootstrapSchema,
		`DO $$ BEGIN IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='cratectl_app') THEN CREATE ROLE cratectl_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT; END IF; END $$; GRANT USAGE ON SCHEMA cratectl TO cratectl_app; GRANT EXECUTE ON FUNCTION cratectl.authenticate(text),cratectl.authenticate_worker(text) TO cratectl_app;`}
	for _, table := range schemaTablesV1 {
		q := pgx.Identifier{"cratectl", table}.Sanitize()
		parts = append(parts, `ALTER TABLE `+q+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+q+` FORCE ROW LEVEL SECURITY; DROP POLICY IF EXISTS tenant_scope ON `+q+`; CREATE POLICY tenant_scope ON `+q+` USING (tenant=current_setting('cratectl.tenant',true)) WITH CHECK (tenant=current_setting('cratectl.tenant',true)); GRANT SELECT,INSERT ON `+q+` TO cratectl_app;`)
	}
	parts = append(parts, `GRANT UPDATE ON cratectl.artifacts,cratectl.repositories,cratectl.jobs,cratectl.uploads,cratectl.tags,cratectl.repository_grants,cratectl.retrievals,cratectl.content_decisions,cratectl.npm_tags,cratectl.python_yanks,cratectl.queue_policies TO cratectl_app;`)
	return strings.Join(parts, "\n")
}
func Provision(ctx context.Context, dsn, tenant, actor, role, token string, expires time.Time) error {
	if !Name.MatchString(tenant) || !Name.MatchString(actor) || (role != "admin" && role != "writer" && role != "reader" && role != "worker" && role != "provisioner") {
		return errors.New("invalid tenant, actor or credential role")
	}
	c, e := pgx.Connect(ctx, dsn)
	if e != nil {
		return errors.New("database owner connection failed; check private configuration and database health")
	}
	defer c.Close(ctx)
	tx, release, e := ownerSchemaTx(ctx, c, true)
	if e != nil {
		return e
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO cratectl.tenants(tenant) VALUES($1) ON CONFLICT DO NOTHING`, tenant)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO cratectl_private.tokens(hash,tenant,actor,role,expires_at) VALUES($1,$2,$3,$4,$5)`, crypt.Digest([]byte(token)), tenant, actor, role, expires)
	if e != nil {
		return e
	}
	if e = appendEventIntent(ctx, tx, Identity{Tenant: tenant, Actor: "bootstrap", Role: "admin"}, "identity.provisioned", map[string]any{"actor": actor, "role": role, "expires_at": expires.UTC()}, false); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Authenticate(ctx context.Context, token string) (Identity, error) {
	var i Identity
	if len(token) < 32 || len(token) > 256 {
		return i, ErrNotFound
	}
	i.CredentialHash = crypt.Digest([]byte(token))
	tx, release, e := s.schemaTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return i, e
	}
	defer release()
	defer tx.Rollback(ctx)
	e = tx.QueryRow(ctx, `SELECT tenant,actor,role FROM cratectl.authenticate($1)`, i.CredentialHash).Scan(&i.Tenant, &i.Actor, &i.Role)
	if e == nil {
		e = tx.Commit(ctx)
	}
	return i, e
}

// AuthenticateProvisioner accepts a provisioning credential, which reaches
// SCIM alone (ADR 0123); Authenticate refuses it.
func (s *Store) AuthenticateProvisioner(ctx context.Context, token string) (Identity, error) {
	var i Identity
	if len(token) < 32 || len(token) > 256 {
		return i, ErrNotFound
	}
	i.CredentialHash = crypt.Digest([]byte(token))
	tx, release, e := s.schemaTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return i, e
	}
	defer release()
	defer tx.Rollback(ctx)
	e = tx.QueryRow(ctx, `SELECT tenant,actor FROM cratectl.authenticate_provisioner($1)`, i.CredentialHash).Scan(&i.Tenant, &i.Actor)
	if e == nil {
		i.Role = "provisioner"
		e = tx.Commit(ctx)
	}
	return i, e
}
func (s *Store) Tx(ctx context.Context, i Identity, write bool, fn func(pgx.Tx) error) error {
	options := pgx.TxOptions{}
	if !write {
		options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	}
	tx, release, e := s.schemaTx(ctx, options)
	if e != nil {
		return e
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true),set_config('lock_timeout','5s',true),set_config('statement_timeout','30s',true)`, i.Tenant); e != nil {
		return e
	}
	if write {
		if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, i.Tenant); e != nil {
			return e
		}
	}
	if e = checkIdentity(ctx, tx, i); e != nil {
		return e
	}

	if e = fn(tx); e != nil {
		return e
	}
	if write {
		if e = checkIdentity(ctx, tx, i); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

// Recheck after bulk metadata work as well as after waiting for the tenant lock.
func checkIdentity(ctx context.Context, tx pgx.Tx, i Identity) error {
	if i.CredentialHash != "" {
		var tenant, actor, role string
		var e error
		if i.Role == "provisioner" {
			// A provisioning credential is checked only by its own function.
			role = "provisioner"
			e = tx.QueryRow(ctx, `SELECT tenant,actor FROM cratectl.authenticate_provisioner($1)`, i.CredentialHash).Scan(&tenant, &actor)
		} else {
			e = tx.QueryRow(ctx, `SELECT tenant,actor,role FROM cratectl.authenticate($1)`, i.CredentialHash).Scan(&tenant, &actor, &role)
		}
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		if e != nil {
			return e
		}
		if tenant != i.Tenant || actor != i.Actor || role != i.Role {
			return ErrUnauthenticated
		}
	}
	return nil
}

// nextEventSequence is a mutation fence under Tx's tenant write lock. The
// enclosing mutation must append its event in this same transaction.
func nextEventSequence(ctx context.Context, tx pgx.Tx, i Identity) (int64, error) {
	var sequence int64
	e := tx.QueryRow(ctx, `SELECT COALESCE(max(sequence),0)+1 FROM cratectl.events WHERE tenant=$1`, i.Tenant).Scan(&sequence)
	return sequence, e
}

func appendEvent(ctx context.Context, tx pgx.Tx, i Identity, kind string, data any) error {
	return appendEventIntent(ctx, tx, i, kind, data, true)
}

// appendEventIntent records a change in the journal, and in the same
// transaction what it causes: messages to the tenant's webhooks and, with
// enqueue, its entry in the index of activity.
func appendEventIntent(ctx context.Context, tx pgx.Tx, i Identity, kind string, data any, enqueue bool) error {
	if e := unchangedInTx(ctx, tx, kind, data); e != nil {
		return e
	}
	sequence, recorded, e := appendRecord(ctx, tx, i, kind, data)
	if e != nil {
		return e
	}
	if e = enqueueNotifications(ctx, tx, i, kind, sequence, recorded, data); e != nil || !enqueue {
		return e
	}
	return enqueueEvent(ctx, tx, i, sequence, kind)
}

// appendRecord adds one record to the tenant's journal, chained to the last.
func appendRecord(ctx context.Context, tx pgx.Tx, i Identity, kind string, data any) (int64, time.Time, error) {
	var sequence int64
	var previous string
	recorded := time.Now().UTC()
	e := tx.QueryRow(ctx, `SELECT sequence,hash FROM cratectl.events WHERE tenant=$1 ORDER BY sequence DESC LIMIT 1`, i.Tenant).Scan(&sequence, &previous)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return 0, recorded, e
	}
	sequence++
	payload, e := json.Marshal(map[string]any{"tenant": i.Tenant, "actor": i.Actor, "kind": kind, "data": data, "time": recorded.Format(time.RFC3339Nano), "sequence": sequence})
	if e != nil {
		return 0, recorded, e
	}
	if len(payload) > crypt.MaxJournalPayload {
		return 0, recorded, ErrJournalRecord
	}
	hash := crypt.Digest(append([]byte(previous+"\n"), payload...))
	_, e = tx.Exec(ctx, `INSERT INTO cratectl.events(tenant,sequence,payload,previous_hash,hash) VALUES($1,$2,$3,$4,$5)`, i.Tenant, sequence, string(payload), previous, hash)
	return sequence, recorded, e
}

type Result struct {
	Body   []byte
	Status int
	Replay bool
}

// ReplayMutation permits a recorded response to survive storage/configuration
// changes without re-running admission I/O. Authorization and fingerprint still
// apply; concurrent first admissions remain serialized by mutateIntent.
func (s *Store) ReplayMutation(ctx context.Context, i Identity, key, fingerprint string) (Result, bool, error) {
	return s.replayMutationChecked(ctx, i, key, fingerprint, nil)
}
func (s *Store) replayMutationChecked(ctx context.Context, i Identity, key, fingerprint string, authorize func(pgx.Tx) error) (Result, bool, error) {
	var result Result
	found := false
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if authorize != nil {
			if e := authorize(tx); e != nil {
				return e
			}
		}
		var expected string
		e := tx.QueryRow(ctx, `SELECT fingerprint,response,status FROM cratectl.mutations WHERE actor=$1 AND key=$2`, i.Actor, key).Scan(&expected, &result.Body, &result.Status)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if expected != fingerprint {
			return ErrKeyReused
		}
		found = true
		result.Replay = true
		return nil
	})
	return result, found, e
}

// Mutate commits the effect, response, event and outbox together.
func (s *Store) Mutate(ctx context.Context, i Identity, key, fingerprint, kind string, fn func(pgx.Tx) (any, int, error)) (Result, error) {
	return s.mutateIntent(ctx, i, key, fingerprint, kind, true, fn)
}
func (s *Store) mutateIntent(ctx context.Context, i Identity, key, fingerprint, kind string, enqueue bool, fn func(pgx.Tx) (any, int, error)) (Result, error) {
	return s.mutateIntentChecked(ctx, i, key, fingerprint, kind, enqueue, nil, fn)
}
func (s *Store) mutateIntentChecked(ctx context.Context, i Identity, key, fingerprint, kind string, enqueue bool, authorize func(pgx.Tx) error, fn func(pgx.Tx) (any, int, error)) (Result, error) {
	change := changeOf(ctx)
	if key != "" {
		change = nil // the operation reads its own key
	}
	if change != nil {
		var e error
		if key, fingerprint, e = change.begin(); e != nil {
			return Result{}, e
		}
	}
	var res Result
	e := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if authorize != nil {
			if e := authorize(tx); e != nil {
				return e
			}
		}
		if key != "" {
			var fp string
			e := tx.QueryRow(ctx, `SELECT fingerprint,response,status FROM cratectl.mutations WHERE actor=$1 AND key=$2`, i.Actor, key).Scan(&fp, &res.Body, &res.Status)
			if e == nil {
				if fp != fingerprint {
					return ErrKeyReused
				}
				res.Replay = true
				return nil
			}
			if !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
		}
		data, status, e := fn(tx)
		if e != nil {
			return e
		}
		answer := data
		if a, ok := data.(answered); ok {
			data, answer = a.event, a.answer
		}
		if res, e = newResult(status, answer); e != nil {
			return e
		}
		if e = appendEventIntent(ctx, tx, i, kind, data, enqueue); e != nil {
			return e
		}
		if key != "" {
			e = insertMutation(ctx, tx, i, key, fingerprint, res)
		}
		return e
	})
	if e == nil && change != nil {
		change.finish(res)
	}
	return res, e
}

func newResult(status int, answer any) (Result, error) {
	body, e := json.Marshal(answer)
	return Result{Body: body, Status: status}, e
}

func insertMutation(ctx context.Context, tx pgx.Tx, i Identity, key, fingerprint string, res Result) error {
	_, e := tx.Exec(ctx, `INSERT INTO cratectl.mutations(tenant,actor,key,fingerprint,response,status) VALUES($1,$2,$3,$4,$5,$6)`, i.Tenant, i.Actor, key, fingerprint, res.Body, res.Status)
	return e
}

type Artifact struct {
	SourceRevision  int64           `json:"source_revision"`
	Lifecycle       *ArtifactState  `json:"lifecycle,omitempty"`
	MetadataOmitted bool            `json:"metadata_omitted,omitempty"`
	Deleted         bool            `json:"deleted,omitempty"`
	Repository      string          `json:"repository"`
	Path            string          `json:"path"`
	Digest          string          `json:"digest"`
	Size            int64           `json:"size"`
	MediaType       string          `json:"media_type"`
	Metadata        json.RawMessage `json:"metadata"`
	Decision        string          `json:"decision"`
	Created         time.Time       `json:"created_at"`
}

func scanArtifact(row pgx.Row, a *Artifact) error {
	return row.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata, &a.Decision, &a.Created, &a.SourceRevision)
}

// Native metadata retains tombstones as blocked coordinates, so group merging
// cannot replace a retired first-source package with a lower-priority copy.
const nativeLifecycleJoin = ` LEFT JOIN cratectl.artifact_lifecycle nl ON (nl.tenant,nl.repository,nl.path)=(a.tenant,a.repository,a.path) `

func scanNativeArtifact(row pgx.Row, a *Artifact) error {
	return row.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata, &a.Decision, &a.Created, &a.SourceRevision, &a.Deleted)
}

// Artifacts returns metadata only for currently servable objects unless an admin
// explicitly requests an inventory. This is shared by protocol metadata paths.
// Artifacts returns the first bounded page for internal intake probes. Management
// traversal uses ArtifactPage and its continuation window.
func (s *Store) Artifacts(ctx context.Context, i Identity, repo, prefix string, inventory bool) ([]Artifact, error) {
	items, _, e := s.ArtifactPage(ctx, i, repo, prefix, ListRequest{Limit: 1000}, inventory)
	return items, e
}
func InsertArtifacts(ctx context.Context, tx pgx.Tx, i Identity, repo string, as []Artifact) error {
	r, e := repositoryInTx(ctx, tx, i, repo, "write")
	if e != nil {
		return e
	}
	if r.Mode != "hosted" {
		return ErrDenied
	}
	if r.Format == "oci" {
		for _, a := range as {
			if e = reopenPurgedLayer(ctx, tx, i, repo, a); e != nil {
				return e
			}
		}
	}
	if e = quotaInTx(ctx, tx, repo, as); e != nil {
		return e
	}
	for _, a := range as {
		if e = notDeletedInTx(ctx, tx, repo, a.Path); e != nil {
			return e
		}
		if a.Metadata == nil {
			a.Metadata = json.RawMessage(`{}`)
		}
		tag, e := tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, i.Tenant, repo, a.Path, a.Digest, a.Size, a.MediaType, a.Metadata)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			var digest string
			if e = tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, a.Path).Scan(&digest); e != nil {
				return e
			}
			if digest != a.Digest {
				return fmt.Errorf("%w: coordinate already contains different bytes", ErrConflict)
			}
		}
	}
	return enqueueIntegrity(ctx, tx, i, repo, as)
}
func (s *Store) Publish(ctx context.Context, i Identity, repo string, as []Artifact) error {
	return s.PublishWithProperties(ctx, i, repo, as, nil)
}

// PublishWithProperties publishes artifacts and, in the same transaction,
// replaces each one's properties, as matrix parameters on a deploy request
// ask. Without properties it is Publish.
func (s *Store) PublishWithProperties(ctx context.Context, i Identity, repo string, as []Artifact, properties map[string]string) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	if !validPairs(properties, MaxProperties, maxPropertyValue) {
		return ErrConflict
	}
	_, e := s.Mutate(ctx, i, "", "", "artifact.published", func(tx pgx.Tx) (any, int, error) {
		if e := InsertArtifacts(ctx, tx, i, repo, as); e != nil {
			return nil, 0, e
		}
		if len(properties) == 0 {
			return published(repo, as), 201, nil
		}
		for _, a := range as {
			if _, e := tx.Exec(ctx, `DELETE FROM cratectl.artifact_properties WHERE repository=$1 AND path=$2`, repo, a.Path); e != nil {
				return nil, 0, e
			}
			for key, value := range properties {
				if _, e := tx.Exec(ctx, `INSERT INTO cratectl.artifact_properties(tenant,repository,path,key,value) VALUES($1,$2,$3,$4,$5)`, i.Tenant, repo, a.Path, key, value); e != nil {
					return nil, 0, e
				}
			}
		}
		return map[string]any{"repository": repo, "artifacts": published(repo, as), "properties": properties}, 201, nil
	})
	return e
}

// published is what the journal records of new artifacts, with the repository
// that they were published to.
func published(repo string, as []Artifact) []Artifact {
	out := slices.Clone(as)
	for n := range out {
		out[n].Repository = repo
	}
	return out
}

type Event struct {
	Sequence     int64  `json:"sequence"`
	Payload      string `json:"payload"`
	PreviousHash string `json:"previous_hash"`
	Hash         string `json:"hash"`
}

func (s *Store) Events(ctx context.Context, i Identity, after int64) ([]Event, error) {
	page, err := s.JournalEvents(ctx, i, after, crypt.MaxJournalPageEvents)
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(page.Items))
	for _, v := range page.Items {
		out = append(out, Event{Sequence: v.Sequence, Payload: v.Payload, PreviousHash: v.PreviousHash, Hash: v.Hash})
	}
	return out, nil
}

// ReplaceMetadata changes a native mutable metadata reference. The old and new
// immutable object identities remain in the journal, and any manual decision
// on the old bytes is deliberately reset for the replacement bytes.
func (s *Store) ReplaceMetadata(ctx context.Context, i Identity, repo string, a Artifact) error {
	return s.replaceMetadata(ctx, i, repo, a, nil)
}

func (s *Store) replaceMetadata(ctx context.Context, i Identity, repo string, a Artifact, checksums map[string]string) error {
	return s.replaceNativeReference(ctx, i, repo, a, checksums, false)
}

func (s *Store) replaceNativeReference(ctx context.Context, i Identity, repo string, a Artifact, checksums map[string]string, snapshot bool) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	kind := "metadata.replaced"
	if snapshot {
		kind = "maven.snapshot.published"
	}
	_, e := s.Mutate(ctx, i, "", "", kind, func(tx pgx.Tx) (any, int, error) {
		r, e := repositoryInTx(ctx, tx, i, repo, "write")
		if e != nil {
			return nil, 0, e
		}
		if r.Mode != "hosted" {
			return nil, 0, ErrDenied
		}
		if snapshot {
			if r.Format != "maven" || !MavenNonuniqueSnapshotPath(a.Path) {
				return nil, 0, ErrConflict
			}
			if r.Settings.MavenSnapshotPolicy != MavenSnapshotRedeployNonunique {
				if e = InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); e != nil {
					return nil, 0, e
				}
				if e = insertMavenChecksumReceipts(ctx, tx, i, repo, a, checksums); e != nil {
					return nil, 0, e
				}
				return published(repo, []Artifact{a}), 201, nil
			}
		}
		if len(checksums) > 0 && (r.Format != "maven" || !snapshot && !strings.HasSuffix(a.Path, "/maven-metadata.xml")) {
			return nil, 0, ErrConflict
		}
		var old string
		e = tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, a.Path).Scan(&old)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return nil, 0, e
		}
		sequence, e := nextEventSequence(ctx, tx, i)
		if e != nil {
			return nil, 0, e
		}
		if e = quotaInTx(ctx, tx, repo, []Artifact{a}); e != nil {
			return nil, 0, e
		}
		replacement, e := prepareReferenceReplacement(ctx, tx, i, repo, a.Path, a.Digest, sequence)
		if e != nil {
			return nil, 0, e
		}
		_, e = tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant,repository,path) DO UPDATE SET digest=excluded.digest,size=excluded.size,media_type=excluded.media_type,decision=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.decision ELSE 'unassessed' END,created_at=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.created_at ELSE now() END`, i.Tenant, repo, a.Path, a.Digest, a.Size, a.MediaType)
		if e == nil {
			e = enqueueIntegrity(ctx, tx, i, repo, []Artifact{a})
		}
		if e == nil {
			e = insertMavenChecksumReceipts(ctx, tx, i, repo, a, checksums)
		}
		data := map[string]any{"repository": repo, "path": a.Path, "previous_digest": old, "digest": a.Digest, "size": a.Size}
		if replacement != nil {
			data["reference_replacement"] = replacement
		}
		return data, 201, e
	})
	return e
}

// Revoke is an explicit emergency owner operation; it never returns credential
// material or grants the provider an artifact-serving identity.
func Revoke(ctx context.Context, dsn, token string) error {
	c, e := pgx.Connect(ctx, dsn)
	if e != nil {
		return errors.New("database owner connection failed")
	}
	defer c.Close(ctx)
	tx, release, e := ownerSchemaTx(ctx, c, true)
	if e != nil {
		return e
	}
	defer release()
	defer tx.Rollback(ctx)
	var tenant, actor string
	e = tx.QueryRow(ctx, `SELECT tenant,actor FROM cratectl_private.tokens WHERE hash=$1`, crypt.Digest([]byte(token))).Scan(&tenant, &actor)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, tenant); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE cratectl_private.tokens SET revoked=true WHERE hash=$1`, crypt.Digest([]byte(token))); e != nil {
		return e
	}
	if e = appendEventIntent(ctx, tx, Identity{Tenant: tenant, Actor: "bootstrap", Role: "admin"}, "identity.revoked", map[string]string{"actor": actor}, false); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
