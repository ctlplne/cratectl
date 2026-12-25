// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctlplne.dev/cratectl/api"
	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/consoleui"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
	"github.com/jackc/pgx/v5"
)

type Adapter interface {
	Format() string
	Serve(http.ResponseWriter, *http.Request, store.Identity, store.Repository, string)
}
type adapter struct {
	name  string
	serve func(http.ResponseWriter, *http.Request, store.Identity, store.Repository, string)
}

func (a adapter) Format() string { return a.name }
func (a adapter) Serve(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	a.serve(w, r, i, repo, p)
}

type Server struct {
	// workloadKeys caches discovered workload issuer keys.
	workloadKeys workloadKeyCache
	// mavenSignatures remembers verified Maven artifact signatures.
	mavenSignatures mavenSignatureCache
	// rubyGemsFiltered remembers filtered RubyGems proxy indexes' digests.
	rubyGemsFiltered        rubyGemsVersionsCache
	DB                      *store.Store
	PaginationKey           *crypt.CursorKey
	ManagementMetadataBytes int
	Blobs                   *blob.Local
	// directoryOnce guards directoryState, the directory sign-in cache.
	// BundleBytesPerSecond limits each release bundle download; 0 is unlimited.
	// It is read per request, so it may change while downloads run.
	BundleBytesPerSecond atomic.Int64
	directoryOnce        sync.Once
	directoryState       *directoryState
	// OSVScanner is the pinned osv-scanner binary scans run, or empty.
	OSVScanner          string
	PublicURL           string
	UpstreamCredentials map[string]UpstreamCredential
	// SAMLEncryption is the operator's service-provider key for encrypted
	// SAML assertions; nil when none is configured (ADR 0144).
	SAMLEncryption          *crypt.SAMLEncryptionKey
	PrivateUpstreamNetworks []string
	TenantProxyLimit        int
	ProxyLease              time.Duration
	exports                 exportGate
	NativeVersionLimit      int
	// PuppetProxyPageSize is the number of releases a Puppet proxy asks an
	// upstream Forge for per page; zero means 100, the public Forge's most.
	PuppetProxyPageSize          int
	NativeTagLimit               int
	NativeMetadataBytes          int64
	NPMPublishBytes              int64
	NPMExpandedBytes             int64
	NPMFileLimit                 int
	NPMPackageJSONBytes          int64
	PythonUploadBytes            int64
	PythonExpandedBytes          int64
	PythonFileLimit              int
	PythonMetadataBytes          int64
	GoModuleUploadBytes          int64
	GoModuleExpandedBytes        int64
	GoModuleDirectoryBytes       int64
	GoModuleFileLimit            int
	NuGetUploadBytes             int64
	NuGetExpandedBytes           int64
	NuGetFileLimit               int
	OCIGraphBytes                int64
	OCIDeliveryRedirects         int
	OCIDeliveryLimits            upstream.RegistryDeliveryLimits
	OCICatalogPages              int
	OCIPageSize                  int
	OCIDescriptorURLs            int
	OCIDescriptorParents         int
	UploadLimit, UploadPartLimit int
	ExportSessionLimit           int
	UploadMetadataBytes          int64
	SweepTargetBudget            int
	InventoryLimits              store.InventoryLimits
	UploadLease, UploadTTL       time.Duration
	fillSlots, transfers         *tenantPool
	queued                       atomic.Int64 // requests that wait for a slot
	goTiles                      goTileCache
	goSources                    goSources
	downloads                    downloadLog
	entry                        chan struct{}
	transferSaturated            atomic.Uint64
	activity                     activity
	adapters                     map[string]Adapter
}

func New(db *store.Store, b *blob.Local, public string) *Server {
	s := &Server{DB: db, Blobs: b, PublicURL: strings.TrimRight(public, "/"), entry: make(chan struct{}, 16), transfers: newTenantPool(16), fillSlots: newTenantPool(4), TenantProxyLimit: 32, NativeVersionLimit: 10000, NativeTagLimit: 128, NativeMetadataBytes: 8 << 20, UpstreamCredentials: map[string]UpstreamCredential{}, adapters: map[string]Adapter{}}
	s.ManagementMetadataBytes = 8 << 20
	s.ExportSessionLimit = 1024
	s.NPMPublishBytes, s.NPMExpandedBytes, s.NPMFileLimit, s.NPMPackageJSONBytes = 24<<20, 64<<20, 10000, 1<<20
	s.PythonUploadBytes, s.PythonExpandedBytes, s.PythonFileLimit, s.PythonMetadataBytes = 64<<20, 256<<20, 10000, 1<<20
	s.GoModuleUploadBytes, s.GoModuleExpandedBytes, s.GoModuleDirectoryBytes, s.GoModuleFileLimit = 64<<20, 512<<20, 4<<20, 16384
	s.NuGetUploadBytes, s.NuGetExpandedBytes, s.NuGetFileLimit = 64<<20, 256<<20, 10000
	s.OCIGraphBytes = 4 << 30
	s.downloads.limit, s.downloads.days = 10000, 90
	s.OCIDeliveryRedirects = 5
	s.OCICatalogPages = 32
	s.OCIPageSize = 1000
	s.OCIDescriptorURLs = 32
	s.OCIDescriptorParents = 64
	s.ProxyLease = 150 * time.Second
	s.SweepTargetBudget = 100000
	s.InventoryLimits = store.InventoryLimits{MaxEntries: 1000000, DirectoryEntries: 1000000}
	s.UploadLimit, s.UploadPartLimit, s.UploadMetadataBytes, s.UploadLease, s.UploadTTL = 32, 4096, 1<<20, 30*time.Second, 30*time.Minute
	s.OCIDeliveryLimits = upstream.DefaultRegistryDeliveryLimits()
	for _, a := range []adapter{{"generic", s.raw}, {"maven", s.raw}, {"npm", s.npm}, {"pypi", s.pypi}, {"oci", s.oci}, {"nuget", s.nuget}, {"go", s.goModule}, {"cargo", s.cargo}, {"apt", s.apt}, {"composer", s.composer}, {"conda", s.conda}, {"cran", s.cran}, {"helm-http", s.helm}, {"swift", s.swift}, {"rubygems", s.rubyGems}, {"terraform", s.terraform}, {"git-lfs", s.gitLFS}, {"pub", s.pub}, {"luarocks", s.luaRocks}, {"conan", s.conan}, {"ansible", s.ansible}, {"huggingface", s.huggingFace}, {"bazel", s.bazel}, {"puppet", s.puppet}, {"chef", s.chef}, {"cocoapods", s.cocoapods}, {"rpm", s.rpmRepository}, {"apk", s.apkRepository}, {"opkg", s.opkgRepository}, {"hex", s.hexRepository}, {"p2", s.p2Repository}, {"bower", s.bowerRepository}, {"jetbrains", s.jetBrains}, {store.VSIXFormat, s.vsixGallery}, {store.AgentPluginsFormat, s.agentPlugins}, {store.MLFormat, s.mlRepository}, {store.NGCFormat, s.nvidia}, {"skills", s.skillsRegistry}, {"vcs", s.vcsRepository}, {"vagrant", s.vagrantRepository}, {"nix", s.nixCache}} {
		s.adapters[a.Format()] = a
	}
	secret, keyError := crypt.Token()
	if keyError == nil {
		s.PaginationKey, _ = crypt.ParseCursorKey(secret)
	}
	return s
}
func ValidPath(p string) bool {
	return p != "" && len(p) <= 2048 && path.Clean(p) == p && !strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\\\x00\r\n") && p != "." && p != ".." && !strings.HasPrefix(p, "../")
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code, action string) {
	if protocol, ok := w.(reasonResponse); ok {
		protocol.tell(w, status, code, action)
		return
	}
	if _, ok := w.(cargoProtocolResponse); ok {
		writeJSON(w, status, map[string]any{"errors": []map[string]string{{"detail": action}}})
		return
	}
	if _, ok := w.(pubProtocolResponse); ok {
		w.Header().Set("Content-Type", pubMedia)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": action}})
		return
	}
	if _, ok := w.(hfProtocolResponse); ok {
		if status == http.StatusNotFound && w.Header().Get("X-Error-Code") == "" {
			w.Header().Set("X-Error-Code", "RepoNotFound")
		}
		w.Header().Set("X-Error-Message", action)
		writeJSON(w, status, map[string]string{"error": action})
		return
	}
	if _, ok := w.(ansibleProtocolResponse); ok {
		writeJSON(w, status, map[string]any{"errors": []map[string]string{{"code": code, "detail": action, "title": http.StatusText(status)}}})
		return
	}
	if _, ok := w.(luaRocksProtocolResponse); ok {
		writeJSON(w, status, map[string]any{"errors": []string{action}})
		return
	}
	if _, ok := w.(skillsProtocolResponse); ok {
		// ClawHub answers errors as plain text, and its client recognizes a
		// missing skill by "Skill not found".
		if status == http.StatusNotFound {
			action = "Skill not found. " + action
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, action+"\n")
		return
	}
	if _, ok := w.(gitLFSProtocolResponse); ok {
		w.Header().Set("Content-Type", gitLFSMedia)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"message": action, "code": code})
		return
	}
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "action": action}})
}

// namedKeys are the absent encryption keys that the log of this process has named.
var namedKeys sync.Map

// lacksKey reports whether an encryption key was not there. The log names each key
// once; the answer to a client does not.
func lacksKey(e error) bool {
	var missing *crypt.MissingKeyError
	if !errors.As(e, &missing) {
		return false
	}
	if _, named := namedKeys.LoadOrStore(missing.KeyID, true); !named {
		fmt.Fprintln(os.Stderr, "object store:", missing)
	}
	return true
}

// diskFullReason tells the clients that show a reason in words of their protocol.
const diskFullReason = "the registry's disk is full; nothing was stored"

func respondErr(w http.ResponseWriter, e error) {
	recordWithheld(w, e)
	switch {
	case errors.Is(e, store.ErrJournalInput):
		fail(w, 400, "invalid_journal_range", "Supply one canonical nonnegative sequence and exact lowercase SHA-256 for each nonzero anchor, with after no later than through and limit 1–1000. A zero anchor has an empty hash.")
	case errors.Is(e, store.ErrJournalChanged):
		fail(w, 409, "journal_checkpoint_changed", "The supplied anchor is absent or differs from retained history. Preserve the original checkpoint and investigate; a newly observed hash cannot replace independent trust.")
	case errors.Is(e, crypt.ErrJournalLimit):
		fail(w, 503, "journal_evidence_limit", "This retained range exceeds the bounded export profile. Preserve it and use a separately qualified large-event recovery path. No complete export or clean integrity result was produced.")
	case errors.Is(e, crypt.ErrJournalEvidence):
		fail(w, 503, "journal_evidence_unavailable", "The retained journal does not satisfy its original tenant, sequence and hash bindings. Preserve database evidence and investigate; no complete export was produced.")
	case errors.Is(e, store.ErrGoChecksumLegacyInput):
		fail(w, 400, "invalid_checksum_legacy_review", "Supply the exact incident hash, repository source/key/checkpoint, bounded review reason, external review reference SHA-256 and explicit acceptance of unattributed history.")
	case errors.Is(e, store.ErrGoChecksumLegacyChanged):
		fail(w, 409, "go_checksum_legacy_review_changed", "Read the original incident and current authority, then preview again. The incident, source, key or checkpoint no longer matches; no trust reset is permitted.")
	case errors.Is(e, store.ErrGoChecksumLegacyReview):
		fail(w, 409, "go_checksum_legacy_review_required", "A retained checksum incident lacks original proof and key attribution. A tenant administrator must inspect the original journal and explicitly review a separately trusted external authority key. Retrying or changing sources cannot clear this incident.")
	case errors.Is(e, store.ErrGoChecksumAuthorityBlocked):
		fail(w, 409, "go_checksum_authority_blocked", "This checksum authority has authenticated conflicting history. Inspect retained failure evidence and choose a separately trusted authority key; retrying cannot reset retained trust.")
	case errors.Is(e, store.ErrGoChecksumProofExpired):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "go_checksum_proof_expired", "This repository requires recent checksum verification. Retry when its configured module source and checksum authority are available; inspect the repository proof policy if this persists.")
	case errors.Is(e, store.ErrGoModuleCacheExpired):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "go_module_cache_expired", "The Go source needs revalidation. Retry after the source is available; inspect repository jobs if this persists.")
	case errors.Is(e, store.ErrGoModuleUnvalidated):
		fail(w, 409, "go_module_unvalidated", "Inspect and reimport a complete validated ZIP/mod/info bundle. Approving a digest cannot repair inconsistent metadata.")
	case errors.Is(e, store.ErrMatterInput):
		fail(w, 400, "invalid_hold_matter", "Supply a complete bounded matter request or the exact reviewed target manifest and revision.")
	case errors.Is(e, store.ErrMatterChanged):
		fail(w, 409, "hold_matter_changed", "Read the current matter and memberships, then preview again. Existing outcomes stay recorded; a changed or expired review cannot authorize remaining work.")
	case errors.Is(e, store.ErrMatterBudget):
		fail(w, 413, "hold_matter_budget", "The complete target manifest exceeds the configured target or metadata budget. No partial list was admitted.")
	case errors.Is(e, store.ErrMatterAuthorization):
		fail(w, 403, "hold_matter_authorization_changed", "The original requester or distinct approver is no longer authorized. Inspect committed outcomes and create a fresh proposal for remaining references.")
	case errors.Is(e, store.ErrRetentionScheduleChanged):
		fail(w, 409, "retention_schedule_changed", "Read the current schedule revision and inspect earlier outcomes. A paused or replaced schedule stops its remaining targets; retrying an old job cannot replace that approval.")
	case errors.Is(e, store.ErrRetentionInput):
		fail(w, 400, "invalid_retention", "Supply a complete retention policy for an OCI repository or a hosted repository of a format with retention units (ADR 0155), or an exact approved preview, current expected_revision and nonempty bounded reason.")
	case errors.Is(e, store.ErrRetentionChanged):
		fail(w, 409, "retention_changed", "Read current policy and preview again. Apply its exact digest and evaluation time within five minutes; changed policy, membership or source needs a new preview.")
	case errors.Is(e, store.ErrRetentionBudget):
		fail(w, 413, "retention_budget", "The complete retention plan exceeds the operator target or metadata budget. No partial plan was admitted; inspect repository size and configured limits.")
	case errors.Is(e, store.ErrRetentionAuthorization):
		fail(w, 403, "retention_authorization_changed", "The requesting administrator credential changed or expired. Inspect already committed outcomes and create a newly authorized preview for remaining work.")
	case errors.Is(e, errPluginOrigin):
		fail(w, 503, "marketplace_url_required", "Configure the public HTTPS marketplace URL for downloads.")
	case errors.Is(e, store.ErrSourceChanged):
		fail(w, 503, "source_configuration_changed", "The repository source or group configuration changed. Retry from current package metadata; prior cache bytes, validators and locators cannot be reused across this change.")
	case errors.Is(e, store.ErrCondaGroupPlatform):
		fail(w, 409, "conda_group_platform_channel", "This Conda group includes a proxy member. Read snapshot.json?subdir=<platform> and configure the returned pinned channel; package ownership is then decided over that platform and noarch together.")
	case errors.Is(e, store.ErrCondaSnapshotChanged):
		fail(w, 409, "conda_snapshot_changed", "Refresh the Conda channel repodata and resolve again from the current group snapshot.")
	case errors.Is(e, store.ErrConfigurationRevision):
		fail(w, 409, "configuration_changed", "Read current repository configuration, preview its impact, and apply that exact expected_revision with a new idempotency key.")
	case errors.Is(e, store.ErrConfigurationInput):
		fail(w, 400, "invalid_configuration", "Supply complete valid proxy/group or hosted Maven settings, a nonnegative expected_revision and a nonempty reason of at most 1024 UTF-8 bytes without controls. Repository name, mode and format are immutable.")
	case errors.Is(e, store.ErrScheduleRevision):
		fail(w, 409, "schedule_changed", "Read the current schedule, preview a replacement at its exact revision, then apply with a new idempotency key.")
	case errors.Is(e, store.ErrScheduleEvidence):
		fail(w, 503, "schedule_evidence_unavailable", "The job progress disagrees with its immutable admission receipt. Stop interpreting this run as verified and inspect the retained database evidence; automatic metadata repair is unavailable.")
	case errors.Is(e, store.ErrScheduleInput):
		fail(w, 400, "invalid_schedule", "Supply expected_revision, interval_seconds 60–31536000, sample_size within the operator target budget, enabled and a nonempty reason of at most 1024 UTF-8 bytes. Use a retained-byte repository or omit repository for tenant scope.")
	case errors.Is(e, store.ErrRepairInput):
		fail(w, 400, "invalid_repair", "Supply an exact retained path/digest, current expected_source_revision, nonempty reason and source provenance of at most 1024 UTF-8 bytes each.")
	case errors.Is(e, store.ErrRepairChanged):
		fail(w, 409, "repair_changed", "Read the retained reference and current source revision, then create a new repair plan; this source or target changed.")
	case errors.Is(e, store.ErrRepairAuthorization):
		fail(w, 403, "repair_authorization_changed", "Use the original still-valid requesting administrator credential for source submission. If it expired or was revoked, create a new authorized plan.")
	case errors.Is(e, store.ErrRepairReferences):
		fail(w, 409, "repair_reference_conflict", "References disagree on the size of these exact bytes. Inspect metadata consistency before repair; no bytes were replaced.")
	case errors.Is(e, store.ErrStagingReclaimInput):
		fail(w, 400, "invalid_staging_reclamation", "Supply a storage inventory job, a nonempty reason of at most 1024 UTF-8 bytes and dry_run true; to apply, add its exact preview_digest and the sorted legacy repair job IDs it listed.")
	case errors.Is(e, store.ErrStagingReclaimInventory):
		fail(w, 409, "staging_reclamation_inventory", "Run a new storage inventory to completion against the current storage root, then preview again.")
	case errors.Is(e, store.ErrStagingReclaimChanged):
		fail(w, 409, "staging_reclamation_preview_changed", "Eligible staging files changed since that preview. Preview again and review the new entries before applying.")
	case errors.Is(e, store.ErrStagingReclaimLegacy):
		fail(w, 409, "staging_reclamation_legacy_repairs", "Inspect every listed repair job's staged files first; earlier releases may have left unrecorded backups of corrupt bytes. Then apply with exactly those job IDs in acknowledged_legacy_repairs.")
	case errors.Is(e, store.ErrStagingReclaimEmpty):
		fail(w, 409, "staging_reclamation_empty", "No staging file in this inventory is eligible. Nothing was queued.")
	case errors.Is(e, store.ErrStagingReclaimAuthorization):
		fail(w, 403, "staging_reclamation_authorization", "Use a current tenant administrator credential.")
	case errors.Is(e, store.ErrCASReclaimInput):
		fail(w, 400, "invalid_cas_reclamation", "Supply a storage inventory job, a nonempty reason of at most 1024 UTF-8 bytes and dry_run true; to apply, add its exact preview_digest.")
	case errors.Is(e, store.ErrCASReclaimInventory):
		fail(w, 409, "cas_reclamation_inventory", "Run a new storage inventory to completion against the current storage root, then preview again.")
	case errors.Is(e, store.ErrCASReclaimChanged):
		fail(w, 409, "cas_reclamation_preview_changed", "Eligible stored objects changed since that preview. Preview again and review the new entries before applying.")
	case errors.Is(e, store.ErrCASReclaimEmpty):
		fail(w, 409, "cas_reclamation_empty", "No stored object in this inventory is eligible. Nothing was queued.")
	case errors.Is(e, store.ErrCASReclaimBusy):
		w.Header().Set("Retry-After", "60")
		fail(w, 409, "cas_reclamation_busy", "Wait for running inventories, integrity inspections and CAS reclamations to finish, then preview again.")
	case errors.Is(e, store.ErrCASReclaimAuthorization):
		fail(w, 403, "cas_reclamation_authorization", "Use a current tenant administrator credential.")
	case store.CASReferenceFenced(e):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "stored_object_reclaimed", "These bytes were reclaimed while the request was recording a reference. Retry the complete request; an upload stores the bytes again.")
	case errors.Is(e, store.ErrDeleted):
		fail(w, 404, "artifact_deleted", "This retained reference was deleted. A writer must preview and explicitly restore its verified bytes; cache refresh cannot restore it.")
	case errors.Is(e, store.ErrRepositorySuspended):
		fail(w, 503, "repository_suspended", "Ask a tenant administrator to inspect repository state and explicitly resume it.")
	case errors.Is(e, store.ErrSeparationOfDuties):
		fail(w, 403, "separation_of_duties", "Another writer or administrator must decide this release; its creator cannot approve it.")
	case errors.Is(e, store.ErrReleasePending):
		fail(w, 409, "release_pending", e.Error()+". Collect the stage's approvals and promote the earlier stages first.")
	case errors.Is(e, store.ErrReleaseDenied):
		fail(w, 409, "release_denied", e.Error()+". Current policy or a rejection prevents this promotion.")
	case errors.Is(e, store.ErrRepositoryArchived):
		fail(w, 409, "repository_archived", "This repository is archived: its content stays readable and nothing in it can change. A tenant administrator can unarchive it.")
	case errors.Is(e, store.ErrRepositoryRemoved):
		fail(w, 404, "repository_removed", "The repository and its bytes are retained. A tenant administrator can inspect its state and explicitly restore it.")
	case errors.Is(e, store.ErrHeld):
		fail(w, 409, "artifact_held", "Inspect the current hold. An administrator must release it or wait for its recorded expiry before changing discovery or deletion state.")
	case errors.Is(e, store.ErrReferenced):
		fail(w, 409, "artifact_referenced", "Preview the active incoming manifest references and retire their parents before deleting this child.")
	case errors.Is(e, store.ErrPurged):
		fail(w, 410, "artifact_purged", "This retired content was purged and its bytes may be gone; it cannot be restored or held. Publish a new coordinate.")
	case errors.Is(e, store.ErrLifecycleRevision):
		fail(w, 409, "lifecycle_changed", "Read and preview current state, then retry with its exact revision and digest using a new idempotency key.")
	case errors.Is(e, store.ErrSchemaMaintenance):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "schema_maintenance", "Schema maintenance is draining or changing database transactions. Keep the credential and retry after readiness recovers.")
	case errors.Is(e, store.ErrSchemaIncompatible):
		fail(w, 503, "schema_incompatible", "Use a compatible binary and inspect the owner migration plan and schema safety checks. No operation was accepted.")
	case errors.Is(e, errMavenMetadata):
		fail(w, 502, "maven_metadata_invalid", "Inspect the source Maven XML, path/coordinate binding and snapshot mappings. No partial metadata was returned.")
	case errors.Is(e, store.ErrMavenSourceChanged):
		fail(w, 503, "maven_source_changed", "Expire and revalidate this metadata cache entry against the current configured upstream authority. The previous source catalog was not used.")
	case errors.Is(e, errMavenViewChanged):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "maven_metadata_changed", "Concurrent references or policy changed this metadata view during three read attempts. Retry after one second.")
	case errors.Is(e, blob.ErrStorageChanged):
		fail(w, 503, "storage_changed", "Inspect the configured storage root and preview a new maintenance operation; observations or repair sources from different storage identities cannot be combined.")
	case errors.Is(e, blob.ErrUnsupported):
		fail(w, 503, "unsupported_storage_entry", "Inspect storage for links, special files or an unsupported layout; no content was accepted or deleted.")
	case errors.Is(e, store.ErrSweepBudget):
		fail(w, 503, "sweep_target_budget", "No snapshot was accepted. Narrow the repository scope or ask the operator to adjust --integrity-sweep-target-budget after checking database capacity.")
	case errors.Is(e, store.ErrUploadBusy):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "upload_in_progress", "Retry after one second; inspect the current upload offset.")
	case errors.Is(e, store.ErrUploadLeaseLost):
		fail(w, 409, "upload_superseded", "Read the upload status and retry from its acknowledged offset; this operation was not accepted.")
	case errors.Is(e, store.ErrQueueFull):
		w.Header().Set("Retry-After", "5")
		fail(w, 503, "durable_queue_full", "Inspect /api/v1/jobs/queues, start or repair the worker, or adjust the tenant queue capacity; this mutation was rolled back.")
	case errors.Is(e, store.ErrOCIMemberChanged):
		fail(w, 409, "graph_cache_superseded", "A graph member changed during intake. Retry against the current cache state; no partial graph was published.")
	case errors.Is(e, store.ErrOCICacheExpired):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "graph_cache_expired", "The OCI graph requires current member validation. Retry the repository request.")
	case errors.Is(e, store.ErrOCICache):
		fail(w, 502, "upstream_unavailable", "Inspect the OCI source cache state and repair or revalidate the failed source; group requests cannot bypass its failure.")
	case errors.Is(e, store.ErrOCIUnvalidated):
		fail(w, 409, "oci_manifest_unvalidated", "Re-publish the exact retained manifests through a writer, children before parents, to validate their structure and descriptors; existing digest decisions remain in force.")
	case errors.Is(e, store.ErrPythonUnvalidated):
		fail(w, 409, "python_metadata_unvalidated", "Re-upload the exact retained distribution through a writer to validate its archive identity; do not approve unverified metadata.")
	case errors.Is(e, store.ErrNuGetUnvalidated):
		fail(w, 409, "nuget_metadata_unvalidated", "Stop consuming this reference and inspect its retained package and validated manifest binding. Approving a digest does not repair inconsistent metadata.")
	case errors.Is(e, store.ErrNuGetCatalogRequired):
		fail(w, 503, "nuget_catalog_rebuild_required", "Ask an administrator to preview and rebuild bounded batches at /api/v1/repositories/REPOSITORY/nuget/reindex, then retry discovery.")
	case errors.Is(e, store.ErrCredentialInput):
		fail(w, 400, "invalid_credential_request", "Name an actor (lowercase letter first), a reader, writer or admin role, an expiry within 400 days, a description of at most 256 printable bytes, grace_seconds of at most 86400 and a credential ID from the listing.")
	case errors.Is(e, store.ErrCredentialAccount):
		fail(w, 409, "credential_account_role", "The actor is a SCIM-provisioned account: activate it and map one of its groups to at least this role, or request a lower role.")
	case errors.Is(e, store.ErrCredentialProtected):
		fail(w, 409, "credential_protected", "Keep another active admin credential before revoking this one, and revoke your own credential from another admin credential or rotate it with a grace period.")
	case lacksKey(e):
		fail(w, 503, "encryption_key_missing", "The stored copy is sealed with an encryption key that this server does not have. It is not damaged. Ask the operator to add the key that the server's log names to the object store's configuration and to restart.")
	case blob.IsFull(e):
		fail(w, 507, "storage_full", "The disk of this registry has no room for it. Nothing was stored, and what is stored can still be read. Ask the operator to free space or to add some; repeat the request then.")
	case errors.Is(e, store.ErrQuotaExceeded):
		fail(w, 507, "repository_quota_exceeded", "The repository is at its operator-configured quota; ask an administrator to raise it or retire content. Nothing was stored.")
	case errors.Is(e, errGoModuleBudget):
		fail(w, 502, "go_module_budget", "The source's module is larger than this installation admits. Ask the operator to compare its archive bytes, expanded bytes and files with the --go-module budgets.")
	case errors.Is(e, store.ErrJournalRecord):
		fail(w, 413, "journal_record_limit", "The audit record of this change would exceed 8 MiB. Split the change; nothing was changed.")
	case errors.Is(e, store.ErrMetadataLimit):
		fail(w, 503, "metadata_budget_exceeded", "Ask the operator to inspect native index or graph size and its metadata budget; no partial result was returned.")
	case errors.Is(e, store.ErrBusy):
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "retrieval_in_progress", "Retry after one second; inspect the proxy cache operation for the path.")
	case errors.Is(e, store.ErrLeaseLost):
		fail(w, 409, "retrieval_superseded", "A newer retrieval or operator revalidation fenced this worker; retry the request.")
	case errors.Is(e, upstream.ErrPath):
		fail(w, 400, "ambiguous_upstream_path", "Use a canonical path without percent escapes, dot segments or URL controls.")
	case errors.Is(e, errUpstreamIntegrity):
		fail(w, 502, "upstream_integrity_failure", "Inspect the configured upstream checksum and quarantine the affected source.")
	case errors.Is(e, errRubyGemsSignatureRequired):
		fail(w, 422, "rubygems_signature_required", "This repository accepts only signed gems: build with signing_key and cert_chain set in the gemspec.")
	case errors.Is(e, errRubyGemsSignatureInvalid):
		fail(w, 422, "rubygems_signature_invalid", "The gem's signatures must verify, every member signed by the last certificate of a chain from one of the repository's trusted roots, each certificate valid now.")
	case errors.Is(e, errRubyGemsSignaturePolicy):
		fail(w, 403, "rubygems_signature_policy_unsatisfied", "This gem is unsigned or its signatures no longer verify under the repository's trusted roots.")
	case errors.Is(e, errUpstream):
		fail(w, 502, "upstream_unavailable", "Inspect the proxy cache status, configured source, credential reference and network allowlist.")
	case errors.Is(e, store.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Basic realm="cratectl"`)
		fail(w, 401, "unauthenticated", "Configure an unexpired, unrevoked tenant credential.")
	case errors.Is(e, store.ErrNotFound):
		fail(w, 404, "not_found", "Check the repository and package coordinate.")
	case errors.Is(e, store.ErrDenied):
		fail(w, 403, "policy_denied", "Check repository grants, the exact digest and current policy; group access also requires source access.")
	case errors.Is(e, store.ErrGoExportSetInput):
		fail(w, 400, "invalid_go_export_set", "Select distinct exact hosted Go coordinates and source revisions, a lifetime from 60 through 3600 seconds and a positive declared byte budget through 64 GiB.")
	case errors.Is(e, store.ErrGoExportSetChanged):
		fail(w, 409, "go_export_set_changed", "Read the current set generation or refresh every source revision and prepare a new complete selection. A stale generation or changed member cannot authorize delivery.")
	case errors.Is(e, store.ErrGoExportSetBudget):
		fail(w, 413, "go_export_set_budget", "Choose fewer or smaller members, or raise max_artifact_bytes within the 64 GiB ceiling. Metadata remains bounded to 8 MiB; no partial preview was returned.")
	case errors.Is(e, store.ErrGoExportInput):
		fail(w, 400, "invalid_go_export", "Use an exact hosted Go coordinate, source epoch, complete documented fields and bounded lifetime; creation and changes require an idempotency key.")
	case errors.Is(e, store.ErrGoExportChanged):
		fail(w, 409, "go_export_changed", "Read the current session generation or prepare a fresh snapshot; the old byte or policy identity cannot be accepted.")
	case errors.Is(e, store.ErrGoExportExpired):
		fail(w, 410, "go_export_expired", "This session is expired or cancelled. Create a fresh authorized export; a retained historical receipt does not reopen downloads.")
	case errors.Is(e, store.ErrGoExportLimit):
		w.Header().Set("Retry-After", "5")
		fail(w, 503, "go_export_session_budget", "Inspect retained export sessions, reconcile expiry or cancel finished sessions, or adjust the operator session budget. Unreconciled expiry retains object protection.")
	case errors.Is(e, errIdempotencyKey):
		fail(w, 400, "invalid_idempotency_key", "Send one Idempotency-Key of 8–128 characters, or none. Repeat it only with the identical request.")
	case errors.Is(e, store.ErrChangedSince):
		fail(w, 409, "changed_since", "Somebody changed this after the journal entry that you named in Cratectl-Unchanged-Since. Read it again, then decide.")
	case errors.Is(e, store.ErrKeyReused):
		fail(w, 409, "idempotency_key_reused", "You used this Idempotency-Key for another request. Repeat a request with the key and bytes that it was first sent with, and use a new key for a new one.")
	case errors.Is(e, store.ErrConflict):
		fail(w, 409, "conflict", "Use a new coordinate or idempotency key for different content.")
	case errors.Is(e, blob.ErrLimit):
		fail(w, 413, "object_limit", "Reduce object size or ask the operator to adjust the configured limit.")
	case errors.Is(e, blob.ErrDigest), errors.Is(e, blob.ErrLength):
		fail(w, 400, "upload_mismatch", "Retry with the declared length and digest of the exact uploaded bytes.")
	case errors.Is(e, blob.ErrIntegrity):
		fail(w, 503, "integrity_failure", "Restore the exact digest from a verified source and inspect storage health.")
	case errors.Is(e, store.ErrCargoUnvalidated):
		fail(w, 503, "invalid_cargo_metadata", "Ask the operator to inspect this stored Cargo archive binding.")
	default:
		fail(w, 503, "dependency_failure", "Retry; ask the operator to inspect database and object storage health.")
	}
}

// copyResponseBody gives w's own io.ReaderFrom the body copy when it has one.
// The protocol writers below pass ReadFrom through with it, because io.Copy,
// and so http.ServeContent, reaches net/http's sendfile path for a stored
// file only when the writer it is given is an io.ReaderFrom.
func copyResponseBody(w http.ResponseWriter, src io.Reader) (int64, error) {
	if inner, ok := w.(io.ReaderFrom); ok {
		return inner.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{w}, src)
}

// protocolWriter wraps w for the protocols whose errors take their own form.
func protocolWriter(w http.ResponseWriter, p string) http.ResponseWriter {
	switch {
	case strings.HasPrefix(p, "/go/"):
		return &goProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/cargo/"):
		return cargoProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/pub/"):
		return pubProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/lfs/"):
		return gitLFSProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/luarocks/"):
		return luaRocksProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/ansible/"):
		return ansibleProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/skills/"):
		return skillsProtocolResponse{ResponseWriter: w}
	case strings.HasPrefix(p, "/huggingface/"):
		return hfProtocolResponse{ResponseWriter: w}
	}
	if tell := reasonForm(p); tell != nil {
		return reasonResponse{ResponseWriter: w, tell: tell}
	}
	return w
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w = protocolWriter(w, r.URL.Path)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if (strings.HasPrefix(r.URL.Path, "/r/") || strings.HasPrefix(r.URL.Path, "/artifactory/") && !strings.HasPrefix(r.URL.Path, "/artifactory/api/")) && strings.Contains(r.URL.EscapedPath(), ";") {
		decoded, properties, ok := splitMatrixParameters(r.URL.EscapedPath())
		if !ok {
			fail(w, 400, "invalid_properties", "Send properties as ;key=value matrix parameters: label-style keys, each once, at most 64.")
			return
		}
		u := *r.URL
		u.Path, u.RawPath = decoded, ""
		r = r.WithContext(context.WithValue(r.Context(), matrixProperties{}, properties))
		r.URL = &u
	}
	if r.URL.Path == "/" || r.URL.Path == "/console" || strings.HasPrefix(r.URL.Path, "/console/") {
		consoleui.Serve(w, r)
		return
	}
	if r.URL.Path == "/.well-known/terraform.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read service discovery with GET.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, terraformDiscovery)
		}
		return
	}
	if r.URL.Path == "/health/live" {
		writeJSON(w, 200, map[string]string{"status": "live"})
		return
	}
	if r.URL.Path == "/health/ready" {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if e := s.DB.Ready(ctx); e != nil {
			respondErr(w, e)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" && r.Method != "POST" && r.Method != "PUT" && r.Method != "PATCH" && r.Method != "DELETE" {
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE")
		fail(w, 405, "method_not_allowed", "Use a documented protocol method.")
		return
	}
	r, place := s.enter(w, r)
	if place == nil {
		return
	}
	defer place.leave()
	if rest, signIn := strings.CutPrefix(r.URL.Path, "/auth/saml/"); signIn {
		s.serveSAML(w, r, rest)
		return
	}
	if rest, signIn := strings.CutPrefix(r.URL.Path, "/auth/passkey/"); signIn {
		s.servePasskeySignIn(w, r, rest)
		return
	}
	if rest, signIn := strings.CutPrefix(r.URL.Path, "/auth/oidc/"); signIn {
		s.serveOIDC(w, r, rest)
		return
	}
	if rest, exchange := strings.CutPrefix(r.URL.Path, "/oidc/exchange/"); exchange {
		s.serveWorkloadExchange(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/terraform/_mirror/"); grant {
		s.serveTerraformMirrorGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/terraform/_grant/"); grant {
		s.serveTerraformGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/lfs/_grant/"); grant {
		s.serveGitLFSGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/huggingface/_grant/"); grant {
		s.serveHFGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/nvidia/_grant/"); grant {
		s.serveNGCGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/chef/_grant/"); grant {
		s.serveChefGrant(w, r, rest)
		return
	}
	if rest, grant := strings.CutPrefix(r.URL.Path, "/ansible/_grant/"); grant {
		s.serveAnsibleRoleGrant(w, r, rest)
		return
	}
	if rest, receipt := strings.CutPrefix(r.URL.Path, "/cocoapods/_trunk/"); receipt {
		s.serveCocoaPodsTrunkReceipt(w, r, rest)
		return
	}
	if parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 3); len(parts) == 3 && parts[0] == "luarocks" &&
		store.Name.MatchString(parts[1]) && parts[2] == "api/tool_version" && r.Method == http.MethodGet {
		serveLuaRocksToolVersion(w, r)
		return
	}
	token, e := requestCredential(r)
	var i store.Identity
	// A repository request authenticates and reads its repository in one
	// transaction; a credential failure still answers first.
	parts, repositoryRequest := repositoryRoute(r.URL.Path)
	var combined bool
	var repo store.Repository
	var repoErr error
	if user, tenant, password, ok := directoryUser(r); ok {
		// USER@TENANT Basic credentials sign in through the tenant's
		// directory instead of a cratectl token.
		i, e = s.directoryLogin(r.Context(), user, tenant, password)
	} else if e == nil && repositoryRequest {
		i, repo, repoErr, e = s.DB.AuthenticateRepository(r.Context(), token, repositoryPath(r.Method, parts), parts[1])
		combined = e == nil
	} else if e == nil {
		i, e = s.DB.Authenticate(r.Context(), token)
		if rest, scim := strings.CutPrefix(r.URL.Path, "/scim/v2"); scim && (rest == "" || strings.HasPrefix(rest, "/")) &&
			(errors.Is(e, pgx.ErrNoRows) || errors.Is(e, store.ErrNotFound)) {
			// A provisioning credential authenticates for SCIM alone.
			i, e = s.DB.AuthenticateProvisioner(r.Context(), token)
		}
	}
	if e != nil {
		if !errors.Is(e, pgx.ErrNoRows) && !errors.Is(e, store.ErrNotFound) && !errors.Is(e, store.ErrUnauthenticated) {
			respondErr(w, e)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="cratectl"`)
		fail(w, 401, "unauthenticated", "Configure an unexpired tenant service token.")
		return
	}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/scim/v2"); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
		s.serveSCIM(w, r, i, rest)
		return
	}
	if r.URL.Path == pluginQueryEndpoint {
		s.agentPluginQuery(w, r, i)
		return
	}
	if r.URL.Path == pluginSearchEndpoint {
		s.agentPluginSearch(w, r, i)
		return
	}
	if r.URL.Path == artifactoryBuildEndpoint {
		s.artifactoryBuild(w, r, i)
		return
	}
	if r.URL.Path == pluginVersionEndpoint && r.Method == http.MethodGet && r.URL.RawQuery == "" {
		w.Header().Set("Cache-Control", "private, no-cache")
		writeJSON(w, http.StatusOK, map[string]string{"product": "cratectl", "version": "0.0.1-dev"})
		return
	}
	if r.URL.Path == artifactoryPingEndpoint && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "OK")
		return
	}
	if r.URL.Path == "/v2/" {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.WriteHeader(200)
		return
	}
	if r.URL.Path == "/v2/_catalog" {
		s.serveOCIRepositoryCatalog(w, r, i)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/") {
		s.management(w, r, i)
		return
	}
	if !repositoryRequest {
		fail(w, 404, "not_found", "Use the repository client configuration.")
		return
	}
	i.Path = repositoryPath(r.Method, parts)
	if combined {
		e = repoErr
	} else {
		repo, e = s.DB.Repository(r.Context(), i, parts[1])
	}
	if e != nil {
		respondErr(w, e)
		return
	}
	p := ""
	if len(parts) == 3 {
		p = parts[2]
	}
	prefix := map[string]string{"generic": "r", "maven": "r", "npm": "npm", "pypi": "pypi", "oci": "v2", "nuget": "nuget", "go": "go", "cargo": "cargo", "apt": "apt", "composer": "composer", "conda": "conda", "cran": "cran", "helm-http": "helm", "swift": "swift", "rubygems": "rubygems", "terraform": "terraform", "git-lfs": "lfs", "pub": "pub", "luarocks": "luarocks", "conan": "conan", "ansible": "ansible", "huggingface": "huggingface", "bazel": "bazel", "puppet": "puppet", "chef": "chef", "cocoapods": "cocoapods", "rpm": "rpm", "apk": "apk", "opkg": "opkg", "hex": "hex", "p2": "p2", "bower": "bower", "jetbrains": "jetbrains", store.VSIXFormat: "vscode", store.AgentPluginsFormat: "artifactory", store.MLFormat: "artifactory", store.NGCFormat: "nvidia", "skills": "skills", "vcs": "vcs", "vagrant": "vagrant", "nix": "nix"}[repo.Format]
	a := s.adapters[repo.Format]
	if artifactoryFiles(r, parts, repo) {
		prefix = parts[0]
	} else if properties, named := r.Context().Value(matrixProperties{}).(map[string]string); named && len(properties) > 0 && parts[0] != "r" {
		fail(w, 400, "invalid_properties", "Files of this format take no properties from their address.")
		return
	}
	if a == nil || parts[0] != prefix {
		fail(w, 404, "format_mismatch", "Use the native endpoint for this repository format.")
		return
	}
	readOnly := r.Method == "GET" || r.Method == "HEAD" ||
		(r.Method == "POST" && repo.Format == "pypi" && p == "search") ||
		(r.Method == http.MethodPost && repo.Format == store.VSIXFormat && p == vsix.QueryPath) ||
		// Swift login only confirms the credential; it changes nothing.
		(r.Method == "POST" && repo.Format == store.SwiftFormat && p == "login") ||
		(r.Method == "POST" && repo.Format == store.GitLFSFormat && p == "objects/batch") ||
		// git fetches the Cargo git index with upload-pack, a read (ADR 0219).
		(r.Method == "POST" && repo.Format == "cargo" && p == "index.git/git-upload-pack")
	if !readOnly && !i.CanWrite() {
		fail(w, 403, "forbidden", "A repository writer or administrator token is required.")
		return
	}
	// An APT, Alpine, opkg or RPM group's administrator signs the group's
	// own merged index.
	groupRelease := repo.Format == "apt" && repo.Mode == "group" && r.Method == http.MethodPut && strings.TrimPrefix(p, "./") == repo.Settings.DebianDistribution.ReleasePath()
	if _, index := store.ParseAPKIndexPath(p); repo.Format == store.APKFormat && repo.Mode == "group" && r.Method == http.MethodPut && index {
		groupRelease = true
	}
	if repo.Format == store.OPKGFormat && repo.Mode == "group" && r.Method == http.MethodPut && p == store.OPKGSignaturePath {
		groupRelease = true
	}
	// An RPM group's administrator publishes the group's repodata key and
	// the signature over its own repomd.xml.
	if repo.Format == store.RPMFormat && repo.Mode == "group" && r.Method == http.MethodPut && store.IsRPMRepodataFile(p) {
		groupRelease = true
	}
	// A Hex group's administrator publishes the group's own signed index.
	if repo.Format == store.HexFormat && repo.Mode == "group" && r.Method == http.MethodPut && (p == "public_key" || p == "names" || p == "versions") {
		groupRelease = true
	}
	if !readOnly {
		if repo.Mode != "hosted" && !groupRelease {
			fail(w, 405, "read_only_repository", "Publish to a hosted source, then consume through the proxy/group endpoint.")
			return
		}
		if repo.Settings.Replication != nil {
			fail(w, 405, "read_only_replica", "A replica takes content only from its replication source; publish to the source repository.")
			return
		}
		if e := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); e != nil {
			respondErr(w, e)
			return
		}
	}

	a.Serve(w, r, i, repo, p)
}

// repositoryRoute splits a repository request's path into its endpoint
// prefix, repository name and remaining path. Management, SCIM and OCI
// discovery routes are not repository requests.
func repositoryRoute(urlPath string) ([]string, bool) {
	if rest, ok := strings.CutPrefix(urlPath, "/scim/v2"); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
		return nil, false
	}
	if urlPath == pluginQueryEndpoint || urlPath == pluginSearchEndpoint || urlPath == pluginVersionEndpoint || urlPath == artifactoryBuildEndpoint || urlPath == artifactoryPingEndpoint || urlPath == "/v2/" || urlPath == "/v2/_catalog" || strings.HasPrefix(urlPath, "/api/v1/") {
		return nil, false
	}
	parts := strings.SplitN(strings.TrimPrefix(urlPath, "/"), "/", 3)
	if len(parts) == 3 && parts[0] == "artifactory" && parts[1] == "api" {
		for _, api := range []string{"storage/", "agentplugins/", "machinelearning/"} {
			if rest, ok := strings.CutPrefix(parts[2], api); ok {
				parts[1], parts[2], _ = strings.Cut(rest, "/")
				break
			}
		}
	}
	if len(parts) == 3 && parts[0] == "terraform" && parts[1] == "_" {
		if repo, rest, ok := terraformAddressed(parts[2]); ok {
			parts[1], parts[2] = repo, rest
		}
	}
	if len(parts) < 2 || !store.Name.MatchString(parts[1]) {
		return parts, false
	}
	return parts, true
}

// repositoryPath is the path a request reads or writes, so that a
// path-selector grant can admit it: a generic or Maven path, or the one
// package that a request of an npm, PyPI, OCI, Go, Cargo, NuGet, Composer,
// Conan, Hugging Face or Terraform client names. Every other route carries
// none.
func repositoryPath(method string, parts []string) string {
	switch {
	case len(parts) != 3:
	case (parts[0] == "r" || parts[0] == "artifactory") && ValidPath(parts[2]):
		return parts[2]
	case parts[0] == "npm":
		return npmRequestPath(parts[2])
	case parts[0] == "v2":
		return ociRequestPath(parts[2])
	case parts[0] == "pypi":
		return pythonRequestPath(method, parts[2])
	case parts[0] == "go":
		// Every request for a module begins with its escaped path. The
		// relayed checksum database is about any module and names none here.
		if _, err := gomodule.ParseRequest(parts[2]); err == nil {
			return parts[2]
		}
	case parts[0] == "cargo":
		return cargoRequestPath(method, parts[2])
	case parts[0] == "nuget":
		return nugetRequestPath(method, parts[2])
	case parts[0] == "composer":
		return composerRequestPath(parts[2])
	case parts[0] == "conan":
		return conanRequestPath(parts[2])
	case parts[0] == "huggingface":
		return hfRequestPath(method, parts[2])
	case parts[0] == "terraform":
		return terraformRequestPath(parts[2])
	}
	return ""
}

func readJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		fail(w, 400, "invalid_json", "Use a valid request within the documented size limit.")
		return false
	}
	var rest any
	if e := d.Decode(&rest); e != io.EOF {
		fail(w, 400, "invalid_json", "Send one JSON object.")
		return false
	}
	return true
}
func (s *Server) management(w http.ResponseWriter, r *http.Request, i store.Identity) {
	p := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	// Only what the description tells of is served, so it is complete.
	methods := api.Methods(r.URL.EscapedPath())
	if len(methods) == 0 {
		fail(w, 404, "not_found", "Use a documented management API; GET /api/v1/openapi.yaml describes this version's.")
		return
	}
	// HEAD is left to the operation, as GET without its body.
	if !slices.Contains(methods, r.Method) && (r.Method != http.MethodHead || !slices.Contains(methods, http.MethodGet)) {
		w.Header().Set("Allow", strings.Join(methods, ", "))
		fail(w, 405, "method_not_allowed", "Use one of the documented methods: "+strings.Join(methods, ", ")+".")
		return
	}
	if p == "openapi.yaml" {
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(api.Document)
		return
	}
	r = fingerprinted(r)
	if since := r.Header.Values("Cratectl-Unchanged-Since"); len(since) > 0 {
		sequence, err := strconv.ParseInt(since[0], 10, 64)
		if err != nil || sequence < 0 || len(since) > 1 {
			fail(w, 400, "invalid_unchanged_since", "Send one Cratectl-Unchanged-Since with the sequence of a journal entry, or none.")
			return
		}
		r = r.WithContext(store.UnchangedSince(r.Context(), sequence))
	}
	if s.tenantExport(w, r, i, p) {
		return
	}
	if s.goExportSetManagement(w, r, i, p) {
		return
	}
	if s.goExportManagement(w, r, i, p) {
		return
	}
	if s.credentialManagement(w, r, i, p) {
		return
	}
	if s.quotaManagement(w, r, i, p) {
		return
	}
	if s.tenantSearch(w, r, i, p) {
		return
	}
	if s.downloadManagement(w, r, i, p) {
		return
	}
	if s.labelManagement(w, r, i, p) {
		return
	}
	if s.repositoryTemplates(w, r, i, p) {
		return
	}
	if s.releases(w, r, i, p) {
		return
	}
	if s.builds(w, r, i, p) {
		return
	}
	if s.workloadPolicies(w, r, i, p) {
		return
	}
	if s.signatureManagement(w, r, i, p) {
		return
	}
	if s.sbomManagement(w, r, i, p) {
		return
	}
	if s.intelligenceManagement(w, r, i, p) {
		return
	}
	if s.assessmentManagement(w, r, i, p) {
		return
	}
	if s.directoryManagement(w, r, i, p) {
		return
	}
	if s.emergencyManagement(w, r, i, p) {
		return
	}
	if s.notificationManagement(w, r, i, p) {
		return
	}
	if s.projectionManagement(w, r, i, p) {
		return
	}
	if s.scimRoleManagement(w, r, i, p) {
		return
	}
	if s.tieringManagement(w, r, i, p) {
		return
	}
	if s.objectStoreManagement(w, r, i, p) {
		return
	}
	if s.oidcManagement(w, r, i, p) {
		return
	}
	if s.passkeyManagement(w, r, i, p) {
		return
	}
	if s.samlManagement(w, r, i, p) {
		return
	}
	if p == "distributions" && r.Method == http.MethodGet {
		// An edge agent lists the releases distributed to its destination.
		values, err := url.ParseQuery(r.URL.RawQuery)
		for key, value := range values {
			if len(value) != 1 || !slices.Contains([]string{"destination", "cursor", "limit"}, key) {
				err = store.ErrConflict
			}
		}
		limit := 100
		if raw := values.Get("limit"); err == nil && raw != "" {
			limit, err = strconv.Atoi(raw)
		}
		var page store.DestinationPage
		if err == nil {
			page, err = s.DB.DestinationDistributions(r.Context(), i, values.Get("destination"), values.Get("cursor"), limit)
		} else {
			err = store.ErrConflict
		}
		if errors.Is(err, store.ErrConflict) {
			fail(w, 400, "invalid_query", "Name one destination, a limit from 1 to 1000 and, as cursor, the next of the page before.")
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		writeJSON(w, 200, page)
		return
	}
	if s.replicationManagement(w, r, i, p) {
		return
	}
	if s.journalManagement(w, r, i, p) {
		return
	}
	if s.goChecksumLegacyManagement(w, r, i, p) {
		return
	}
	if s.goChecksumManagement(w, r, i, p) {
		return
	}
	if s.nugetCatalogManagement(w, r, i, p) {
		return
	}
	if s.holdMatterManagement(w, r, i, p) {
		return
	}
	if s.holdCaseManagement(w, r, i, p) {
		return
	}
	if s.holdManagement(w, r, i, p) {
		return
	}
	if s.retentionManagement(w, r, i, p) {
		return
	}
	if s.repairManagement(w, r, i, p) {
		return
	}
	if p == "maintenance/cas-reclamation-schedule" {
		s.casReclaimScheduleManagement(w, r, i)
		return
	}
	if p == "maintenance/tier-schedule" {
		s.tierScheduleManagement(w, r, i)
		return
	}
	if p == "maintenance/cas-reclamations" {
		s.casReclaimManagement(w, r, i)
		return
	}
	if p == "maintenance/staging-reclamations" {
		s.stagingReclaimManagement(w, r, i)
		return
	}
	if s.configurationManagement(w, r, i, p) {
		return
	}
	if s.lifecycleManagement(w, r, i, p) {
		return
	}
	if s.purgeManagement(w, r, i, p) {
		return
	}
	if s.purgeScheduleManagement(w, r, i, p) {
		return
	}
	if p == "session" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "method_not_allowed", "Read current identity with GET.")
			return
		}
		if e := s.DB.Tx(r.Context(), i, false, func(pgx.Tx) error { return nil }); e != nil {
			respondErr(w, e)
			return
		}
		formats := []string{}
		for _, name := range []string{"generic", "maven", "npm", "pypi", "oci", "nuget", "go", "cargo", "apt", "composer", "conda", "cran", "helm-http", "swift", "rubygems", "terraform", "git-lfs", "pub", "luarocks", "conan", "ansible", "huggingface", "bazel", "puppet", "chef", "cocoapods", "rpm", "apk", "opkg", "hex", "p2", "bower", "jetbrains", store.VSIXFormat, store.AgentPluginsFormat, store.MLFormat, store.NGCFormat, "skills", "vcs", "vagrant", "nix"} {
			if s.adapters[name] != nil {
				formats = append(formats, name)
			}
		}
		writeJSON(w, 200, map[string]any{"tenant": i.Tenant, "actor": i.Actor, "role": i.Role, "public_url": s.PublicURL, "formats": formats})
		return
	}
	if p == "maintenance/storage-inventories" || strings.HasPrefix(p, "maintenance/storage-inventories/") {
		s.inventoryManagement(w, r, i, p)
		return
	}
	if p == "maintenance/integrity-schedules" || strings.HasPrefix(p, "maintenance/integrity-schedules/") {
		s.scheduleManagement(w, r, i, p)
		return
	}
	if p == "maintenance/integrity-sweeps" || strings.HasPrefix(p, "maintenance/integrity-sweeps/") {
		s.sweepManagement(w, r, i, p)
		return
	}
	if p == "jobs" || strings.HasPrefix(p, "jobs/") || p == "activity" || p == "maintenance/reconciliations" {
		s.jobManagement(w, r, i, p)
		return
	}
	if r.Method == "GET" {
		switch {
		case p == "repositories":
			s.managementPage(w, r, i, "")
		case strings.HasPrefix(p, "repositories/") && !strings.Contains(strings.TrimPrefix(p, "repositories/"), "/"):
			name := strings.TrimPrefix(p, "repositories/")
			if !store.Name.MatchString(name) || r.URL.RawQuery != "" {
				fail(w, 400, "invalid_repository", "Choose one repository name without query parameters.")
				return
			}
			value, e := s.DB.Repository(r.Context(), i, name)
			if e != nil {
				respondErr(w, e)
				return
			}
			if i.Role != "admin" {
				value.Settings = store.RepositorySettings{}
			}
			writeJSON(w, 200, value)

		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/replication/entries"):
			s.replicationEntries(w, r, i, strings.TrimSuffix(strings.TrimPrefix(p, "repositories/"), "/replication/entries"))
		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/replication/state"):
			s.replicationState(w, r, i, strings.TrimSuffix(strings.TrimPrefix(p, "repositories/"), "/replication/state"))
		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/replication/content"):
			s.replicationContent(w, r, i, strings.TrimSuffix(strings.TrimPrefix(p, "repositories/"), "/replication/content"))
		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/artifacts/reference"):
			s.managementReference(w, r, i, p)
		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/artifacts"):
			s.managementPage(w, r, i, strings.TrimSuffix(strings.TrimPrefix(p, "repositories/"), "/artifacts"))
		case strings.HasPrefix(p, "repositories/") && strings.HasSuffix(p, "/cache"):
			name := strings.TrimSuffix(strings.TrimPrefix(p, "repositories/"), "/cache")
			path := r.URL.Query().Get("path")
			if !upstream.SafePath(path) {
				fail(w, 400, "invalid_path", "Choose one canonical package path in the path query.")
				return
			}
			value, e := s.DB.Retrieval(r.Context(), i, name, path)
			if e != nil {
				respondErr(w, e)
				return
			}
			writeJSON(w, 200, value)

		default:
			fail(w, 404, "not_found", "Use a documented management API.")
		}
		return
	}
	if i.Role != "admin" && !s.ownerMayManage(r, i, p) {
		fail(w, 403, "forbidden", "A tenant administrator token, or ownership of this repository for its grants and policy, is required.")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
		fail(w, 400, "idempotency_key_required", "Supply an 8–128 character Idempotency-Key; reuse it only for an identical request.")
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil {
		fail(w, 413, "request_limit", "Send less than 64 KiB of management JSON.")
		return
	}
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
	ctx := r.Context()
	var fn func(pgx.Tx) (any, int, error)
	kind := ""
	if p == "repositories" && r.Method == "POST" {
		var v store.Repository
		// {"name": ..., "template": ...} instantiates a repository template;
		// the result passes the same validation and credential checks.
		var fromTemplate struct {
			Name     string `json:"name"`
			Template string `json:"template"`
		}
		templateLabels := map[string]string{}
		var templateAccess *store.TemplateAccess
		if decodeManagement(data, &fromTemplate) && fromTemplate.Template != "" {
			t, e := s.DB.RepositoryTemplateByName(ctx, i, fromTemplate.Template)
			if e != nil {
				respondErr(w, e)
				return
			}
			v, templateLabels = t.Definition, t.Labels
			if len(t.Access.Grants) > 0 || len(t.Access.Owners) > 0 {
				templateAccess = &t.Access
			}
			v.Name = fromTemplate.Name
			data, _ = json.Marshal(v)
		}
		if !decodeManagement(data, &v) || s.adapters[v.Format] == nil || store.ValidateRepository(&v) != nil {
			fail(w, 400, "invalid_repository", "Use a valid name, access policy, supported format/mode and bounded source configuration.")
			return
		}
		if v.Settings.Upstream != nil {
			if _, e := s.credential(i.Tenant, *v.Settings.Upstream); e != nil {
				fail(w, 400, "upstream_credential_authority", "Configure a tenant-scoped credential bound to this exact upstream authority, path prefix and authentication scheme.")
				return
			}
		}
		for _, source := range v.Settings.DownloadSources {
			if _, e := s.credential(i.Tenant, source); e != nil {
				fail(w, 400, "upstream_credential_authority", "Bind each download credential to its own tenant, approved URL and authentication scheme.")
				return
			}
		}
		if v.Settings.OCITokenEndpoint != nil {
			if _, e := s.credential(i.Tenant, *v.Settings.OCITokenEndpoint); e != nil {
				fail(w, 400, "upstream_credential_authority", "Bind the OCI token credential to its own approved realm and authentication scheme.")
				return
			}
		}

		kind = "repository.created"
		fn = func(tx pgx.Tx) (any, int, error) {
			if e := store.CreateRepository(ctx, tx, i, v); e != nil {
				return nil, 0, e
			}
			if e := store.LabelRepositoryInTx(ctx, tx, i, v.Name, templateLabels); e != nil || templateAccess == nil {
				return v, 201, e
			}
			// The template's grants and owners are part of the creation and
			// recorded with it.
			return struct {
				store.Repository
				TemplateAccess store.TemplateAccess `json:"template_access"`
			}{v, *templateAccess}, 201, store.ApplyTemplateAccessInTx(ctx, tx, i, v.Name, *templateAccess)
		}

	} else {
		bits := strings.Split(p, "/")
		if len(bits) != 3 || bits[0] != "repositories" || !store.Name.MatchString(bits[1]) || r.Method != "PUT" {
			fail(w, 404, "not_found", "Use a documented mutation endpoint.")
			return
		}
		repo := bits[1]
		switch bits[2] {
		case "yanks":
			var v struct {
				Filename string `json:"filename"`
				Yanked   *bool  `json:"yanked"`
				Reason   string `json:"reason"`
			}
			if !decodeManagement(data, &v) || v.Yanked == nil || !ValidPath(v.Filename) || path.Base(v.Filename) != v.Filename || len(v.Reason) > 4096 {
				fail(w, 400, "invalid_yank", "Choose one distribution basename, yanked boolean and bounded reason.")
				return
			}
			kind = "python.yank.changed"
			fn = func(tx pgx.Tx) (any, int, error) {
				value, e := store.SetPythonYank(ctx, tx, i, repo, v.Filename, *v.Yanked, v.Reason)
				return value, 200, e
			}
		case "cache":
			var v struct {
				Path string `json:"path"`
			}
			if !decodeManagement(data, &v) || !upstream.SafePath(v.Path) {
				fail(w, 400, "invalid_path", "Choose one canonical proxy package path.")
				return
			}
			kind = "proxy.cache.expired"
			fn = func(tx pgx.Tx) (any, int, error) {
				value, e := store.InvalidateRetrieval(ctx, tx, i, repo, v.Path)
				return value, 200, e
			}

		case "grants":
			var v store.Grant
			if !decodeManagement(data, &v) || !v.Valid() {
				fail(w, 400, "invalid_grant", "Name one actor or one team; write authority also requires read authority.")
				return
			}
			kind = "repository.grant.changed"
			fn = func(tx pgx.Tx) (any, int, error) {
				value, e := store.SetRepositoryGrant(ctx, tx, i, repo, v)
				return value, 200, e
			}

		case "policy":
			var v struct {
				RequireReview *bool `json:"require_review"`
			}
			if !decodeManagement(data, &v) || v.RequireReview == nil {
				fail(w, 400, "invalid_policy", "Set require_review explicitly.")
				return
			}
			kind = "policy.changed"
			fn = func(tx pgx.Tx) (any, int, error) {
				tag, e := tx.Exec(ctx, `UPDATE cratectl.repositories SET require_review=$1 WHERE name=$2`, *v.RequireReview, repo)
				if e != nil {
					return nil, 0, e
				}
				if tag.RowsAffected() != 1 {
					return nil, 0, store.ErrNotFound
				}
				return map[string]any{"repository": repo, "require_review": *v.RequireReview}, 200, nil
			}
		case "decisions":
			var v struct {
				Path     string `json:"path"`
				Digest   string `json:"digest"`
				Decision string `json:"decision"`
			}
			if !decodeManagement(data, &v) || !ValidPath(v.Path) || len(v.Digest) != 64 || (v.Decision != "allowed" && v.Decision != "denied") {
				fail(w, 400, "invalid_decision", "Choose an exact path, SHA-256 digest and allowed/denied manual decision.")
				return
			}
			kind = "artifact.manual-decision"
			fn = func(tx pgx.Tx) (any, int, error) {
				value, e := store.Decide(ctx, tx, i, repo, v.Path, v.Digest, v.Decision)
				return value, 200, e
			}

		default:
			fail(w, 404, "not_found", "Use a documented mutation endpoint.")
			return
		}
	}
	var result store.Result
	if i.Role == "admin" {
		result, e = s.DB.Mutate(ctx, i, key, fp, kind, fn)
	} else {
		// ownerMayManage admitted the request before its body was read.
		result, e = s.DB.MutateOwnedRepository(ctx, i, strings.Split(p, "/")[1], key, fp, kind, fn)
	}
	if e != nil {
		respondErr(w, e)
		return
	}
	if result.Replay {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(result.Status)
	w.Write(result.Body)
}

// serveArtifact serves a path of the repository this request already read;
// the response guard re-checks it is still that source revision.
func (s *Server) serveArtifact(w http.ResponseWriter, r *http.Request, i store.Identity, repository store.Repository, p string) {
	resolved, e := s.resolveServed(r.Context(), i, repository, p, forceRefresh(r))
	if e != nil {
		respondErr(w, e)
		return
	}
	if r.Method == http.MethodGet {
		keyID, err := s.checkMavenSignature(r.Context(), i, resolved)
		if errors.Is(err, errMavenSignature) {
			fail(w, 403, "maven_signature_required", "Publish the artifact's .asc signature by a key this repository trusts.")
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		if keyID != "" {
			w.Header().Set("X-Cratectl-Signature-Key", keyID)
		}
		identity, err := s.checkMavenSigstore(r.Context(), i, resolved)
		if errors.Is(err, errMavenSigstore) {
			fail(w, 403, "maven_sigstore_required", "Publish the artifact's .sigstore.json bundle from a publisher this repository trusts.")
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		if identity != "" {
			w.Header().Set("X-Cratectl-Signature-Identity", identity)
		}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}
func (s *Server) serveResolvedArtifact(w http.ResponseWriter, r *http.Request, i store.Identity, resolved resolvedArtifact) {
	a := resolved.artifact
	p := a.Path
	f, hashed, e := s.Blobs.OpenVerifiedHashed(r.Context(), i.Tenant, a.Digest, a.Size)
	if e != nil {
		respondErr(w, e)
		return
	}
	defer f.Close()
	// Hashing a large object may take time. Re-check policy and a mutable
	// reference immediately before committing response headers. Authorization
	// admits this transfer; later policy changes affect new requests. When the
	// verified-read cache vouched for the bytes, no time was spent hashing, and
	// a plain hosted read's own selection at the request's source snapshot is
	// that check (ADR 0199).
	current := a
	if hashed || !resolved.guardedBySelection() {
		current, e = s.guardResolved(r.Context(), i, resolved)
		if e != nil {
			respondErr(w, e)
			return
		}
	}
	if current.Digest != a.Digest {
		respondErr(w, store.ErrConflict)
		return
	}
	if resolved.source.Format == "oci" {
		_, operation, _ := parseOCIPath(a.Path)
		if operation == "manifests" && !ociAcceptsMediaFields(r.Header.Values("Accept"), a.MediaType) {
			fail(w, 406, "MANIFEST_UNSUPPORTED", "Accept the stored OCI/Docker manifest media type; digest-addressed bytes are served unchanged.")
			return
		}
		w.Header().Set("Docker-Content-Digest", "sha256:"+a.Digest)
	}
	st, e := f.Stat()
	if e != nil || st.Size() != a.Size {
		fail(w, 503, "integrity_failure", "Restore the object from a verified source; do not approve missing bytes.")
		return
	}
	if beginsDownload(r, a.Digest, a.Created) {
		if e = s.recordDownload(r.Context(), i, resolved.source.Name, a.Path, a.Digest); e != nil {
			w.Header().Set("Retry-After", "1")
			fail(w, 503, "download_log_unavailable", "Retry once the database accepts download records.")
			return
		}
	}
	if resolved.cache != "" {
		w.Header().Set("X-Cratectl-Cache", resolved.cache)
	}
	w.Header().Set("X-Cratectl-Repository", resolved.source.Name)
	w.Header().Set("ETag", `"sha256:`+a.Digest+`"`)
	w.Header().Set("Content-Type", a.MediaType)
	w.Header().Set("X-Checksum-Sha256", a.Digest)
	http.ServeContent(w, r, path.Base(p), a.Created, f)
}
func (s *Server) raw(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	var mavenChecksums map[string]string
	if !ValidPath(p) {
		fail(w, 400, "invalid_path", "Use a relative coordinate without dot segments or control characters.")
		return
	}
	if repo.Format == "maven" {
		metadataPath, metadataAlgorithm := store.SplitMavenChecksumPath(p)
		if strings.HasPrefix(metadataPath, mavenIndexBase+".") {
			s.serveMavenIndex(w, r, i, repo, metadataPath, metadataAlgorithm)
			return
		}
		if path.Base(metadataPath) == "maven-metadata.xml" && (r.Method == "GET" || r.Method == "HEAD") {
			s.serveMavenMetadata(w, r, i, repo, metadataPath, metadataAlgorithm)
			return
		}
		if path.Base(p) == "maven-metadata.xml" && r.Method == "PUT" {
			data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, s.NativeMetadataBytes))
			if e != nil {
				fail(w, 413, "metadata_budget_exceeded", "Reduce Maven metadata size or adjust the native metadata budget after checking capacity.")
				return
			}
			if _, e = parseMavenMetadata(data, p, s.NativeVersionLimit, s.NativeMetadataBytes); e != nil {
				if errors.Is(e, store.ErrMetadataLimit) {
					respondErr(w, e)
				} else {
					fail(w, 400, "invalid_maven_metadata", "Use bounded Maven G/A/V XML whose coordinates and snapshot filenames match this repository path.")
				}
				return
			}
			mavenChecksums = map[string]string{}
			for _, algorithm := range []string{"sha256", "sha512", "sha384", "sha1", "md5"} {
				hash := crypt.CompatibilityHash(algorithm)
				_, _ = hash.Write(data)
				mavenChecksums[algorithm] = hex.EncodeToString(hash.Sum(nil))
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		if algorithm := metadataAlgorithm; algorithm != "" {
			parent := metadataPath
			var a store.Artifact
			var resolved resolvedArtifact
			var e error
			if r.Method == "PUT" {
				a, e = s.DB.ArtifactForPublication(r.Context(), i, repo.Name, parent)
			} else {
				resolved, e = s.resolve(r.Context(), i, repo, parent, forceRefresh(r))
				a = resolved.artifact
			}
			if e != nil {
				respondErr(w, e)
				return
			}
			if r.Method == "PUT" && (path.Base(parent) == "maven-metadata.xml" || store.MavenNonuniqueSnapshotPath(parent)) {
				data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
				if err != nil {
					fail(w, 400, "checksum_mismatch", "Use a checksum of the exact accepted Maven publication.")
					return
				}
				err = s.DB.MavenChecksumReceipt(r.Context(), i, repo.Name, parent, algorithm, strings.ToLower(strings.TrimSpace(string(data))))
				if err == nil {
					w.WriteHeader(201)
					return
				}
				if !errors.Is(err, store.ErrNotFound) {
					respondErr(w, err)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(data))
			}
			file, e := s.Blobs.OpenVerified(r.Context(), i.Tenant, a.Digest, a.Size)
			if e != nil {
				respondErr(w, e)
				return
			}
			defer file.Close()
			h := crypt.CompatibilityHash(algorithm)
			if _, e = io.Copy(h, file); e != nil {
				respondErr(w, e)
				return
			}
			checksum := hex.EncodeToString(h.Sum(nil))
			if r.Method == "GET" || r.Method == "HEAD" {
				if _, e = s.guardResolved(r.Context(), i, resolved); e != nil {
					respondErr(w, e)
					return
				}
				if resolved.cache != "" {
					w.Header().Set("X-Cratectl-Cache", resolved.cache)
				}
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("ETag", `"sha256:`+a.Digest+`-`+algorithm+`"`)
				http.ServeContent(w, r, path.Base(p), a.Created, strings.NewReader(checksum))
				return
			}
			if r.Method != "PUT" {
				fail(w, 405, "method_not_allowed", "Publish checksum files with PUT.")
				return
			}
			data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
			if e != nil || strings.TrimSpace(string(data)) != checksum {
				fail(w, 400, "checksum_mismatch", "The checksum must match the exact published parent bytes.")
				return
			}
			w.WriteHeader(201)
			return
		}
	}

	// Matrix parameters name properties the artifact must have to be
	// served, or that a deploy records.
	properties, _ := r.Context().Value(matrixProperties{}).(map[string]string)
	if r.Method == "GET" || r.Method == "HEAD" {
		if len(properties) > 0 {
			if repo.Mode != "hosted" {
				fail(w, 400, "invalid_properties", "Select by properties in a hosted repository.")
				return
			}
			stored, err := s.DB.ArtifactProperties(r.Context(), i, repo.Name, p)
			if err != nil {
				respondErr(w, err)
				return
			}
			for key, value := range properties {
				if got, ok := stored[key]; !ok || got != value {
					fail(w, 404, "not_found", "No artifact at this path has those properties.")
					return
				}
			}
		}
		s.serveArtifact(w, r, i, repo, p)
		return
	}
	if r.Method != "PUT" {
		fail(w, 405, "method_not_allowed", "Publish with PUT.")
		return
	}
	if r.Header.Get("X-Checksum-Deploy") == "true" {
		// The request has no body, so storing it would store an empty file. The
		// client sends the file when it hears that nobody has it.
		fail(w, 404, "checksum_not_found", "Send the file itself. A checksum alone stores nothing.")
		return
	}
	if r.Header.Get("X-Explode-Archive") == "true" {
		fail(w, 400, "archive_not_expanded", "Upload the files one by one. This server stores an archive as the one file that it is.")
		return
	}
	if len(properties) > 0 && repo.Format == "maven" && store.MavenNonuniqueSnapshotPath(p) {
		fail(w, 400, "invalid_properties", "Deploy unique SNAPSHOT versions to record properties.")
		return
	}
	content, native := io.Reader(r.Body), strings.HasPrefix(r.URL.Path, "/artifactory/")
	legacy := newLegacyHashes()
	if native {
		content = io.TeeReader(r.Body, legacy)
	}
	obj, e := s.Blobs.Put(r.Context(), i.Tenant, content, r.Header.Get("X-Checksum-Sha256"), r.ContentLength)
	if e != nil {
		respondErr(w, e)
		return
	}
	a := store.Artifact{Path: p, Digest: obj.Digest, Size: obj.Size, MediaType: "application/octet-stream"}
	if native {
		sums := legacy.sums()
		if !sums.matches(r.Header) {
			fail(w, 400, "checksum_mismatch", "The checksum must match the exact file.")
			return
		}
		if repo.Format == "generic" {
			if a.Metadata, e = json.Marshal(sums); e != nil {
				respondErr(w, e)
				return
			}
		}
	}
	if repo.Format == "maven" && path.Base(p) == "maven-metadata.xml" {
		a.MediaType = "application/xml"
		e = s.DB.ReplaceMavenMetadata(r.Context(), i, repo.Name, a, mavenChecksums)
	} else if repo.Format == "maven" && store.MavenNonuniqueSnapshotPath(p) {
		e = s.publishMavenSnapshot(r.Context(), i, repo.Name, a)
	} else {
		e = s.DB.PublishWithProperties(r.Context(), i, repo.Name, []store.Artifact{a}, properties)
	}
	if e != nil {
		respondErr(w, e)
		return
	}
	if native {
		s.artifactoryStored(w, repo.Name, p, obj)
		return
	}
	writeJSON(w, 201, obj)
}
func (s *Server) url(p string) string { return s.PublicURL + p }
func segment(v string) string         { return url.PathEscape(v) }

func decodeManagement(data []byte, value any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return false
	}
	var rest any
	return decoder.Decode(&rest) == io.EOF
}
