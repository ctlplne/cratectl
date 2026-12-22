// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/apk"
	"ctlplne.dev/cratectl/internal/bazelreg"
	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/chefcb"
	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/cran"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/debian"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/nix"
	"ctlplne.dev/cratectl/internal/nuget"
	"ctlplne.dev/cratectl/internal/opkg"
	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/puppetmod"
	"ctlplne.dev/cratectl/internal/rpm"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vagrant"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

// Bounds of one replication run (ADR 0109). A run that reaches them returns
// its progress; the next run resumes from the committed cursor.
const (
	replicationRunPages     = 20
	replicationRunBytes     = 1 << 30
	replicationPageBytes    = 8 << 20
	replicationEntryBytes   = 4 << 30
	replicationLease        = 2 * time.Minute
	replicationStaleBatch   = 200
	replicationConflictList = 100
)

var replicationDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// replicationManagement serves a replica's run and status endpoints.
func (s *Server) replicationManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/replication/")
	if !ok || action != "run" && action != "status" && action != "schedule" && action != "push" && action != "ingest" && action != "ingest/content" && action != "conflicts" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case action == "status" && r.Method == http.MethodGet:
		status, conflicts, err := s.DB.ReplicationState(r.Context(), i, repo, replicationConflictList)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"status": status, "conflicts": conflicts})
	case action == "run" && r.Method == http.MethodPost:
		s.replicationRun(w, r, i, repo)
	case action == "push" && r.Method == http.MethodPost:
		s.replicationPushRun(w, r, i, repo)
	case action == "ingest" && r.Method == http.MethodPost:
		s.replicationIngest(w, r, i, repo)
	case action == "ingest/content" && r.Method == http.MethodPut:
		s.replicationIngestContent(w, r, i, repo)
	case action == "schedule" && r.Method == http.MethodPut:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err != nil || json.Unmarshal(raw, &body) != nil || body.Enabled == nil {
			fail(w, 400, "invalid_replication_schedule", "Send {\"enabled\": true} or {\"enabled\": false}.")
			return true
		}
		if i.Role != "admin" {
			respondErr(w, store.ErrDenied)
			return true
		}
		if err := s.DB.SetReplicationSchedule(r.Context(), i, repo, *body.Enabled); err != nil {
			respondErr(w, err)
			return true
		}
		status, conflicts, err := s.DB.ReplicationState(r.Context(), i, repo, replicationConflictList)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"status": status, "conflicts": conflicts})
	case action == "conflicts" && r.Method == http.MethodPut:
		var body store.ReplicationConflictResolution
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err != nil || decoder.Decode(&body) != nil {
			fail(w, 400, "invalid_replication_resolution", "Send the conflict's path, local_digest and source_digest, a resolution of keep, adopt or \"\" and a reason.")
			return true
		}
		if err := s.DB.ResolveReplicationConflict(r.Context(), i, repo, body); err != nil {
			respondErr(w, err)
			return true
		}
		status, conflicts, err := s.DB.ReplicationState(r.Context(), i, repo, replicationConflictList)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"status": status, "conflicts": conflicts})
	default:
		fail(w, 405, "method_not_allowed", "Read replication status with GET, run a pass with POST and set its schedule with PUT.")
	}
	return true
}

// replicationRunResult reports one bounded run.
type replicationRunResult struct {
	Generation int64          `json:"generation"`
	Complete   bool           `json:"complete"`
	Cursor     string         `json:"cursor"`
	Outcomes   map[string]int `json:"outcomes"`
	Bytes      int64          `json:"bytes"`
	Failure    string         `json:"failure,omitempty"`
	// deferred holds manifests waiting for the manifests they reference.
	deferred []deferredReplicationEntry
}

func (s *Server) replicationRun(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return
	}
	// Optional bounds: pages per run and entries per feed page.
	pages, size := replicationRunPages, replicationDefaultPage
	values, err := url.ParseQuery(r.URL.RawQuery)
	for key, list := range values {
		if err != nil || len(list) != 1 || key != "pages" && key != "page_size" {
			err = store.ErrConflict
		}
	}
	if raw := values.Get("pages"); err == nil && raw != "" {
		pages, err = strconv.Atoi(raw)
	}
	if raw := values.Get("page_size"); err == nil && raw != "" {
		size, err = strconv.Atoi(raw)
	}
	if err != nil || pages < 1 || pages > replicationRunPages || size < 1 || size > store.ReplicationPageLimit {
		fail(w, 400, "invalid_replication_run", "Use pages of 1 to 20 and page_size of 1 to 500, or omit them.")
		return
	}
	token, err := crypt.Token()
	if err != nil {
		respondErr(w, err)
		return
	}
	ctx := r.Context()
	pass, err := s.DB.AcquireReplicationPass(ctx, i, repo, token, replicationLease)
	if errors.Is(err, store.ErrBusy) {
		w.Header().Set("Retry-After", "5")
		fail(w, 409, "replication_running", "Another replication run holds this replica; retry after it ends.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	result := s.replicatePass(ctx, i, &pass, pages, size)
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	if err := s.DB.ReleaseReplicationPass(release, i, pass, result.Failure); err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, result)
}

// RunScheduledReplication runs one bounded pass of a due replica as the
// administrator who enabled its schedule (ADR 0109). It returns the run's
// failure code, or complete or partial.
func (s *Server) RunScheduledReplication(ctx context.Context, i store.Identity, repo string) (string, error) {
	if current, err := s.DB.Repository(ctx, i, repo); err == nil && current.Settings.ReplicationPush != nil {
		outcome, _, err := s.pushReplication(ctx, i, repo)
		return outcome, err
	}
	token, err := crypt.Token()
	if err != nil {
		return "", err
	}
	pass, err := s.DB.AcquireReplicationPass(ctx, i, repo, token, replicationLease)
	if err != nil {
		return "", err
	}
	result := s.replicatePass(ctx, i, &pass, replicationRunPages, replicationDefaultPage)
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	if err := s.DB.ReleaseReplicationPass(release, i, pass, result.Failure); err != nil {
		return "", err
	}
	switch {
	case result.Failure != "":
		return result.Failure, nil
	case result.Complete:
		return "complete", nil
	default:
		return "partial", nil
	}
}

// replicatePass reconciles pages of the source feed until the pass completes
// or the run's bounds are reached. Each page commits its entries, then its
// cursor, so an interrupted run resumes without losing or repeating work.
func (s *Server) replicatePass(ctx context.Context, i store.Identity, pass *store.ReplicationPass, runPages, pageSize int) replicationRunResult {
	result := replicationRunResult{Generation: pass.Generation, Outcomes: map[string]int{}}
	settings := *pass.Repository.Settings.Replication
	if settings.Mode == "push" {
		result.Failure = "replica_receives_pushes"
		return result
	}
	own := s.replicationIdentity(i.Tenant, pass.Repository.Name)
	credential, err := s.credential(i.Tenant, settings.Source)
	if err != nil {
		result.Failure = "upstream_credential_authority"
		return result
	}
	endpoint, err := upstream.New(settings.Source, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		result.Failure = "upstream_authority_failure"
		return result
	}
	defer endpoint.Close()
	limiter := replicationLimiter{rate: settings.BytesPerSecond, start: time.Now()}
	for pages := 0; pages < runPages && result.Bytes < replicationRunBytes; pages++ {
		page, failure := replicationPage(ctx, endpoint, pass.Cursor, pageSize)
		if failure == "" && page.Source == own {
			failure = "replication_loop"
		}
		// Refuse a looping page before applying any of it.
		for _, e := range page.Entries {
			for _, hop := range e.Origin {
				if failure == "" && hop.Source == own {
					failure = "replication_loop"
				}
			}
		}
		if failure != "" {
			result.Failure = failure
			return result
		}
		for _, e := range page.Entries {
			hop := store.ReplicationHop{Feed: settings.Source.URL, Source: page.Source}
			if failure := s.replicateEntry(ctx, i, pass, endpoint, &limiter, hop, own, e, &result); failure != "" {
				result.Failure = failure
				return result
			}
		}
		if failure := s.applyDeferred(ctx, i, pass, &result); failure != "" {
			result.Failure = failure
			return result
		}
		next := pass.Cursor
		if len(page.Entries) > 0 {
			next = page.Entries[len(page.Entries)-1].Path
		}
		if !page.More {
			// Manifests whose referenced manifests never arrived wait for a
			// later pass; the count shows them.
			if len(result.deferred) > 0 {
				result.Outcomes["deferred"] += len(result.deferred)
				result.deferred = nil
			}
			if pass.Repository.Format == "npm" || pass.Repository.Format == "oci" {
				if failure := s.replicateTags(ctx, i, pass, endpoint, &result); failure != "" {
					result.Failure = failure
					return result
				}
			}
			if settings.Deletion == "mirror" {
				if failure := s.withdrawStale(ctx, i, pass, &result); failure != "" {
					result.Failure = failure
					return result
				}
			}
			if err := s.DB.AdvanceReplicationPass(ctx, i, pass, next, true); err != nil {
				result.Failure = replicationStoreFailure(err)
				return result
			}
			result.Complete, result.Cursor = true, ""
			return result
		}
		if err := s.DB.AdvanceReplicationPass(ctx, i, pass, next, false); err != nil {
			result.Failure = replicationStoreFailure(err)
			return result
		}
		result.Cursor = next
	}
	return result
}

type replicationFeedPage struct {
	Entries []store.ReplicationEntry `json:"entries"`
	More    bool                     `json:"more"`
	Source  string                   `json:"source"`
}

// replicationPage reads and checks one page of the source feed: entries in
// strictly increasing path order after the cursor, each well formed.
func replicationPage(ctx context.Context, endpoint *upstream.Endpoint, after string, size int) (replicationFeedPage, string) {
	query := url.Values{"limit": {strconv.Itoa(size)}}
	if after != "" {
		query.Set("after", after)
	}
	response, err := endpoint.GetQuery(ctx, "entries", query)
	if err != nil {
		return replicationFeedPage{}, cargoTransportFailure(err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode >= 500:
		return replicationFeedPage{}, "transient_upstream_failure"
	case response.StatusCode != http.StatusOK:
		return replicationFeedPage{}, "upstream_rejected_request"
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, replicationPageBytes+1))
	if err != nil || len(body) > replicationPageBytes {
		return replicationFeedPage{}, "upstream_metadata_budget"
	}
	var page replicationFeedPage
	if json.Unmarshal(body, &page) != nil {
		return replicationFeedPage{}, "upstream_metadata_invalid"
	}
	if failure := validateFeedPage(page, after, size); failure != "" {
		return replicationFeedPage{}, failure
	}
	return page, ""
}

// validateFeedPage checks a feed page: a source identity, at most size
// entries in strictly increasing path order after the cursor, each well
// formed.
func validateFeedPage(page replicationFeedPage, after string, size int) string {
	if !replicationDigest.MatchString(page.Source) || len(page.Entries) > size || page.More && len(page.Entries) == 0 {
		return "upstream_metadata_invalid"
	}
	previous := after
	for _, e := range page.Entries {
		valid := ValidPath(e.Path) && e.Path > previous && len(e.Origin) < store.ReplicationOriginHops
		switch e.State {
		case "present":
			valid = valid && replicationDigest.MatchString(e.Digest) && e.Size >= 0 && e.Size <= replicationEntryBytes && e.MediaType != "" &&
				len(e.MediaType) <= 256 && json.Valid(e.Metadata)
		case "withdrawn":
			valid = valid && (e.Reason == "policy" || e.Reason == "deleted")
		default:
			valid = false
		}
		if !valid {
			return "upstream_metadata_invalid"
		}
		previous = e.Path
	}
	return ""
}

func (s *Server) replicateEntry(ctx context.Context, i store.Identity, pass *store.ReplicationPass, endpoint *upstream.Endpoint, limiter *replicationLimiter,
	via store.ReplicationHop, own string, e store.ReplicationEntry, result *replicationRunResult) string {
	for _, hop := range e.Origin {
		if hop.Source == own {
			return "replication_loop"
		}
	}
	origin := append(append([]store.ReplicationHop(nil), e.Origin...), via)
	var staged *blob.Object
	if e.State == "present" && !store.ValidReplicationEntry(pass.Repository, e) {
		return "upstream_metadata_invalid"
	}
	if e.State == "present" {
		local, err := s.DB.ReplicationHolds(ctx, i, *pass, e.Path)
		if err != nil {
			return replicationStoreFailure(err)
		}
		adopt := false
		if local.Exists && local.Digest != e.Digest && !local.Deleted && !local.Held {
			if adopt, err = s.DB.ReplicationAdopts(ctx, i, *pass, e.Path, local.Digest, e.Digest); err != nil {
				return replicationStoreFailure(err)
			}
		}
		if !local.Exists || adopt {
			object, failure := s.replicationFetch(ctx, i, endpoint, limiter, e)
			if failure == "" {
				failure = s.replicationDerive(ctx, i, pass.Repository, &e, object)
			}
			if failure != "" {
				return failure
			}
			staged = &object
			result.Bytes += object.Size
		}
	}
	outcome, err := s.DB.ApplyReplicationEntry(ctx, i, *pass, e, origin, staged)
	if err != nil {
		return replicationStoreFailure(err)
	}
	if outcome == "deferred" {
		if len(result.deferred) >= replicationDeferredLimit {
			return "replication_deferred_budget"
		}
		result.deferred = append(result.deferred, deferredReplicationEntry{entry: e, origin: origin, staged: staged})
		return ""
	}
	result.Outcomes[outcome]++
	return ""
}

// replicationDeferredLimit bounds the manifests one pass holds back for
// their referenced manifests.
const replicationDeferredLimit = 4096

// deferredReplicationEntry is a verified entry held back until the manifests
// it references are present; its bytes stay staged.
type deferredReplicationEntry struct {
	entry  store.ReplicationEntry
	origin []store.ReplicationHop
	staged *blob.Object
}

// applyDeferred retries held-back entries until a round applies none of
// them; those still waiting stay held for a later round or pass.
func (s *Server) applyDeferred(ctx context.Context, i store.Identity, pass *store.ReplicationPass, result *replicationRunResult) string {
	for progress := true; progress && len(result.deferred) > 0; {
		progress = false
		waiting := result.deferred[:0]
		for _, d := range result.deferred {
			outcome, err := s.DB.ApplyReplicationEntry(ctx, i, *pass, d.entry, d.origin, d.staged)
			if err != nil {
				return replicationStoreFailure(err)
			}
			if outcome == "deferred" {
				waiting = append(waiting, d)
				continue
			}
			result.Outcomes[outcome]++
			progress = true
		}
		result.deferred = waiting
	}
	return ""
}

// replicationFetch stages one entry's bytes under its digest and size, so
// bytes that do not verify never commit.
func (s *Server) replicationFetch(ctx context.Context, i store.Identity, endpoint *upstream.Endpoint, limiter *replicationLimiter, e store.ReplicationEntry) (blob.Object, string) {
	response, err := endpoint.GetQuery(ctx, "content", url.Values{"path": {e.Path}})
	if err != nil {
		return blob.Object{}, cargoTransportFailure(err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode >= 500:
		return blob.Object{}, "transient_upstream_failure"
	case response.StatusCode != http.StatusOK:
		return blob.Object{}, "upstream_rejected_request"
	case !cargoIdentityEncoding(response):
		return blob.Object{}, "unexpected_upstream_encoding"
	case response.ContentLength >= 0 && response.ContentLength != e.Size:
		return blob.Object{}, "upstream_integrity_failure"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, limiter.reader(ctx, io.LimitReader(response.Body, e.Size+1)), e.Digest, e.Size)
	switch {
	case errors.Is(err, blob.ErrDigest), errors.Is(err, blob.ErrIntegrity), errors.Is(err, blob.ErrLength):
		return blob.Object{}, "upstream_integrity_failure"
	case errors.Is(err, blob.ErrLimit):
		return blob.Object{}, "upstream_object_budget"
	case err != nil:
		return blob.Object{}, "upstream_transfer_failure"
	}
	return object, ""
}

// replicationDerive recomputes format metadata a replica must not take on
// trust from its source: an OCI manifest's descriptors come from the staged
// manifest bytes, parsed as a pushed manifest is.
func (s *Server) replicationDerive(ctx context.Context, i store.Identity, repo store.Repository, e *store.ReplicationEntry, object blob.Object) string {
	if repo.Format == "composer" {
		return s.replicationDeriveComposer(ctx, i, e, object)
	}
	if repo.Format == "go" {
		return s.replicationDeriveGo(ctx, i, e, object)
	}
	if repo.Format == "nuget" {
		return s.replicationDeriveNuGet(ctx, i, e, object)
	}
	if repo.Format == "cran" {
		return s.replicationDeriveCRAN(ctx, i, e, object)
	}
	if repo.Format == store.BazelFormat {
		return s.replicationDeriveBazel(ctx, i, e, object)
	}
	if repo.Format == store.PuppetFormat {
		return s.replicationDerivePuppet(ctx, i, e, object)
	}
	if repo.Format == store.ChefFormat {
		return s.replicationDeriveChef(ctx, i, e, object)
	}
	if repo.Format == store.RubyGemsFormat {
		return s.replicationDeriveRubyGems(ctx, i, repo, e, object)
	}
	if repo.Format == store.CocoaPodsFormat {
		return s.replicationDeriveCocoaPods(ctx, i, e, object)
	}
	if repo.Format == store.RPMFormat {
		return s.replicationDeriveRPM(ctx, i, e, object)
	}
	if repo.Format == "apt" {
		return s.replicationDeriveDebian(ctx, i, repo, e, object)
	}
	if repo.Format == store.APKFormat {
		return s.replicationDeriveAPK(ctx, i, e, object)
	}
	if repo.Format == store.OPKGFormat {
		return s.replicationDeriveOPKG(ctx, i, e, object)
	}
	if repo.Format == store.VagrantFormat {
		return s.replicationDeriveVagrant(ctx, i, e, object)
	}
	if repo.Format == store.NixFormat {
		return s.replicationDeriveNix(ctx, i, e, object)
	}
	if repo.Format == store.HexFormat {
		return s.replicationDeriveHex(ctx, i, repo, e, object)
	}
	if repo.Format == store.P2Format {
		return s.replicationDeriveP2(ctx, i, e, object)
	}
	if repo.Format == store.BowerFormat {
		return s.replicationDeriveBower(ctx, i, e, object)
	}
	if repo.Format == store.AgentPluginsFormat {
		return s.replicationDeriveAgentPlugin(ctx, i, e, object)
	}
	if repo.Format == store.VSIXFormat {
		return s.replicationDeriveVSIX(ctx, i, e, object)
	}
	if repo.Format == store.JetBrainsFormat {
		return s.replicationDeriveJetBrains(ctx, i, e, object)
	}
	if repo.Format == store.SkillsFormat {
		return s.replicationDeriveSkills(ctx, i, e, object)
	}
	if repo.Format == store.VCSFormat {
		return s.replicationDeriveVCS(ctx, i, e, object)
	}
	image, manifest := store.OCIManifestImage(e.Path)
	if repo.Format != "oci" || !manifest {
		return ""
	}
	if object.Size > ociManifestBytes {
		return "upstream_metadata_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	data, err := io.ReadAll(io.LimitReader(file, ociManifestBytes+1))
	file.Close()
	if err != nil {
		return "upstream_integrity_failure"
	}
	parsed, err := parseOCIManifest(data, e.MediaType)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	if e.Metadata, err = json.Marshal(parsed.metadata(image)); err != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}

// replicationDeriveComposer rebuilds Composer metadata from the archive the
// replica verified, as a hosted upload would: the source's claims about
// composer.json and the SHA-1 are never trusted.
func (s *Server) replicationDeriveComposer(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	coordinate, ok := composer.ParseDistribution(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	if object.Size > composer.UploadBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	hash := crypt.CompatibilityHash("sha1")
	if _, err := io.Copy(hash, io.NewSectionReader(file, 0, object.Size)); err != nil {
		return "upstream_integrity_failure"
	}
	meta, err := composer.Inspect(ctx, file, object.Size, coordinate)
	if err != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.ComposerPackage{Package: meta, SHA1: hex.EncodeToString(hash.Sum(nil)), Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.ComposerMedia
	return ""
}

// replicationDeriveChef inspects a verified cookbook archive as a hosted
// upload would and records its own metadata.json.
func (s *Server) replicationDeriveChef(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	c, ok := chefcb.ParseArchivePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	if object.Size > chefcb.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	document, err := chefcb.Inspect(ctx, file, c)
	file.Close()
	if err != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.ChefCookbook{Metadata: document, Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.ChefArchiveMedia
	return ""
}

// replicationDeriveRubyGems applies a replica's own RubyGems signature policy
// (ADR 0218): with roots, the replica inspects the gem it fetched and records
// its signatures as they verify under its roots, never the source's record,
// refusing the entry as a proxy refuses an upstream gem. Without roots the
// source's metadata is kept, as before.
func (s *Server) replicationDeriveRubyGems(ctx context.Context, i store.Identity, repo store.Repository, e *store.ReplicationEntry, object blob.Object) string {
	if policy := repo.Settings.SignaturePolicy; policy == nil || len(policy.RubyGemsCertificates) == 0 {
		return ""
	}
	if object.Size > rubygem.MaxGemBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	spec, signed, err := rubygem.InspectSigned(ctx, file, object.Size)
	file.Close()
	if err != nil || spec.GemPath() != e.Path {
		return "upstream_archive_invalid"
	}
	signature, err := rubyGemsSignature(repo, signed, time.Now())
	switch {
	case errors.Is(err, errRubyGemsSignatureRequired):
		return "upstream_signature_required"
	case err != nil:
		return "upstream_signature_invalid"
	}
	if e.Metadata, err = json.Marshal(store.RubyGem{Spec: spec, Validated: true, Signature: signature}); err != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}

// replicationDeriveCocoaPods checks a verified pod archive or JSON podspec
// as a hosted upload would and records its own metadata.
func (s *Server) replicationDeriveCocoaPods(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	c, kind, ok := podspec.ParsePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	limit, media := int64(podspec.MaxArchiveBytes), store.PodArchiveMedia
	if kind == "spec" {
		limit, media = podspec.MaxSpecBytes, store.PodSpecMedia
	}
	if object.Size > limit {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	metadata := store.PodArtifact{Validated: true}
	if kind == "archive" {
		if podspec.InspectArchive(ctx, file) != nil {
			return "upstream_archive_invalid"
		}
	} else {
		raw, err := io.ReadAll(io.LimitReader(file, podspec.MaxSpecBytes+1))
		if err != nil {
			return "upstream_integrity_failure"
		}
		if _, err := podspec.CheckSpec(raw, c); err != nil {
			return "upstream_metadata_invalid"
		}
		metadata.Spec = raw
	}
	if e.Metadata, err = json.Marshal(metadata); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = media
	return ""
}

// replicationDerivePuppet inspects a verified release archive as a hosted
// upload would and recomputes its metadata document and MD5.
func (s *Server) replicationDerivePuppet(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	c, ok := puppetmod.ParseFilePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	if object.Size > puppetmod.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	checksum := crypt.CompatibilityHash("md5")
	if _, err := io.Copy(checksum, io.NewSectionReader(file, 0, object.Size)); err != nil {
		return "upstream_integrity_failure"
	}
	document, err := puppetmod.Inspect(ctx, io.NewSectionReader(file, 0, object.Size), c)
	if err != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.PuppetRelease{Metadata: document, MD5: hex.EncodeToString(checksum.Sum(nil)), Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.PuppetArchiveMedia
	return ""
}

// replicationDeriveBazel inspects a verified module archive as a hosted
// upload would and records its own MODULE.bazel and strip prefix.
func (s *Server) replicationDeriveBazel(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	// A patch is checked as an upload is (ADR 0211).
	if _, _, ok := bazelreg.ParsePatchPath(e.Path); ok {
		if object.Size > bazelreg.MaxPatchBytes {
			return "upstream_metadata_budget"
		}
		body, err := s.readSmallArtifact(ctx, i.Tenant, store.Artifact{Digest: object.Digest, Size: object.Size}, bazelreg.MaxPatchBytes)
		if err != nil {
			return "upstream_integrity_failure"
		}
		if bazelreg.InspectPatch(body) != nil {
			return "upstream_archive_invalid"
		}
		e.MediaType = store.BazelPatchMedia
		if _, err := store.ValidateBazelPatchArtifact(store.Artifact{Path: e.Path, Digest: object.Digest, Size: object.Size, MediaType: e.MediaType, Metadata: e.Metadata}); err != nil {
			return "upstream_metadata_invalid"
		}
		return ""
	}
	c, ok := bazelreg.ParseArchivePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	// The source's sealed patches travel with the archive: the replica
	// serves the version only once it holds each with the sealed bytes.
	var sealed store.BazelModule
	if json.Unmarshal(e.Metadata, &sealed) != nil {
		return "upstream_metadata_invalid"
	}
	if object.Size > bazelreg.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	module, err := bazelreg.Inspect(ctx, file, c)
	file.Close()
	if err != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.BazelModule{Name: c.Name, Version: c.Version, ModuleFile: string(module.ModuleFile), StripPrefix: module.StripPrefix, Validated: true,
		Patches: sealed.Patches, PatchStrip: sealed.PatchStrip}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.BazelArchiveMedia
	if _, err := store.ValidateBazelArtifact(store.Artifact{Path: e.Path, Digest: object.Digest, Size: object.Size, MediaType: e.MediaType, Metadata: e.Metadata}); err != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}

// replicationDeriveCRAN inspects a verified source or binary archive as a
// hosted upload would and recomputes its DESCRIPTION metadata and MD5.
func (s *Server) replicationDeriveCRAN(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	if object.Size > cran.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	media := store.CRANMedia
	coordinate, source := cran.ParsePath(e.Path)
	var channel cran.BinaryChannel
	if !source {
		var ok bool
		if channel, coordinate, ok = cran.ParseBinaryPath(e.Path); !ok {
			return "upstream_metadata_invalid"
		}
		media = channel.MediaType()
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	checksum := crypt.CompatibilityHash("md5")
	if _, err := io.Copy(checksum, io.NewSectionReader(file, 0, object.Size)); err != nil {
		return "upstream_integrity_failure"
	}
	var metadata cran.Package
	var built string
	if source {
		metadata, err = cran.Inspect(ctx, file, object.Size, coordinate)
	} else {
		metadata, built, err = cran.InspectBinary(ctx, file, object.Size, channel, coordinate)
	}
	if err != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.CRANPackage{Description: metadata, MD5: hex.EncodeToString(checksum.Sum(nil)), Validated: true, Built: built}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = media
	return ""
}

// replicationDeriveNuGet inspects a verified package as a hosted push would
// and rebuilds its manifest binding and catalog. Only the listing state, which
// the source may change after publication, is taken from the source.
func (s *Server) replicationDeriveNuGet(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	var claimed store.NuGetPackage
	if len(e.Metadata) > store.MaxNuGetMetadataBytes || json.Unmarshal(e.Metadata, &claimed) != nil {
		return "upstream_metadata_invalid"
	}
	if object.Size > s.NuGetUploadBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	inspected, err := nuget.InspectArchive(ctx, file, object.Size, nuget.ArchiveLimits{CompressedBytes: s.NuGetUploadBytes, ExpandedBytes: s.NuGetExpandedBytes,
		DirectoryBytes: 16 << 20, Files: s.NuGetFileLimit})
	file.Close()
	if err != nil {
		return "upstream_archive_invalid"
	}
	id, err := nuget.IDKey(inspected.Identity.ID)
	if err != nil {
		return "upstream_archive_invalid"
	}
	catalog, err := nuget.BuildCatalog(ctx, inspected.Nuspec)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	m := store.NuGetPackage{ID: inspected.Identity.ID, IDKey: id, IDProfile: nuget.IDKeyProfile, RawVersion: inspected.Identity.RawVersion, VersionKey: inspected.Identity.VersionKey,
		NuspecPath: inspected.NuspecPath, Nuspec: inspected.Nuspec, NuspecSHA256: crypt.Digest(inspected.Nuspec), Validated: true, Listed: claimed.Listed}
	if store.NuGetPath(id, m.VersionKey) != e.Path {
		return "upstream_metadata_invalid"
	}
	catalog.SourceSHA = m.NuspecSHA256
	m.Catalog = &catalog
	if e.Metadata, err = json.Marshal(m); err != nil || len(e.Metadata) > store.MaxNuGetMetadataBytes-8192 {
		return "upstream_metadata_budget"
	}
	e.MediaType = "application/octet-stream"
	return ""
}

// replicationDeriveGo repeats a hosted upload's checks on a verified
// representation: the ZIP must be a valid module archive whose root go.mod is
// the bundle's go.mod, and the info must be the canonical document for its
// timestamp. The bundle's three digests then bind the representations.
func (s *Server) replicationDeriveGo(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	metadata, err := store.ValidateGoModuleArtifact(store.Artifact{Path: e.Path, Digest: object.Digest, Size: object.Size, MediaType: e.MediaType, Metadata: e.Metadata})
	if err != nil {
		return "upstream_metadata_invalid"
	}
	request, err := gomodule.ParseRequest(e.Path)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	if request.Operation == "mod" {
		return ""
	}
	limit := s.GoModuleUploadBytes
	if request.Operation == "info" {
		limit = 4096
	}
	if object.Size > limit {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if request.Operation == "zip" {
		inspected, err := gomodule.InspectArchive(ctx, file, object.Size, request.Coordinate, ziparchive.Limits{CompressedBytes: s.GoModuleUploadBytes,
			ExpandedBytes: s.GoModuleExpandedBytes, DirectoryBytes: s.GoModuleDirectoryBytes, Files: s.GoModuleFileLimit})
		if err != nil || crypt.Digest(inspected.GoMod) != metadata.Digests["mod"] {
			return "upstream_archive_invalid"
		}
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "upstream_integrity_failure"
	}
	var info gomodule.Info
	if json.Unmarshal(data, &info) != nil {
		return "upstream_metadata_invalid"
	}
	canonical, err := gomodule.VersionInfo(request.Coordinate, info.Time.Format(time.RFC3339Nano))
	if err != nil || !bytes.Equal(canonical, data) {
		return "upstream_metadata_invalid"
	}
	return ""
}

// withdrawStale withdraws, after a complete listing, every replicated path
// the source no longer lists.
func (s *Server) withdrawStale(ctx context.Context, i store.Identity, pass *store.ReplicationPass, result *replicationRunResult) string {
	after := ""
	for {
		paths, err := s.DB.StaleReplicationPaths(ctx, i, *pass, after, replicationStaleBatch)
		if err != nil {
			return replicationStoreFailure(err)
		}
		for _, p := range paths {
			outcome, err := s.DB.ApplyReplicationEntry(ctx, i, *pass, store.ReplicationEntry{Path: p, State: "withdrawn", Reason: "deleted"},
				[]store.ReplicationHop{{Feed: pass.Repository.Settings.Replication.Source.URL, Source: strings.Repeat("0", 64)}}, nil)
			if err != nil {
				return replicationStoreFailure(err)
			}
			result.Outcomes[outcome]++
		}
		if len(paths) < replicationStaleBatch {
			return ""
		}
		after = paths[len(paths)-1]
	}
}

// replicateTags sets a replica's npm dist-tags to the source's after a
// complete listing, skipping tags whose version the replica does not hold,
// and removes tags the source no longer has.
func (s *Server) replicateTags(ctx context.Context, i store.Identity, pass *store.ReplicationPass, endpoint *upstream.Endpoint, result *replicationRunResult) string {
	keep := map[string]bool{}
	after := ""
	for {
		query := url.Values{"limit": {strconv.Itoa(store.ReplicationPageLimit)}}
		if after != "" {
			query.Set("after", after)
		}
		response, err := endpoint.GetQuery(ctx, "state", query)
		if err != nil {
			return cargoTransportFailure(err)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, replicationPageBytes+1))
		response.Body.Close()
		switch {
		case response.StatusCode >= 500:
			return "transient_upstream_failure"
		case response.StatusCode != http.StatusOK:
			return "upstream_rejected_request"
		case err != nil || len(body) > replicationPageBytes:
			return "upstream_metadata_budget"
		}
		var page struct {
			Tags []store.ReplicationTag `json:"tags"`
			More bool                   `json:"more"`
			Next string                 `json:"next"`
		}
		if json.Unmarshal(body, &page) != nil || len(page.Tags) > store.ReplicationPageLimit || page.More && (page.Next == "" || page.Next <= after) {
			return "upstream_metadata_invalid"
		}
		for _, t := range page.Tags {
			if !store.ValidReplicationTag(t) {
				return "upstream_metadata_invalid"
			}
			keep[store.ReplicationTagKey(t)] = true
		}
		if len(keep) > store.ReplicationTagLimit {
			return "upstream_metadata_budget"
		}
		applied, err := s.DB.ApplyReplicationTags(ctx, i, *pass, page.Tags)
		if err != nil {
			return replicationStoreFailure(err)
		}
		result.Outcomes["tags"] += applied
		if !page.More {
			break
		}
		after = page.Next
	}
	removed, err := s.DB.PruneReplicationTags(ctx, i, *pass, keep)
	if err != nil {
		return replicationStoreFailure(err)
	}
	result.Outcomes["tags_removed"] += removed
	return ""
}

func replicationStoreFailure(err error) string {
	switch {
	case errors.Is(err, store.ErrLeaseLost):
		return "replication_lease_lost"
	case errors.Is(err, store.ErrHeld):
		return "replication_hold"
	default:
		return "replication_store_failure"
	}
}

// replicationLimiter paces reads to a configured byte rate.
type replicationLimiter struct {
	rate  int64
	start time.Time
	read  int64
}

func (l *replicationLimiter) reader(ctx context.Context, r io.Reader) io.Reader {
	if l.rate <= 0 {
		return r
	}
	return limitedReader{ctx: ctx, r: r, l: l}
}

type limitedReader struct {
	ctx context.Context
	r   io.Reader
	l   *replicationLimiter
}

func (lr limitedReader) Read(p []byte) (int, error) {
	if int64(len(p)) > lr.l.rate {
		p = p[:lr.l.rate]
	}
	n, err := lr.r.Read(p)
	lr.l.read += int64(n)
	due := lr.l.start.Add(time.Duration(float64(lr.l.read) / float64(lr.l.rate) * float64(time.Second)))
	if wait := time.Until(due); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-lr.ctx.Done():
			timer.Stop()
			return n, lr.ctx.Err()
		case <-timer.C:
		}
	}
	return n, err
}

// replicationDeriveRPM reads a verified package's header as a hosted upload
// would and renders its own repodata; the source's metadata is not trusted.
func (s *Server) replicationDeriveRPM(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	if store.IsRPMRepodataFile(e.Path) {
		return s.replicationDeriveRPMRepodata(ctx, i, e, object)
	}
	if !rpm.ValidLocation(e.Path) {
		return "upstream_metadata_invalid"
	}
	if object.Size > rpm.MaxPackageBytes {
		return "upstream_archive_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	pkg, err := rpm.Inspect(file, object.Size)
	file.Close()
	if err != nil || pkg.Location() != e.Path {
		return "upstream_archive_invalid"
	}
	// The replica renders the package from its own reading of the header,
	// keeping only the source's publication time, so the same packages
	// render the same repodata on both sides.
	published := time.Now().Unix()
	var source store.RPMPackage
	if json.Unmarshal(e.Metadata, &source) == nil {
		if t, ok := source.Fragments.FileTime(); ok && t <= published+86400 {
			published = t
		}
	}
	if e.Metadata, err = json.Marshal(store.RPMPackage{NEVRA: pkg.NEVRA(), Fragments: pkg.Render(object.Digest, object.Size, published), Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.RPMMedia
	return ""
}

// replicationDeriveDebian inspects a verified package's control file, or
// parses a verified InRelease against the replica's distribution, as a
// hosted publication would. The replica serves the InRelease only while its
// own index matches the signed digests.
func (s *Server) replicationDeriveDebian(ctx context.Context, i store.Identity, repo store.Repository, e *store.ReplicationEntry, object blob.Object) string {
	distribution := repo.Settings.DebianDistribution
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if e.Path == distribution.ReleasePath() {
		if object.Size > debian.MaxReleaseBytes {
			return "upstream_metadata_budget"
		}
		raw, err := io.ReadAll(io.LimitReader(file, debian.MaxReleaseBytes+1))
		if err != nil {
			return "upstream_integrity_failure"
		}
		release, err := debian.ParseInRelease(raw, distribution)
		if err != nil {
			return "upstream_metadata_invalid"
		}
		if e.Metadata, err = json.Marshal(release); err != nil {
			return "upstream_metadata_invalid"
		}
		e.MediaType = store.DebianReleaseMedia
		return ""
	}
	if !debian.ValidPoolPath(e.Path) || object.Size > debian.MaxArchiveBytes {
		return "upstream_archive_invalid"
	}
	control, err := debian.Inspect(ctx, file, object.Size)
	if err != nil || control.PoolPath() != e.Path || !distribution.SupportsArchitecture(control.Architecture) {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.DebianPackage{Control: []byte(control.Stanza), Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.DebianMedia
	return ""
}

// replicationDeriveAPK reads a verified package's control member, or a
// verified signed index's structure, as a hosted publication would. The
// replica serves the signed index only while its own index matches it.
func (s *Server) replicationDeriveAPK(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if _, index := store.ParseAPKIndexPath(e.Path); index {
		if object.Size > apk.MaxIndexBytes {
			return "upstream_metadata_budget"
		}
		raw, err := io.ReadAll(io.LimitReader(file, apk.MaxIndexBytes+1))
		if err != nil {
			return "upstream_integrity_failure"
		}
		unsigned, err := apk.SplitSigned(raw)
		if err != nil {
			return "upstream_metadata_invalid"
		}
		if e.Metadata, err = json.Marshal(store.APKSignedIndex{UnsignedSHA256: crypt.Digest(unsigned), UnsignedSize: int64(len(unsigned)), Validated: true}); err != nil {
			return "upstream_metadata_invalid"
		}
		e.MediaType = store.APKIndexMedia
		return ""
	}
	pkg, err := apk.Inspect(file, object.Size)
	if err != nil || pkg.Path() != e.Path {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.APKPackage{Stanza: pkg.Stanza(), Arch: pkg.Arch, Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.APKMedia
	return ""
}

// replicationDeriveOPKG inspects a verified package's control file as a
// hosted publication would. A Packages.sig keeps the source's recorded
// binding after its shape is checked; the replica serves it only while its
// own Packages matches that binding, and opkg verifies the signature.
func (s *Server) replicationDeriveOPKG(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if e.Path == store.OPKGSignaturePath {
		raw, err := io.ReadAll(io.LimitReader(file, opkg.MaxSignatureBytes+1))
		if err != nil || !opkg.ValidSignature(raw) {
			return "upstream_metadata_invalid"
		}
		e.MediaType = store.OPKGSignatureMedia
		return ""
	}
	pkg, err := opkg.Inspect(file, object.Size)
	if err != nil || pkg.FileName() != e.Path {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = opkgMetadata(pkg); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.OPKGMedia
	return ""
}

// replicationDeriveVagrant checks a verified box's metadata.json as a
// hosted publication would.
func (s *Server) replicationDeriveVagrant(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	c, ok := vagrant.ParsePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if vagrant.Inspect(file, object.Size, c.Provider) != nil {
		return "upstream_archive_invalid"
	}
	if e.Metadata, err = json.Marshal(store.VagrantBox{Provider: c.Provider, Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.VagrantMedia
	return ""
}

// replicationDeriveNix re-reads a verified .narinfo, or requires a NAR to
// have the SHA-256 its name encodes, as a hosted upload would.
func (s *Server) replicationDeriveNix(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	if digest, ok := nix.NarDigest(e.Path); ok {
		if object.Digest != digest {
			return "upstream_integrity_failure"
		}
		e.Metadata, e.MediaType = []byte(`{}`), store.NixNarMedia
		return ""
	}
	hash, ok := nix.NarInfoPath(e.Path)
	if !ok || object.Size > nix.MaxNarInfoBytes {
		return "upstream_metadata_invalid"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	raw, err := io.ReadAll(io.LimitReader(file, nix.MaxNarInfoBytes+1))
	file.Close()
	info, perr := nix.ParseNarInfo(raw)
	if err != nil || perr != nil || info.HashPart != hash || len(info.Signatures) == 0 {
		return "upstream_metadata_invalid"
	}
	if e.Metadata, err = json.Marshal(store.NixInfo{StorePath: info.StorePath, NarPath: info.URL, FileSHA256: info.FileSHA256, Validated: true,
		References: append([]string{}, info.References...)}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.NixInfoMedia
	return ""
}

// replicationDeriveRPMRepodata reads a replicated signing key as a
// publication would, and keeps a signature's binding to the repomd.xml it
// signs: the replica renders its own repodata and serves the signature only
// while its own repomd.xml is that one, so in practice its administrator
// signs the replica's repodata.
func (s *Server) replicationDeriveRPMRepodata(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	if object.Size > crypt.MaxOpenPGPKeyBytes {
		return "upstream_metadata_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, crypt.MaxOpenPGPKeyBytes+1))
	if err != nil {
		return "upstream_integrity_failure"
	}
	if e.Path == store.RPMRepomdKeyPath {
		id, err := crypt.OpenPGPKeyID(raw)
		if err != nil {
			return "upstream_metadata_invalid"
		}
		if e.Metadata, err = json.Marshal(store.RPMRepomdKey{KeyID: id, Validated: true}); err != nil {
			return "upstream_metadata_invalid"
		}
		e.MediaType = store.RPMKeyMedia
		return ""
	}
	var binding store.RPMRepomdSignature
	if len(raw) > crypt.MaxOpenPGPSignatureBytes || json.Unmarshal(e.Metadata, &binding) != nil || binding.RepomdSHA256 == "" || binding.KeyID == "" {
		return "upstream_metadata_invalid"
	}
	if e.Metadata, err = json.Marshal(store.RPMRepomdSignature{RepomdSHA256: binding.RepomdSHA256, KeyID: binding.KeyID, Validated: true}); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.RPMSignatureMedia
	return ""
}
