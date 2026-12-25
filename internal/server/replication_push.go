// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Push replication (ADR 0109): a source repository submits its feed, page by
// page, to a push replica's ingest API and uploads only the bytes the replica
// lacks. The replica applies the same verification, conflict, tombstone and
// loop rules as a pull pass, and advances its cursor past a page only once
// it holds every entry in it.

// replicationRefusal bounds a target's refusal code before it is recorded.
var replicationRefusal = regexp.MustCompile(`^[a-z_]{1,64}$`)

const (
	replicationIngestBytes = 16 << 20
	replicationPushPage    = 100
	replicationPushMedia   = "application/json"
)

// replicationIngestRequest is one call of a push source.
type replicationIngestRequest struct {
	Token   string                   `json:"token"`
	Begin   bool                     `json:"begin"`
	Advance bool                     `json:"advance"`
	End     bool                     `json:"end"`
	Failure string                   `json:"failure"`
	After   string                   `json:"after"`
	Source  string                   `json:"source"`
	Entries []store.ReplicationEntry `json:"entries"`
	More    bool                     `json:"more"`
	// A tag page carries the source's npm dist-tags or OCI tags ordered
	// after TagAfter, once every entry has been pushed.
	TagPage  bool                   `json:"tag_page"`
	TagAfter store.ReplicationTag   `json:"tag_after"`
	Tags     []store.ReplicationTag `json:"tags"`
}

type replicationIngestResponse struct {
	Token      string         `json:"token,omitempty"`
	Generation int64          `json:"generation,omitempty"`
	Cursor     string         `json:"cursor"`
	Need       []string       `json:"need,omitempty"`
	Outcomes   map[string]int `json:"outcomes,omitempty"`
	Complete   bool           `json:"complete,omitempty"`
}

// replicationIngest serves a push source's begin, page, advance and end calls.
func (s *Server) replicationIngest(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, replicationIngestBytes))
	var in replicationIngestRequest
	if err != nil || json.Unmarshal(raw, &in) != nil {
		fail(w, 400, "invalid_replication_ingest", "Send one bounded JSON ingest call.")
		return
	}
	ctx := r.Context()
	if in.Begin {
		token, err := crypt.Token()
		if err != nil {
			respondErr(w, err)
			return
		}
		pass, err := s.DB.AcquireReplicationPass(ctx, i, repo, token, replicationLease)
		if err == nil && pass.Repository.Settings.Replication.Mode != "push" {
			_ = s.DB.ReleaseReplicationPass(ctx, i, pass, "")
			err = store.ErrConflict
		}
		if err == nil {
			// An interrupted push resends its last page from the cursor.
			err = s.DB.SetReplicationPending(ctx, i, pass, nil)
		}
		if replicationBusy(w, err) {
			return
		}
		writeJSON(w, 200, replicationIngestResponse{Token: token, Generation: pass.Generation, Cursor: pass.Cursor})
		return
	}
	pass, err := s.DB.ResumeReplicationPass(ctx, i, repo, in.Token, replicationLease)
	if err == nil && pass.Repository.Settings.Replication.Mode != "push" {
		err = store.ErrConflict
	}
	if replicationBusy(w, err) {
		return
	}
	switch {
	case in.End:
		failure := in.Failure
		if len(failure) > 100 {
			failure = failure[:100]
		}
		if err := s.DB.ReleaseReplicationPass(ctx, i, pass, failure); err != nil {
			respondErr(w, err)
			return
		}
		writeJSON(w, 200, replicationIngestResponse{Cursor: pass.Cursor})
	case in.Advance:
		s.replicationIngestAdvance(w, r, i, pass)
	case in.TagPage:
		s.replicationIngestTags(w, r, i, pass, in)
	default:
		s.replicationIngestPage(w, r, i, pass, in)
	}
}

func replicationBusy(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrBusy):
		w.Header().Set("Retry-After", "5")
		fail(w, 409, "replication_running", "Another replication run holds this replica; retry after it ends.")
	case errors.Is(err, store.ErrLeaseLost):
		fail(w, 409, "replication_lease_lost", "Begin a new push; the previous pass lease ended.")
	default:
		respondErr(w, err)
	}
	return true
}

func (s *Server) replicationIngestPage(w http.ResponseWriter, r *http.Request, i store.Identity, pass store.ReplicationPass, in replicationIngestRequest) {
	ctx := r.Context()
	own := s.replicationIdentity(i.Tenant, pass.Repository.Name)
	page := replicationFeedPage{Entries: in.Entries, More: in.More, Source: in.Source}
	failure := ""
	if in.After != pass.Cursor {
		failure = "replication_cursor_mismatch"
	} else if failure = validateFeedPage(page, in.After, store.ReplicationPageLimit); failure == "" && page.Source == own {
		failure = "replication_loop"
	}
	if failure != "" {
		fail(w, 409, failure, "Resend the page that follows the replica's cursor from a valid, loop-free source.")
		return
	}
	// Refuse a looping page before applying any of it.
	for _, e := range page.Entries {
		for _, hop := range e.Origin {
			if hop.Source == own {
				fail(w, 409, "replication_loop", "An entry already passed through this replica.")
				return
			}
		}
	}
	result := replicationRunResult{Outcomes: map[string]int{}}
	via := store.ReplicationHop{Feed: "push", Source: page.Source}
	pending := store.ReplicationPending{More: page.More, Source: page.Source, Last: pass.Cursor}
	var need []string
	for _, e := range page.Entries {
		pending.Last = e.Path
		if e.State == "present" {
			if !store.ValidReplicationEntry(pass.Repository, e) {
				fail(w, 422, "upstream_metadata_invalid", "An entry does not meet this repository format's publication rules.")
				return
			}
			local, err := s.DB.ReplicationHolds(ctx, i, pass, e.Path)
			if err != nil {
				respondErr(w, err)
				return
			}
			adopt := false
			if local.Exists && local.Digest != e.Digest && !local.Deleted && !local.Held {
				if adopt, err = s.DB.ReplicationAdopts(ctx, i, pass, e.Path, local.Digest, e.Digest); err != nil {
					respondErr(w, err)
					return
				}
			}
			if !local.Exists || adopt {
				pending.Entries = append(pending.Entries, e)
				need = append(need, e.Path)
				continue
			}
		}
		outcome, err := s.DB.ApplyReplicationEntry(ctx, i, pass, e, append(append([]store.ReplicationHop(nil), e.Origin...), via), nil)
		if err != nil {
			respondErr(w, err)
			return
		}
		result.Outcomes[outcome]++
	}
	if err := s.DB.SetReplicationPending(ctx, i, pass, &pending); err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, replicationIngestResponse{Cursor: pass.Cursor, Need: need, Outcomes: result.Outcomes})
}

// replicationIngestContent stages one needed entry's bytes under the pending
// page's digest and size, so bytes that do not verify never commit.
func (s *Server) replicationIngestContent(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 2 || len(values["token"]) != 1 || len(values["path"]) != 1 {
		fail(w, 400, "invalid_replication_content", "Send token and path.")
		return
	}
	ctx := r.Context()
	pass, err := s.DB.ResumeReplicationPass(ctx, i, repo, values.Get("token"), replicationLease)
	if replicationBusy(w, err) {
		return
	}
	pending, err := s.DB.ReplicationPendingPage(ctx, i, pass)
	if err != nil {
		respondErr(w, err)
		return
	}
	var entry *store.ReplicationEntry
	for n := 0; pending != nil && n < len(pending.Entries); n++ {
		if pending.Entries[n].Path == values.Get("path") {
			entry = &pending.Entries[n]
		}
	}
	if entry == nil {
		fail(w, 409, "replication_content_unexpected", "Upload only paths the last page reported as needed.")
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != entry.Size {
		fail(w, 422, "replication_integrity_failure", "Upload exactly the entry's size.")
		return
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, entry.Size), entry.Digest, entry.Size)
	switch {
	case errors.Is(err, blob.ErrDigest), errors.Is(err, blob.ErrIntegrity), errors.Is(err, blob.ErrLength):
		fail(w, 422, "replication_integrity_failure", "The bytes do not match the entry's digest and size.")
		return
	case err != nil:
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 422, "replication_integrity_failure", "Upload exactly the entry's size.")
			return
		}
		respondErr(w, err)
		return
	}
	if failure := s.replicationDerive(ctx, i, pass.Repository, entry, object); failure != "" {
		fail(w, 422, failure, "The pushed bytes do not form a valid entry for this repository format.")
		return
	}
	via := store.ReplicationHop{Feed: "push", Source: pending.Source}
	outcome, err := s.DB.ApplyReplicationEntry(ctx, i, pass, *entry, append(append([]store.ReplicationHop(nil), entry.Origin...), via), &object)
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"outcome": outcome})
}

// replicationIngestAdvance moves the cursor past the pending page once every
// entry in it is held, and ends the pass after the last page.
func (s *Server) replicationIngestAdvance(w http.ResponseWriter, r *http.Request, i store.Identity, pass store.ReplicationPass) {
	ctx := r.Context()
	pending, err := s.DB.ReplicationPendingPage(ctx, i, pass)
	if err != nil {
		respondErr(w, err)
		return
	}
	if pending == nil {
		fail(w, 409, "replication_page_missing", "Send a page before advancing.")
		return
	}
	result := replicationRunResult{Outcomes: map[string]int{}}
	// An OCI manifest whose bytes arrived before the manifests it references
	// was deferred; with the page's content in place, apply it now. One
	// still waiting for a later page's manifests is counted, and the next
	// pass delivers it.
	waiting, failure := s.retryStagedManifests(ctx, i, pass, *pending, &result)
	if failure != "" {
		fail(w, 503, failure, "Retry the advance.")
		return
	}
	for _, e := range pending.Entries {
		local, err := s.DB.ReplicationHolds(ctx, i, pass, e.Path)
		if err != nil {
			respondErr(w, err)
			return
		}
		if (!local.Exists || local.Digest != e.Digest) && !waiting[e.Path] {
			fail(w, 409, "replication_content_missing", "Upload every needed path before advancing.")
			return
		}
	}
	result.Outcomes["deferred"] += len(waiting)
	if result.Outcomes["deferred"] == 0 {
		delete(result.Outcomes, "deferred")
	}
	complete := !pending.More
	if complete && pass.Repository.Settings.Replication.Deletion == "mirror" {
		if failure := s.withdrawStale(ctx, i, &pass, &result); failure != "" {
			fail(w, 503, failure, "Retry the advance.")
			return
		}
	}
	if err := s.DB.AdvanceReplicationPass(ctx, i, &pass, pending.Last, complete); err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.SetReplicationPending(ctx, i, pass, nil); err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, replicationIngestResponse{Cursor: pass.Cursor, Complete: complete, Outcomes: result.Outcomes})
}

// retryStagedManifests applies a pending page's OCI manifests that are not
// yet held but whose exact bytes are staged, until a round applies none. It
// returns the paths still waiting for manifests outside the page.
func (s *Server) retryStagedManifests(ctx context.Context, i store.Identity, pass store.ReplicationPass, pending store.ReplicationPending, result *replicationRunResult) (map[string]bool, string) {
	waiting := map[string]bool{}
	if pass.Repository.Format != "oci" {
		return waiting, ""
	}
	var candidates []store.ReplicationEntry
	for _, e := range pending.Entries {
		if _, manifest := store.OCIManifestImage(e.Path); !manifest || e.State != "present" {
			continue
		}
		local, err := s.DB.ReplicationHolds(ctx, i, pass, e.Path)
		if err != nil {
			return nil, replicationStoreFailure(err)
		}
		if local.Exists {
			continue
		}
		file, err := s.Blobs.OpenVerified(ctx, i.Tenant, e.Digest, e.Size)
		if err != nil {
			continue // never uploaded: the content check refuses the advance
		}
		file.Close()
		candidates = append(candidates, e)
	}
	via := store.ReplicationHop{Feed: "push", Source: pending.Source}
	for progress := true; progress && len(candidates) > 0; {
		progress = false
		left := candidates[:0]
		for _, e := range candidates {
			object := blob.Object{Digest: e.Digest, Size: e.Size}
			if failure := s.replicationDerive(ctx, i, pass.Repository, &e, object); failure != "" {
				return nil, failure
			}
			outcome, err := s.DB.ApplyReplicationEntry(ctx, i, pass, e, append(append([]store.ReplicationHop(nil), e.Origin...), via), &object)
			if err != nil {
				return nil, replicationStoreFailure(err)
			}
			if outcome == "deferred" {
				left = append(left, e)
				continue
			}
			result.Outcomes[outcome]++
			progress = true
		}
		candidates = left
	}
	for _, e := range candidates {
		waiting[e.Path] = true
	}
	return waiting, ""
}

// replicationIngestTags applies one ordered page of the source's tags and
// removes the replica's tags in the page's range that the page omits; the
// last page's range runs to the end. Tags go only to replicas whose entries
// are complete, so each names a version or manifest the replica holds.
func (s *Server) replicationIngestTags(w http.ResponseWriter, r *http.Request, i store.Identity, pass store.ReplicationPass, in replicationIngestRequest) {
	ctx := r.Context()
	format := pass.Repository.Format
	if format != "npm" && format != "oci" {
		fail(w, 409, "replication_tags_unsupported", "Only npm and OCI replicas carry tags.")
		return
	}
	status, _, err := s.DB.ReplicationState(ctx, i, pass.Repository.Name, 1)
	if err != nil {
		respondErr(w, err)
		return
	}
	if pass.Cursor != "" || status.PassStartedAt == nil || status.LastCompleteAt == nil || status.LastCompleteAt.Before(*status.PassStartedAt) {
		fail(w, 409, "replication_entries_incomplete", "Push every entry before tags.")
		return
	}
	if len(in.Tags) > store.ReplicationPageLimit || (in.TagAfter != (store.ReplicationTag{}) && (in.TagAfter.Package == "" || in.TagAfter.Tag == "")) {
		fail(w, 400, "invalid_replication_tags", "Send at most one page of ordered tags.")
		return
	}
	keep := map[string]bool{}
	previous := in.TagAfter
	for _, t := range in.Tags {
		ordered := t.Package > previous.Package || t.Package == previous.Package && t.Tag > previous.Tag
		if !store.ValidReplicationTag(t) || !ordered {
			fail(w, 400, "invalid_replication_tags", "Send valid tags in strictly increasing package and tag order.")
			return
		}
		keep[store.ReplicationTagKey(t)] = true
		previous = t
	}
	applied, err := s.DB.ApplyReplicationTags(ctx, i, pass, in.Tags)
	if err != nil {
		respondErr(w, err)
		return
	}
	var through *store.ReplicationTag
	if in.More {
		if len(in.Tags) == 0 {
			fail(w, 400, "invalid_replication_tags", "A page with more tags after it holds at least one tag.")
			return
		}
		through = &in.Tags[len(in.Tags)-1]
	}
	removed, err := s.DB.PruneReplicationTagRange(ctx, i, pass, in.TagAfter, through, keep)
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, replicationIngestResponse{Outcomes: map[string]int{"tags": applied, "tags_removed": removed}})
}

// pushTags sends the source's tags in ordered pages after a complete push.
func (s *Server) pushTags(ctx context.Context, i store.Identity, repo store.Repository, token string, call func(replicationIngestRequest) (replicationIngestResponse, string), result *replicationRunResult) string {
	after := store.ReplicationTag{}
	for pages := 0; pages <= store.ReplicationTagLimit/store.ReplicationPageLimit; pages++ {
		tags, more, err := s.DB.ReplicationTags(ctx, i, repo.Name, after.Package, after.Tag, store.ReplicationPageLimit)
		if err != nil {
			return "replication_store_failure"
		}
		page, failure := call(replicationIngestRequest{Token: token, TagPage: true, TagAfter: after, Tags: tags, More: more})
		if failure != "" {
			return failure
		}
		for outcome, n := range page.Outcomes {
			result.Outcomes[outcome] += n
		}
		if !more {
			return ""
		}
		after = store.ReplicationTag{Package: tags[len(tags)-1].Package, Tag: tags[len(tags)-1].Tag}
	}
	return "replication_tag_budget"
}

// replicationPushRun runs one bounded push of a source repository.
func (s *Server) replicationPushRun(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return
	}
	err := s.changed(w, r, func(answering context.Context) error {
		made, err := s.DB.Repeated(answering, i)
		if !made && err == nil {
			_, err = s.pushReplication(r.Context(), answering, i, repo)
		}
		return err
	})
	replicationBusy(w, err)
}

// pushReplication leases the source repository, pushes pages until the
// target completes the pass or the run's bounds are reached, and records the
// run's failure on the source. Its summary answers the request that the
// answering context carries, if any.
func (s *Server) pushReplication(ctx, answering context.Context, i store.Identity, repo string) (string, error) {
	token, err := crypt.Token()
	if err != nil {
		return "", err
	}
	pass, err := s.DB.AcquireReplicationPass(ctx, i, repo, token, replicationLease)
	if err == nil && pass.Repository.Settings.ReplicationPush == nil {
		_ = s.DB.ReleaseReplicationPass(ctx, i, pass, "")
		err = store.ErrConflict
	}
	if err != nil {
		return "", err
	}
	result := s.pushPass(ctx, i, pass.Repository)
	release, stop := context.WithTimeout(context.WithoutCancel(answering), 3*time.Second)
	defer stop()
	if err := s.DB.AnswerReplicationRun(release, i, pass, result.Failure, result); err != nil {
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

func (s *Server) pushPass(ctx context.Context, i store.Identity, repo store.Repository) replicationRunResult {
	result := replicationRunResult{Outcomes: map[string]int{}}
	settings := *repo.Settings.ReplicationPush
	credential, err := s.credential(i.Tenant, settings.Target)
	if err != nil {
		result.Failure = "upstream_credential_authority"
		return result
	}
	endpoint, err := upstream.New(settings.Target, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		result.Failure = "upstream_authority_failure"
		return result
	}
	defer endpoint.Close()
	call := func(in replicationIngestRequest) (replicationIngestResponse, string) {
		var out replicationIngestResponse
		body, err := json.Marshal(in)
		if err != nil || len(body) > upstream.MaxPostBytes {
			return out, "replication_page_budget"
		}
		response, err := endpoint.PostJSON(ctx, "ingest", body, replicationPushMedia)
		if err != nil {
			return out, cargoTransportFailure(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		switch {
		case response.StatusCode >= 500:
			return out, "transient_upstream_failure"
		case response.StatusCode != http.StatusOK:
			var refusal struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(raw, &refusal) == nil && replicationRefusal.MatchString(refusal.Error.Code) {
				return out, "target_" + refusal.Error.Code
			}
			return out, "upstream_rejected_request"
		case err != nil || json.Unmarshal(raw, &out) != nil:
			return out, "upstream_metadata_invalid"
		}
		return out, ""
	}
	begun, failure := call(replicationIngestRequest{Begin: true})
	if failure != "" {
		result.Failure = failure
		return result
	}
	result.Generation, result.Cursor = begun.Generation, begun.Cursor
	end := func(failure string) {
		_, _ = call(replicationIngestRequest{Token: begun.Token, End: true, Failure: failure})
	}
	limiter := replicationLimiter{rate: settings.BytesPerSecond, start: time.Now()}
	source := s.replicationIdentity(i.Tenant, repo.Name)
	for pages := 0; pages < replicationRunPages && result.Bytes < replicationRunBytes; pages++ {
		entries, more, err := s.DB.ReplicationEntries(ctx, i, repo.Name, result.Cursor, replicationPushPage)
		if err != nil {
			result.Failure = "replication_store_failure"
			end(result.Failure)
			return result
		}
		page, failure := call(replicationIngestRequest{Token: begun.Token, After: result.Cursor, Source: source, Entries: entries, More: more})
		if failure != "" {
			result.Failure = failure
			end(failure)
			return result
		}
		for outcome, n := range page.Outcomes {
			result.Outcomes[outcome] += n
		}
		byPath := map[string]store.ReplicationEntry{}
		for _, e := range entries {
			byPath[e.Path] = e
		}
		for _, p := range dependencyOrder(page.Need, byPath) {
			e, ok := byPath[p]
			if !ok || e.State != "present" {
				result.Failure = "upstream_metadata_invalid"
				end(result.Failure)
				return result
			}
			outcome, failure := s.pushContent(ctx, i, endpoint, &limiter, begun.Token, e)
			if failure != "" {
				result.Failure = failure
				end(failure)
				return result
			}
			result.Outcomes[outcome]++
			result.Bytes += e.Size
		}
		advanced, failure := call(replicationIngestRequest{Token: begun.Token, Advance: true})
		if failure != "" {
			result.Failure = failure
			end(failure)
			return result
		}
		for outcome, n := range advanced.Outcomes {
			result.Outcomes[outcome] += n
		}
		result.Cursor = advanced.Cursor
		if advanced.Complete {
			if repo.Format == "npm" || repo.Format == "oci" {
				if failure := s.pushTags(ctx, i, repo, begun.Token, call, &result); failure != "" {
					result.Failure = failure
					end(failure)
					return result
				}
			}
			result.Complete = true
			end("")
			return result
		}
	}
	end("")
	return result
}

// dependencyOrder orders a page's needed paths so that an OCI manifest
// follows the manifests and blobs it references that the page also needs:
// the replica publishes a manifest only once its children are present. A
// reference outside the page keeps the feed's path order.
func dependencyOrder(need []string, byPath map[string]store.ReplicationEntry) []string {
	needed := map[string]bool{}
	for _, p := range need {
		needed[p] = true
	}
	ordered := make([]string, 0, len(need))
	placed := map[string]bool{}
	var place func(p string, depth int)
	place = func(p string, depth int) {
		if placed[p] || depth > 32 {
			return
		}
		placed[p] = true
		var metadata struct {
			References []string `json:"oci_references"`
		}
		if json.Unmarshal(byPath[p].Metadata, &metadata) == nil {
			for _, child := range metadata.References {
				if needed[child] {
					place(child, depth+1)
				}
			}
		}
		ordered = append(ordered, p)
	}
	for _, p := range need {
		place(p, 0)
	}
	return ordered
}

// pushContent sends one entry's exact stored bytes to the target.
// It returns the target's outcome for the entry, such as copied or adopted.
func (s *Server) pushContent(ctx context.Context, i store.Identity, endpoint *upstream.Endpoint, limiter *replicationLimiter, token string, e store.ReplicationEntry) (string, string) {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, e.Digest, e.Size)
	if err != nil {
		return "", "replication_source_integrity"
	}
	defer file.Close()
	response, err := endpoint.PutQuery(ctx, "ingest/content", url.Values{"token": {token}, "path": {e.Path}}, "application/octet-stream", limiter.reader(ctx, file), e.Size)
	if err != nil {
		return "", cargoTransportFailure(err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode >= 500:
		return "", "transient_upstream_failure"
	case response.StatusCode != http.StatusOK:
		return "", "upstream_rejected_request"
	}
	var applied struct {
		Outcome string `json:"outcome"`
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil || json.Unmarshal(raw, &applied) != nil || applied.Outcome == "" || len(applied.Outcome) > 32 {
		return "", "upstream_metadata_invalid"
	}
	return applied.Outcome, ""
}
