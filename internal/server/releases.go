// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// releases serves release stages (/api/v1/release-stages[/{stage}]) and
// releases (/api/v1/releases, /api/v1/releases/{name}/{version}[/approvals |
// /promote], /api/v1/releases/{name}/stages/{stage}[/rollback]).
func (s *Server) releases(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "release-stages" && !strings.HasPrefix(p, "release-stages/") && p != "releases" && !strings.HasPrefix(p, "releases/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	read := func(v any) bool {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		return err == nil && decodeManagement(data, v)
	}
	parts := strings.Split(p, "/")
	if len(parts) >= 4 && parts[0] == "releases" && s.distribution(w, r, i, parts[1], parts[2], parts[3:]) {
		return true
	}
	switch {
	case p == "release-stages" && r.Method == http.MethodGet:
		stages, err := s.DB.ReleaseStages(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"items": stages})
	case len(parts) == 2 && parts[0] == "release-stages" && r.Method == http.MethodPut:
		var stage store.ReleaseStage
		if !read(&stage) || stage.Name != "" && stage.Name != parts[1] {
			fail(w, 400, "invalid_release_stage", "Send {position, required_approvals, targets: {source: target}, required_evidence: [assessment, build]}.")
			return true
		}
		stage.Name = parts[1]
		if err := s.changed(w, r, func(ctx context.Context) error { return s.DB.SetReleaseStage(ctx, i, stage) }); errors.Is(err, store.ErrConflict) {
			fail(w, 409, "conflict", "A stage has a position from 1 to 64 that no other stage has, up to 16 approvals, and for each source repository another hosted repository of the same format as its target.")
		} else if err != nil {
			respondErr(w, err)
		}
	case p == "releases" && r.Method == http.MethodPost:
		var body struct {
			Name      string                  `json:"name"`
			Version   string                  `json:"version"`
			Artifacts []store.ReleaseArtifact `json:"artifacts"`
		}
		if !read(&body) {
			fail(w, 400, "invalid_release", "Send {name, version, artifacts: [{repository, path, digest?}]}.")
			return true
		}
		err := s.changed(w, r, func(ctx context.Context) error {
			// A repeated request does not depend on the artifacts any more.
			if made, err := s.DB.ReleaseRequested(ctx, i, body.Artifacts); made || err != nil {
				return err
			}
			requested, err := s.releaseBowerObjects(r.Context(), i, body.Artifacts)
			if err == nil {
				requested, err = s.releaseVCSClosures(r.Context(), i, requested)
			}
			if err == nil {
				_, err = s.DB.CreateRelease(ctx, i, body.Name, body.Version, requested)
			}
			return err
		})
		if err != nil && errors.Is(err, store.ErrConflict) && err != store.ErrConflict {
			// A wrapped conflict names the entry the release cannot take,
			// such as a Hub object named without its commit or a Go module
			// version missing one of its files.
			fail(w, 409, "conflict", "The release cannot be recorded: "+strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")+".")
			return true
		}
		if err != nil {
			respondErr(w, err)
		}
	case len(parts) == 3 && parts[0] == "releases" && parts[2] != "stages" && r.Method == http.MethodGet:
		release, err := s.DB.ReleaseByVersion(r.Context(), i, parts[1], parts[2])
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, release)
	case len(parts) == 4 && parts[0] == "releases" && parts[3] == "evidence" && r.Method == http.MethodGet:
		evidence, err := s.DB.ExportReleaseEvidence(r.Context(), i, parts[1], parts[2])
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, evidence)
	case len(parts) == 4 && parts[0] == "releases" && parts[3] == "approvals" && r.Method == http.MethodPost:
		var body struct {
			Stage    string `json:"stage"`
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if !read(&body) {
			fail(w, 400, "invalid_release_decision", "Send {stage, decision: approve|reject, reason}.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			return s.DB.DecideRelease(ctx, i, parts[1], parts[2], body.Stage, body.Decision, body.Reason)
		})
	case len(parts) == 4 && parts[0] == "releases" && parts[3] == "promote" && r.Method == http.MethodPost:
		var body struct {
			Stage string `json:"stage"`
		}
		if !read(&body) {
			fail(w, 400, "invalid_promotion", "Send {stage}.")
			return true
		}
		s.promoteRelease(w, r, i, parts[1], parts[2], body.Stage)
	case len(parts) == 4 && parts[0] == "releases" && parts[2] == "stages" && r.Method == http.MethodGet:
		status, err := s.DB.CurrentRelease(r.Context(), i, parts[1], parts[3])
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, status)
	case len(parts) == 5 && parts[0] == "releases" && parts[2] == "stages" && parts[4] == "rollback" && r.Method == http.MethodPost:
		var body struct {
			Version string `json:"version"`
		}
		if !read(&body) {
			fail(w, 400, "invalid_rollback", "Send {version} of a release previously promoted to this stage.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.Rollback(ctx, i, parts[1], parts[3], body.Version)
			return err
		})
	default:
		fail(w, 404, "not_found", "Use a documented release API.")
	}
	return true
}

// promoteRelease verifies every manifest artifact's stored bytes, then
// promotes in one transaction that re-checks approvals and policy. A denied
// or failed attempt is recorded so the outcome stays visible.
func (s *Server) promoteRelease(w http.ResponseWriter, r *http.Request, i store.Identity, name, version, stage string) {
	ctx := r.Context()
	if i.CanWrite() && r.Header.Get("Idempotency-Key") != "" {
		// Who may still see the release gets the answer of a repeated
		// request, whatever happened to its artifacts since.
		if _, err := s.DB.ReleaseByVersion(ctx, i, name, version); err != nil {
			respondErr(w, err)
			return
		}
		if s.repeated(w, r, i) {
			return
		}
	}
	plan, err := s.DB.PlanPromotion(ctx, i, name, version, stage)
	if errors.Is(err, store.ErrReleaseDenied) {
		_ = s.DB.RecordPromotionOutcome(ctx, i, name, version, stage, "denied", err.Error())
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	for _, a := range plan.Objects {
		result, err := s.Blobs.CheckStored(ctx, i.Tenant, a.Digest, a.Size, a.Size+1, 0)
		if err != nil || result != "verified" {
			detail := fmt.Sprintf("%s/%s stored bytes are %s", a.Repository, a.Path, result)
			_ = s.DB.RecordPromotionOutcome(ctx, i, name, version, stage, "failed", detail)
			fail(w, 409, "release_failed", "Stored release bytes failed verification: "+detail+". Repair the content before promoting.")
			return
		}
	}
	err = s.changed(w, r, func(ctx context.Context) error {
		_, err := s.DB.Promote(ctx, i, name, version, stage)
		return err
	})
	if errors.Is(err, store.ErrReleaseDenied) {
		_ = s.DB.RecordPromotionOutcome(ctx, i, name, version, stage, "denied", err.Error())
	}
	if errors.Is(err, store.ErrConflict) {
		// The stage cannot take the release as it stands, such as different
		// bytes at a coordinate or a crate it spells differently.
		_ = s.DB.RecordPromotionOutcome(ctx, i, name, version, stage, "failed", err.Error())
		fail(w, 409, "release_conflict", "The stage cannot take this release: "+err.Error()+". Resolve it at the stage, then promote again.")
		return
	}
	if err != nil {
		respondErr(w, err)
	}
}
