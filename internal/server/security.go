// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// intelligenceManagement serves PUT /api/v1/intelligence/feeds/{feed},
// POST /api/v1/intelligence/feeds/{feed}/snapshots and GET
// /api/v1/intelligence/feeds/{feed}.
func (s *Server) intelligenceManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "intelligence/feeds/")
	if !ok {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	feed, action, _ := strings.Cut(rest, "/")
	if !store.Name.MatchString(feed) {
		fail(w, 404, "not_found", "Name one feed.")
		return true
	}
	body := func(v any) bool {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		return err == nil && decodeManagement(data, v)
	}
	switch {
	case action == "" && r.Method == http.MethodPut:
		var f store.IntelligenceFeed
		if !body(&f) || f.Name != "" && f.Name != feed {
			fail(w, 400, "invalid_feed", "Send public_keys (PEM), repository and max_age_seconds.")
			return true
		}
		f.Name = feed
		s.change(w, r, func(ctx context.Context) error { return s.DB.SetIntelligenceFeed(ctx, i, f) })
	case action == "" && r.Method == http.MethodGet:
		snapshot, err := s.DB.CurrentSnapshot(r.Context(), i, feed, time.Now())
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, snapshot)
	case action == "snapshots" && r.Method == http.MethodPost:
		var envelope crypt.DSSEEnvelope
		if !body(&envelope) {
			fail(w, 400, "invalid_snapshot", "Send the signed manifest as a DSSE envelope.")
			return true
		}
		err := s.changed(w, r, func(ctx context.Context) error {
			_, err := s.DB.ImportSnapshot(ctx, i, feed, envelope, time.Now())
			return err
		})
		if errors.Is(err, store.ErrIntelligenceRollback) {
			fail(w, 409, "intelligence_rollback", "This snapshot is not newer than the current one; older intelligence is never reactivated.")
			return true
		}
		if err != nil {
			respondErr(w, err)
		}
	default:
		fail(w, 405, "method_not_allowed", "Configure a feed with PUT, import snapshots with POST and read status with GET.")
	}
	return true
}

// assessmentManagement serves the repository security endpoints:
// PUT .../vulnerability-policy, POST and GET .../scans, POST .../scans/rescan,
// POST .../scans/evaluate, PUT and DELETE .../waivers/{id} and PUT .../vex.
func (s *Server) assessmentManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/")
	if !ok || !store.Name.MatchString(repo) || action != "vulnerability-policy" && action != "scans" && action != "scans/rescan" && action != "scans/evaluate" && action != "scans/queue" && action != "scans/results" && action != "scans/content" && action != "vex" && !strings.HasPrefix(action, "waivers/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	ctx, now := r.Context(), time.Now()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		fail(w, 413, "request_limit", "Send at most 4 MiB.")
		return true
	}
	switch {
	case action == "vulnerability-policy" && r.Method == http.MethodPut:
		var body struct {
			Policy *store.VulnerabilityPolicy `json:"policy"`
		}
		if !decodeManagement(data, &body) {
			fail(w, 400, "invalid_vulnerability_policy", "Send {\"policy\": {feed, max_cvss, deny_unscored, denied_licenses}} or {\"policy\": null}.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error { return s.DB.SetVulnerabilityPolicy(ctx, i, repo, body.Policy, now) })
	case action == "scans" && r.Method == http.MethodPost:
		var body struct {
			Path string `json:"path"`
		}
		if !decodeManagement(data, &body) || !ValidPath(body.Path) {
			fail(w, 400, "invalid_scan", "Send {\"path\": ...}.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.RequestScan(ctx, i, repo, body.Path, now)
			return err
		})
	case action == "scans" && r.Method == http.MethodGet:
		path := r.URL.Query().Get("path")
		if !ValidPath(path) {
			fail(w, 400, "invalid_path", "Name one artifact path.")
			return true
		}
		scan, err := s.DB.ArtifactScan(ctx, i, repo, path)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, scan)
	case action == "scans/rescan" && r.Method == http.MethodPost:
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.RequestRescan(ctx, i, repo, now)
			return err
		})
	case action == "scans/queue" && r.Method == http.MethodGet:
		queue, err := s.DB.PendingScans(ctx, i, repo, 100, time.Now())
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, queue)
	case action == "scans/content" && r.Method == http.MethodGet:
		path := r.URL.Query().Get("path")
		if !ValidPath(path) {
			fail(w, 400, "invalid_path", "Name one artifact path.")
			return true
		}
		a, err := s.DB.ScannerContent(ctx, i, repo, path)
		if err != nil {
			respondErr(w, err)
			return true
		}
		f, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
		if err != nil {
			respondErr(w, err)
			return true
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
		w.Header().Set("Digest", "sha-256="+a.Digest)
		w.WriteHeader(200)
		io.Copy(w, io.LimitReader(f, a.Size))
	case action == "scans/results" && r.Method == http.MethodPost:
		var result store.ScanResult
		if !decodeManagement(data, &result) || !ValidPath(result.Path) {
			fail(w, 400, "invalid_scan_result", "Send path, artifact_digest, snapshot_version, scanner, status, error, isolation and findings.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.RecordScanResult(ctx, i, repo, result, now)
			return err
		})
	case action == "scans/evaluate" && r.Method == http.MethodPost:
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.EvaluateRepository(ctx, i, repo, now)
			return err
		})
	case strings.HasPrefix(action, "waivers/") && r.Method == http.MethodPut:
		var waiver store.Waiver
		if !decodeManagement(data, &waiver) {
			fail(w, 400, "invalid_waiver", "Send vulnerability, purl_prefix, reason and expires_at within a year.")
			return true
		}
		waiver.ID = strings.TrimPrefix(action, "waivers/")
		err := s.changed(w, r, func(ctx context.Context) error { return s.DB.SetWaiver(ctx, i, repo, waiver, now) })
		if errors.Is(err, store.ErrConflict) && err != store.ErrConflict {
			fail(w, 409, "conflict", "The waiver cannot be recorded: "+strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")+".")
		} else if err != nil {
			respondErr(w, err)
		}
	case strings.HasPrefix(action, "waivers/") && r.Method == http.MethodDelete:
		s.change(w, r, func(ctx context.Context) error {
			return s.DB.DeleteWaiver(ctx, i, repo, strings.TrimPrefix(action, "waivers/"), now)
		})
	case action == "vex" && r.Method == http.MethodPut:
		path := r.URL.Query().Get("path")
		if !ValidPath(path) || !json.Valid(data) {
			fail(w, 400, "invalid_vex", "Send an OpenVEX JSON document for one artifact path.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.AttachVEX(ctx, i, repo, path, data, now)
			return err
		})
	default:
		fail(w, 405, "method_not_allowed", "Use a documented assessment method.")
	}
	return true
}
