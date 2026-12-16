// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/p2"
	"ctlplne.dev/cratectl/internal/store"
)

// p2Repository serves a hosted Eclipse p2 repository (ADR 0149) at
// /p2/REPO/: p2.index, artifacts.jar, content.jar and plugins/, features/
// and binary/ artifacts, as Tycho and the p2 director read them.
func (s *Server) p2Repository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "group" {
		s.p2Group(w, r, i, repo, p)
		return
	}
	if repo.Mode == "proxy" {
		s.p2Proxy(w, r, i, repo, p)
		return
	}
	kind, _, _, ok := p2.Kind(p)
	if repo.Mode != "hosted" || !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	r = r.WithContext(ctx)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	case http.MethodPut:
		s.publishP2(w, r, i, repo.Name, p, kind)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish the repository's files with PUT and read them with GET.")
	}
}

// p2Resource validates a p2 file's bytes and derives its metadata.
func p2Resource(p, kind string, raw []byte) (store.P2Resource, string) {
	m := store.P2Resource{Kind: kind, Validated: true}
	_, id, version, _ := p2.Kind(p)
	switch kind {
	case "index":
		if err := p2.CheckIndex(raw); err != nil {
			return m, err.Error()
		}
	case "content":
		if err := p2.CheckContent(raw); err != nil {
			return m, err.Error()
		}
	case "artifacts":
		list, err := p2.ParseArtifacts(raw)
		if err != nil {
			return m, err.Error()
		}
		m.Artifacts, m.Digests = map[string]int64{}, map[string]string{}
		for _, a := range list {
			m.Artifacts[a.Path], m.Digests[a.Path] = a.Size, a.SHA256
		}
	default:
		if err := p2.InspectArtifact(kind, id, version, raw); err != nil {
			return m, err.Error()
		}
		m.ID, m.Version = id, version
	}
	return m, ""
}

func (s *Server) publishP2(w http.ResponseWriter, r *http.Request, i store.Identity, repo, p, kind string) {
	limit := int64(p2.MaxIndexBytes)
	if kind == "plugin" || kind == "feature" || kind == "binary" {
		limit = p2.MaxArtifactBytes
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		fail(w, 413, "p2_budget", "Reduce the file within the upload limit.")
		return
	}
	m, problem := p2Resource(p, kind, raw)
	if problem != "" {
		fail(w, 400, "invalid_p2_file", problem+".")
		return
	}
	metadata, _ := json.Marshal(m)
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishP2(r.Context(), i, repo, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.P2Media, Metadata: metadata}); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, 409, "p2_repository_inconsistent", err.Error())
			return
		}
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

// replicationDeriveP2 re-validates a replicated p2 file as a hosted
// publication would.
func (s *Server) replicationDeriveP2(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	kind, _, _, ok := p2.Kind(e.Path)
	if !ok || object.Size > p2.MaxArtifactBytes {
		return "upstream_metadata_invalid"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	raw, err := io.ReadAll(io.LimitReader(file, p2.MaxArtifactBytes+1))
	file.Close()
	if err != nil {
		return "upstream_integrity_failure"
	}
	m, problem := p2Resource(e.Path, kind, raw)
	if problem != "" {
		return "upstream_metadata_invalid"
	}
	if e.Metadata, err = json.Marshal(m); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.P2Media
	return ""
}

// p2Group serves a p2 group as a composite repository whose children are
// its members (ADR 0149): clients then read each member directly, under
// that member's own grants, so a group cannot widen access.
func (s *Server) p2Group(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A p2 group is read-only; publish to a hosted member.")
		return
	}
	var body []byte
	switch p {
	case "p2.index":
		body = []byte(p2.CompositeIndex)
	case "compositeArtifacts.jar", "compositeContent.jar":
		children := []string{}
		for _, member := range repo.Settings.Members {
			children = append(children, s.url("/p2/"+member))
		}
		var err error
		if body, err = p2.Composite(p, repo.Name, children); err != nil {
			respondErr(w, err)
			return
		}
	default:
		respondErr(w, store.ErrNotFound)
		return
	}
	w.Header().Set("Content-Type", store.P2Media)
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, p, time.Time{}, bytes.NewReader(body))
}
