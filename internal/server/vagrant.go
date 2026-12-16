// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vagrant"
)

// vagrantRepository serves hosted and group Vagrant box repositories
// (ADR 0129): ORG/BOX catalogs and ORG/BOX/VERSION/PROVIDER.box files.
func (s *Server) vagrantRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.vagrantProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if org, box, ok := vagrant.ParseCatalogPath(p); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read a box catalog with GET.")
			return
		}
		files, err := s.DB.VagrantFiles(r.Context(), i, repo.Name, org, box, repo.SourceRevision, s.NativeVersionLimit)
		if err != nil {
			respondErr(w, err)
			return
		}
		if len(files) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(vagrant.BuildCatalog(org, box, s.url("/vagrant/"+repo.Name+"/"), files))
		return
	}
	c, ok := vagrant.ParsePath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	defer cancel()
	r = r.WithContext(ctx)
	switch r.Method {
	case http.MethodPut:
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		s.publishVagrant(w, r, i, repo.Name, c)
	case http.MethodGet, http.MethodHead:
		if group {
			a, owner, err := s.DB.VagrantGroupBox(ctx, i, repo.Name, p, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish a box with PUT or download it with GET.")
	}
}

func (s *Server) publishVagrant(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, c vagrant.Coordinate) {
	if r.ContentLength > vagrant.MaxBoxBytes {
		fail(w, 413, "vagrant_box_budget", "Reduce the box within the upload limit.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, http.MaxBytesReader(w, r.Body, vagrant.MaxBoxBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "vagrant_box_budget", "Reduce the box within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(r.Context(), i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	err = vagrant.Inspect(file, object.Size, c.Provider)
	file.Close()
	if errors.Is(err, vagrant.ErrBox) {
		fail(w, 400, "invalid_vagrant_box", "Publish a box (tar, tar.gz or zip) whose top-level metadata.json names the path's provider.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, _ := json.Marshal(store.VagrantBox{Provider: c.Provider, Validated: true})
	if err := s.DB.PublishVagrant(r.Context(), i, repo, store.Artifact{Path: c.Path(), Digest: object.Digest, Size: object.Size, MediaType: store.VagrantMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}
