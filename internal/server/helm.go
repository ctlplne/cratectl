// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
)

type helmIndexVersion struct {
	helmchart.Chart
	URLs    []string  `json:"urls"`
	Created time.Time `json:"created"`
	Digest  string    `json:"digest"`
}

type helmIndex struct {
	APIVersion string                        `json:"apiVersion"`
	Entries    map[string][]helmIndexVersion `json:"entries"`
	Generated  time.Time                     `json:"generated"`
}

// helm serves a classic HTTP chart repository: index.yaml and immutable
// charts/NAME-VERSION.tgz archives. The index is JSON, which is valid YAML.
func (s *Server) helm(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if repo.Mode == "group" {
		s.helmGroup(w, r, i, repo, request)
		return
	}
	if repo.Mode == "proxy" {
		s.helmProxy(w, r, i, repo, request)
		return
	}
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if request == "index.yaml" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the Helm chart index with GET or HEAD.")
			return
		}
		s.serveHelmIndex(w, r, i, repo)
		return
	}
	coordinate, ok := helmchart.ParsePath(request)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.publishHelm(w, r, i, repo.Name, request, coordinate)
	case http.MethodGet, http.MethodHead:
		resolved, err := s.resolve(r.Context(), i, repo, request, false)
		if err == nil {
			_, err = store.ValidateHelmArtifact(resolved.artifact)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish a packaged chart with PUT or consume it with GET or HEAD.")
	}
}

// helmGroup serves the merged index and digest-pinned archive locators. A
// group is read-only; publication goes to a hosted member.
func (s *Server) helmGroup(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, request string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Helm group is read-only; publish to a hosted member.")
		return
	}
	if request == "index.yaml" {
		entries, err := s.DB.HelmGroupIndex(r.Context(), i, group.Name, group.SourceRevision, s.NativeVersionLimit)
		s.writeHelmIndex(w, r, entries, err)
		return
	}
	artifact, source, err := s.DB.HelmGroupArtifact(r.Context(), i, group.Name, request, group.SourceRevision)
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
		groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
}

func (s *Server) serveHelmIndex(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	entries, err := s.DB.HelmIndex(r.Context(), i, repo.Name, s.NativeVersionLimit)
	s.writeHelmIndex(w, r, entries, err)
}

func (s *Server) writeHelmIndex(w http.ResponseWriter, r *http.Request, entries []store.HelmIndexEntry, err error) {
	if err != nil {
		respondErr(w, err)
		return
	}
	index := helmIndex{APIVersion: "v1", Entries: map[string][]helmIndexVersion{}, Generated: time.Unix(0, 0).UTC()}
	for _, entry := range entries {
		created := entry.Created.UTC().Truncate(time.Microsecond)
		// The index changes only when its reviewed archive set does, so the
		// newest included publication is a stable generation time.
		if created.After(index.Generated) {
			index.Generated = created
		}
		index.Entries[entry.Chart.Name] = append(index.Entries[entry.Chart.Name],
			helmIndexVersion{Chart: entry.Chart, URLs: []string{entry.Path}, Created: created, Digest: entry.Digest})
	}
	for _, versions := range index.Entries {
		slices.SortFunc(versions, func(a, b helmIndexVersion) int {
			left, _ := semver.StrictNewVersion(a.Version)
			right, _ := semver.StrictNewVersion(b.Version)
			return cmp.Or(right.Compare(left), cmp.Compare(a.Version, b.Version))
		})
	}
	body, err := json.Marshal(index)
	if err == nil && int64(len(body)) > s.NativeMetadataBytes {
		err = store.ErrMetadataLimit
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/x-yaml")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(body)+`"`)
	http.ServeContent(w, r, "index.yaml", time.Time{}, bytes.NewReader(body))
}

func (s *Server) publishHelm(w http.ResponseWriter, r *http.Request, i store.Identity, repo, request string, coordinate helmchart.Coordinate) {
	if r.ContentLength > helmchart.MaxArchiveBytes {
		fail(w, 413, "helm_chart_budget", "Reduce the packaged chart within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, helmchart.MaxArchiveBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "helm_chart_budget", "Reduce the packaged chart within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	chart, err := helmchart.Inspect(ctx, file, object.Size, coordinate)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if errors.Is(err, helmchart.ErrChart) || (err == nil && chart.Name+"-"+chart.Version+".tgz" != request[len(helmchart.ChartDirectory):]) {
		fail(w, 400, "invalid_helm_chart", "Supply a bounded packaged chart (helm package) with one root directory whose Chart.yaml name and SemVer version match the file name.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	encoded, err := json.Marshal(store.HelmChart{Chart: chart, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishHelm(ctx, i, repo, store.Artifact{Path: request, Digest: object.Digest, Size: object.Size,
		MediaType: store.HelmMedia, Metadata: encoded}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}
