// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/store"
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
	if strings.HasSuffix(request, helmchart.ProvenanceSuffix) {
		s.helmProvenance(w, r, i, repo, request)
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
		if err == nil {
			entries, err = s.helmGroupProxyEntries(r, i, group, entries)
		}
		s.writeHelmIndex(w, r, entries, err)
		return
	}
	artifact, source, err := s.DB.HelmGroupArtifact(r.Context(), i, group.Name, request, group.SourceRevision)
	if errors.Is(err, store.ErrNotFound) {
		if resolved, ok, err := s.helmGroupProxyArchive(r, i, group, request); ok || err != nil {
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolved)
			return
		}
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
		groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
}

// helmGroupProxyEntries adds to a group's index the versions its proxy
// members offer of chart names that no hosted member owns and the namespace
// owners leave to that proxy, each name from the first proxy member listing
// it (ADR 0080). A reviewed group lists only versions allowed in the proxy.
// Their pinned locators resolve through the group.
func (s *Server) helmGroupProxyEntries(r *http.Request, i store.Identity, group store.Repository, entries []store.HelmIndexEntry) ([]store.HelmIndexEntry, error) {
	ctx := r.Context()
	names, err := s.DB.HelmGroupNames(ctx, i, group.Name, group.SourceRevision, s.NativeVersionLimit)
	if err != nil || len(names.Proxies) == 0 {
		return entries, err
	}
	claimed := map[string]bool{}
	for _, proxy := range names.Proxies {
		listed, err := s.helmProxyEntries(ctx, i, proxy, forceRefresh(r), group.RequireReview)
		if err != nil {
			return nil, err
		}
		taken := map[string]bool{}
		for _, entry := range listed {
			if claimed[entry.Chart.Name] || !names.ProxyMayServe(proxy.Name, entry.Chart.Name) {
				continue
			}
			taken[entry.Chart.Name] = true
			entries = append(entries, entry)
		}
		for name := range taken {
			claimed[name] = true
		}
	}
	return entries, nil
}

// helmGroupProxyArchive serves a pinned locator of a group whose chart name
// no hosted member owns from the first proxy member whose index binds it,
// under the group's policy as well as the proxy's. ok is false when no proxy
// member serves it.
func (s *Server) helmGroupProxyArchive(r *http.Request, i store.Identity, group store.Repository, request string) (resolvedArtifact, bool, error) {
	archive, _ := strings.CutSuffix(request, helmchart.ProvenanceSuffix)
	coordinate, _, valid := helmchart.ParsePinnedPath(archive)
	if !valid {
		return resolvedArtifact{}, false, nil
	}
	ctx := r.Context()
	names, err := s.DB.HelmGroupNames(ctx, i, group.Name, group.SourceRevision, s.NativeVersionLimit)
	if err != nil {
		return resolvedArtifact{}, true, err
	}
	for _, proxy := range names.Proxies {
		if !names.ProxyMayServe(proxy.Name, coordinate.Name) {
			continue
		}
		resolved, err := s.helmProxyArchive(ctx, i, proxy, request, forceRefresh(r))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return resolved, true, err
		}
		resolved.groups = append(resolved.groups, group.Name)
		if resolved.groupRevisions == nil {
			resolved.groupRevisions = map[string]int64{}
		}
		resolved.groupRevisions[group.Name] = group.SourceRevision
		return resolved, true, nil
	}
	return resolvedArtifact{}, false, nil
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
			left, leftOK := helmchart.ParseVersion(a.Version)
			right, rightOK := helmchart.ParseVersion(b.Version)
			if !leftOK || !rightOK {
				return cmp.Compare(b.Version, a.Version)
			}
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

// helmProvenance stores and serves a chart's provenance file (helm package
// --sign) at its archive's path with .prov appended, where stock Helm looks
// for it when verifying. Publication binds the signed message to the
// published archive's digest; a read serves it only while the archive itself
// is consumable. cratectl checks the binding, not the signature: the
// consuming client verifies that against its own keyring.
func (s *Server) helmProvenance(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	coordinate, ok := helmchart.ParseProvenancePath(request)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.publishHelmProvenance(w, r, i, repo.Name, request, coordinate)
	case http.MethodGet, http.MethodHead:
		chart, err := s.resolve(r.Context(), i, repo, coordinate.Path(), false)
		if err == nil {
			_, err = store.ValidateHelmArtifact(chart.artifact)
		}
		var resolved resolvedArtifact
		if err == nil {
			resolved, err = s.resolve(r.Context(), i, repo, request, false)
		}
		if err == nil {
			var signed store.HelmProvenance
			if signed, err = store.ValidateHelmProvenanceArtifact(resolved.artifact); err == nil && signed.ChartDigest != chart.artifact.Digest {
				err = store.ErrConflict
			}
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish a chart's provenance file with PUT or read it with GET or HEAD.")
	}
}

func (s *Server) publishHelmProvenance(w http.ResponseWriter, r *http.Request, i store.Identity, repo, request string, coordinate helmchart.Coordinate) {
	if r.ContentLength > helmchart.MaxProvenanceBytes {
		fail(w, 413, "helm_provenance_budget", "A provenance file holds Chart.yaml's metadata, one digest and a signature; supply the file helm package --sign wrote.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, helmchart.MaxProvenanceBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "helm_provenance_budget", "A provenance file holds Chart.yaml's metadata, one digest and a signature; supply the file helm package --sign wrote.")
			return
		}
		respondErr(w, err)
		return
	}
	signed, err := helmchart.ParseProvenance(data, coordinate)
	if err != nil {
		fail(w, 400, "invalid_helm_provenance", "Supply the clear-signed provenance file helm package --sign wrote for this chart name, version and archive.")
		return
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		respondErr(w, err)
		return
	}
	encoded, err := json.Marshal(store.HelmProvenance{ChartDigest: signed.Digest, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	err = s.DB.PublishHelmProvenance(ctx, i, repo, store.Artifact{Path: request, Digest: object.Digest, Size: object.Size,
		MediaType: store.HelmProvenanceMedia, Metadata: encoded})
	switch {
	case errors.Is(err, store.ErrHelmChartMissing):
		fail(w, 409, "helm_chart_missing", "Publish the chart archive before its provenance file.")
		return
	case errors.Is(err, store.ErrHelmProvenanceMismatch):
		fail(w, 409, "helm_provenance_mismatch", "The provenance file names a different archive digest than the published chart; sign and publish the same archive.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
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
