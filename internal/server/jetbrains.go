// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

type jetBrainsIndex struct {
	XMLName xml.Name          `xml:"plugins"`
	Plugins []jetBrainsUpdate `xml:"plugin"`
}

type jetBrainsUpdate struct {
	ID      string   `xml:"id,attr"`
	URL     string   `xml:"url,attr"`
	Version string   `xml:"version,attr"`
	Name    string   `xml:"name,omitempty"`
	Depends []string `xml:"depends"`
	Range   struct {
		Since string `xml:"since-build,attr"`
		Until string `xml:"until-build,attr,omitempty"`
	} `xml:"idea-version"`
}

func (s *Server) jetBrains(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	w.Header().Set("Cache-Control", "private, no-cache")
	if path == "updatePlugins.xml" {
		s.jetBrainsIndex(w, r, i, repo)
		return
	}
	c, ok := jetbrains.ParsePath(path)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	if r.Method == http.MethodPut && repo.Mode == "hosted" {
		s.publishJetBrains(w, r, i, repo.Name, c)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if repo.Mode != "hosted" {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Publish to a hosted plugin repository.")
			return
		}
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish with PUT or read with GET or HEAD.")
		return
	}
	query, build, hasBuild := strings.Cut(r.URL.RawQuery, "&build=")
	digest, pinned := strings.CutPrefix(query, "sha256=")
	_, validBuild := jetbrains.Build(build)
	if hasBuild && (repo.Mode != "proxy" || !validBuild) || (repo.Mode != "hosted" || r.URL.RawQuery != "") && (!pinned || !digestRule.MatchString(digest)) {
		fail(w, 400, "invalid_plugin_pin", "Use the download URL in updatePlugins.xml.")
		return
	}
	var resolved resolvedArtifact
	var err error
	if repo.Mode == "proxy" {
		resolved, err = s.editorProxyArchive(r.Context(), i, repo, path, digest, store.JetBrainsCatalogPath(build), forceRefresh(r))
	} else {
		resolved.artifact, resolved.source, err = s.DB.JetBrainsArtifact(r.Context(), i, repo, path)
		resolved.selectedAtSnapshot = true
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if pinned && digest != resolved.artifact.Digest {
		respondErr(w, store.ErrConflict)
		return
	}
	if repo.Mode == "group" {
		resolved.groups = []string{repo.Name}
		resolved.groupRevisions = map[string]int64{repo.Name: repo.SourceRevision}
	}
	// The IDE uses the server's filename when installing a standalone
	// JAR. The URL basename alone is a version and can collide across IDs.
	// Keep a bounded, coordinate-specific filename free of query text.
	name := c.ID + "-" + c.Version + c.Extension
	if len(name) > 240 {
		name = resolved.artifact.Digest + c.Extension
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) jetBrainsIndex(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the plugin repository with GET or HEAD.")
		return
	}
	build, rawBuild := "", ""
	if r.URL.RawQuery != "" {
		q, err := url.ParseQuery(r.URL.RawQuery)
		var ok bool
		rawBuild = q.Get("build")
		build, ok = jetbrains.Build(rawBuild)
		if err != nil || len(q) != 1 || len(q["build"]) != 1 || !ok {
			fail(w, 400, "invalid_ide_build", "Supply one IDE build number, optionally prefixed by its product code.")
			return
		}
	}
	endpoint, err := url.Parse(s.PublicURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		fail(w, 503, "gallery_url_required", "Configure the public HTTPS gallery URL for downloads.")
		return
	}
	var entries []store.JetBrainsEntry
	var suffix string
	if repo.Mode == "proxy" {
		var plan store.EditorAdmission
		var cache string
		plan, cache, err = s.editorProxyCatalog(r.Context(), i, repo, store.JetBrainsCatalogPath(rawBuild), forceRefresh(r))
		if err == nil {
			entries, err = s.DB.JetBrainsProxyIndex(r.Context(), i, repo, plan, s.NativeVersionLimit)
			w.Header().Set("X-Cratectl-Cache", cache)
		}
		if rawBuild != "" {
			suffix = "&build=" + rawBuild
		}
	} else {
		entries, err = s.DB.JetBrainsGallery(r.Context(), i, repo, build, s.NativeVersionLimit, s.NativeMetadataBytes)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	base := s.PublicURL + "/jetbrains/" + repo.Name + "/"
	var index jetBrainsIndex
	remaining := s.NativeMetadataBytes
	for _, entry := range entries {
		remaining -= int64(len(base) + len(entry.Path()) + len(entry.Digest) + len(suffix))
		if remaining < 0 {
			respondErr(w, store.ErrMetadataLimit)
			return
		}
		p := jetBrainsUpdate{Name: entry.Name, Depends: entry.Depends, ID: entry.ID, Version: entry.Version, URL: base + entry.Path() + "?sha256=" + entry.Digest + suffix}
		p.Range.Since, p.Range.Until = entry.Since, entry.Until
		index.Plugins = append(index.Plugins, p)
	}
	data, err := xml.Marshal(index)
	if err != nil {
		respondErr(w, err)
		return
	}
	if int64(len(data)) > s.NativeMetadataBytes {
		respondErr(w, store.ErrMetadataLimit)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(data)+`"`)
	http.ServeContent(w, r, "updatePlugins.xml", time.Time{}, bytes.NewReader(data))
}

// Rebuild the gallery from the descriptor inside the verified bytes.
// Only the expected coordinate comes from the replication feed.
func (s *Server) replicationDeriveJetBrains(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	c, ok := jetbrains.ParsePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer f.Close()
	p, err := jetbrains.Inspect(ctx, f, object.Size, c)
	if err != nil {
		return "upstream_archive_invalid"
	}
	e.Metadata, err = json.Marshal(store.JetBrainsVersion{Plugin: p, Validated: true})
	if err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.JetBrainsMedia(c)
	return ""
}

func (s *Server) publishJetBrains(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, c jetbrains.Coordinate) {
	key := r.Header.Get("Idempotency-Key")
	if r.URL.RawQuery != "" || len(r.Header.Values("Idempotency-Key")) > 1 || key != "" && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "invalid_plugin_publication", "Publish directly to the plugin path with an optional 8–128 character Idempotency-Key.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if r.ContentLength > jetbrains.UploadBytes {
		fail(w, 413, "plugin_size", "Publish a JAR or ZIP within the upload limit.")
		return
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, jetbrains.UploadBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "plugin_size", "Publish a JAR or ZIP within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, obj.Digest, obj.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	p, err := jetbrains.Inspect(ctx, f, obj.Size, c)
	f.Close()
	if errors.Is(err, jetbrains.ErrPlugin) || errors.Is(err, ziparchive.ErrArchive) {
		fail(w, 400, "invalid_plugin", "Supply a JAR or plugin ZIP with one plugin.xml matching this ID and numeric version.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, err := json.Marshal(store.JetBrainsVersion{Plugin: p, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	fingerprint := crypt.Digest([]byte("jetbrains.plugin.published\n" + repo + "\n" + c.Path() + "\n" + obj.Digest))
	if err := s.DB.PublishJetBrains(ctx, i, repo, key, fingerprint, store.Artifact{Path: c.Path(), Digest: obj.Digest, Size: obj.Size, MediaType: store.JetBrainsMedia(c), Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", obj.Digest)
	w.WriteHeader(http.StatusCreated)
}
