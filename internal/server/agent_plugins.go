// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

// JF CLI checks this endpoint before choosing a download strategy.
const pluginVersionEndpoint = "/artifactory/api/system/version"

var errPluginOrigin = errors.New("agent plugin marketplace requires an HTTPS origin")
var pluginMarketplaces = map[string]string{
	"marketplace.json":        "",
	"claude-marketplace.json": "claude",
	"cursor-marketplace.json": "cursor",
	"codex-marketplace.json":  "codex",
	"vscode-marketplace.json": "vscode",
}

func (s *Server) agentPlugins(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	w.Header().Set("Cache-Control", "private, no-cache")
	read := r.Method == "GET" || r.Method == "HEAD"
	if strings.HasPrefix(r.URL.Path, "/artifactory/api/storage/") {
		if read && r.URL.RawQuery == "" {
			s.agentPluginStorage(w, r, i, repo, path)
			return
		}
		if c, ok := agentplugins.ParsePath(path); ok && read && r.URL.RawQuery == "properties" {
			s.agentPluginProperties(w, r, i, repo, c)
			return
		}
		respondErr(w, store.ErrNotFound)
		return
	}
	if harness, ok := pluginMarketplaces[path]; ok && read && r.URL.RawQuery == "" {
		data, err := s.marketplaceBytes(r.Context(), i, repo, harness, forceRefresh(r))
		s.pluginJSON(w, r, path, data, err)
		return
	}
	c, ok := agentplugins.ParsePath(path)
	if !ok || strings.HasPrefix(r.URL.Path, "/artifactory/api/agentplugins/") {
		respondErr(w, store.ErrNotFound)
		return
	}
	if r.Method == http.MethodPut && r.URL.RawQuery != "" {
		fail(w, 400, "invalid_plugin_publication", "Publish to the archive path without a query string.")
		return
	}
	if r.Method == http.MethodPut && repo.Mode == "proxy" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Publish to a hosted plugin repository.")
		return
	}
	if r.Method == http.MethodPut {
		s.publishAgentPlugin(w, r, i, repo.Name, c)
		return
	}
	if !read {
		fail(w, 405, "method_not_allowed", "Read a plugin with GET or HEAD and publish to a hosted repository with PUT.")
		return
	}
	pin, pinned := strings.CutPrefix(r.URL.RawQuery, "sha256=")
	if r.URL.RawQuery != "" && (!pinned || !digestRule.MatchString(pin)) {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.agentPluginArchive(r.Context(), i, repo, path, pin, forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	if pinned && resolved.artifact.Digest != pin {
		respondErr(w, store.ErrConflict)
		return
	}
	if repo.Mode == "group" {
		resolved.groups = []string{repo.Name}
		resolved.groupRevisions = map[string]int64{repo.Name: repo.SourceRevision}
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+c.Name+"-"+c.Version+`.zip"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

type agentAuthor struct {
	Name string `json:"name"`
}

type marketplacePlugin struct {
	agentplugins.Coordinate
	Description string       `json:"description,omitempty"`
	Author      *agentAuthor `json:"author,omitempty"`
	Source      struct {
		Type string `json:"source"`
		URL  string `json:"url"`
	} `json:"source"`
}

type pluginMarket struct {
	Name    string              `json:"name"`
	Owner   agentAuthor         `json:"owner"`
	Plugins []marketplacePlugin `json:"plugins"`
}

func (s *Server) marketplaceBytes(ctx context.Context, i store.Identity, repo store.Repository, harness string, force bool) ([]byte, error) {
	u, err := url.Parse(s.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errPluginOrigin
	}
	entries, err := s.agentPluginLatest(ctx, i, repo, harness, force)
	if err != nil {
		return nil, err
	}
	market := pluginMarket{Name: repo.Name, Owner: agentAuthor{Name: i.Tenant}}
	base := s.PublicURL + "/artifactory/" + repo.Name + "/"
	remaining := s.NativeMetadataBytes
	for _, e := range entries {
		remaining -= int64(len(base) + len(e.Path()) + len(e.Digest) + len(e.Description) + len(e.Author))
		if remaining < 0 {
			return nil, store.ErrMetadataLimit
		}
		entry := marketplacePlugin{Coordinate: e.Coordinate, Description: e.Description}
		if e.Author != "" {
			entry.Author = &agentAuthor{Name: e.Author}
		}
		entry.Source.Type = "url"
		entry.Source.URL = base + e.Path() + "?sha256=" + e.Digest
		market.Plugins = append(market.Plugins, entry)
	}
	data, err := json.Marshal(market, json.Deterministic(true))
	if int64(len(data)) > s.NativeMetadataBytes {
		return nil, store.ErrMetadataLimit
	}
	return data, err
}

type pluginChild struct {
	URI    string `json:"uri"`
	Folder bool   `json:"folder"`
}

type pluginFolder struct {
	Repo     string        `json:"repo"`
	Path     string        `json:"path"`
	Children []pluginChild `json:"children"`
}

// JF CLI checks a version folder before publishing, lists the parent to
// resolve installs, and lists the repository to show its plugins. Only expose
// coordinates the caller can download.
func (s *Server) agentPluginStorage(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	path = strings.TrimSuffix(path, "/")
	if path == "" {
		entries, err := s.agentPluginLatest(r.Context(), i, repo, "", false)
		if err != nil {
			respondErr(w, err)
			return
		}
		folder := pluginFolder{Repo: repo.Name, Path: "/", Children: []pluginChild{}}
		for _, e := range entries {
			folder.Children = append(folder.Children, pluginChild{URI: "/" + e.Name, Folder: true})
		}
		data, err := json.Marshal(folder, json.Deterministic(true))
		s.pluginJSON(w, r, "folder.json", data, err)
		return
	}
	name, version, exact := strings.Cut(path, "/")
	if !agentplugins.ValidName(name) {
		respondErr(w, store.ErrNotFound)
		return
	}
	folder := pluginFolder{Repo: repo.Name, Path: "/" + path}
	if exact {
		c := agentplugins.Coordinate{Name: name, Version: version}
		if !c.Valid() {
			respondErr(w, store.ErrNotFound)
			return
		}
		if err := s.agentPluginVisible(r.Context(), i, repo, c); err != nil {
			respondErr(w, err)
			return
		}
		folder.Children = []pluginChild{{URI: "/" + name + "-" + version + ".zip"}}
	} else {
		entries, err := s.agentPluginVersions(r.Context(), i, repo, name)
		if err != nil {
			respondErr(w, err)
			return
		}
		if len(entries) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		for _, e := range entries {
			folder.Children = append(folder.Children, pluginChild{URI: "/" + e.Version, Folder: true})
		}
	}
	data, err := json.Marshal(folder, json.Deterministic(true))
	s.pluginJSON(w, r, "folder.json", data, err)
}

func (s *Server) pluginJSON(w http.ResponseWriter, r *http.Request, path string, data []byte, err error) {
	if err != nil {
		respondErr(w, err)
		return
	}
	if int64(len(data)) > s.NativeMetadataBytes {
		respondErr(w, store.ErrMetadataLimit)
		return
	}
	sum := crypt.Digest(data)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"sha256:`+sum+`"`)
	w.Header().Set("X-Checksum-Sha256", sum)
	http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(data))
}

func (s *Server) inspectAgentPlugin(ctx context.Context, i store.Identity, obj blob.Object, c agentplugins.Coordinate) ([]byte, error) {
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, obj.Digest, obj.Size)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := agentplugins.Inspect(ctx, f, obj.Size, c)
	if err != nil {
		return nil, err
	}
	return json.Marshal(store.AgentPluginVersion{Plugin: p, Validated: true}, json.Deterministic(true))
}

func (s *Server) replicationDeriveAgentPlugin(ctx context.Context, i store.Identity, e *store.ReplicationEntry, obj blob.Object) string {
	c, ok := agentplugins.ParsePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	metadata, err := s.inspectAgentPlugin(ctx, i, obj, c)
	if errors.Is(err, agentplugins.ErrPlugin) || errors.Is(err, ziparchive.ErrArchive) {
		return "upstream_archive_invalid"
	}
	if err != nil {
		return "upstream_integrity_failure"
	}
	e.Metadata, e.MediaType = metadata, store.AgentPluginMedia
	return ""
}

func (s *Server) publishAgentPlugin(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, c agentplugins.Coordinate) {
	key := r.Header.Get("Idempotency-Key")
	if len(r.Header.Values("Idempotency-Key")) > 1 || key != "" && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "invalid_plugin_publication", "Use an optional 8–128 character Idempotency-Key.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if r.ContentLength > agentplugins.UploadBytes {
		fail(w, 413, "plugin_size", "Supply a plugin ZIP within the upload limit.")
		return
	}
	if len(r.Header.Values("X-Checksum-Sha256")) > 1 {
		fail(w, 400, "invalid_checksum", "Supply one SHA-256 digest.")
		return
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, agentplugins.UploadBytes), r.Header.Get("X-Checksum-Sha256"), r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "plugin_size", "Supply a plugin ZIP within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	metadata, err := s.inspectAgentPlugin(ctx, i, obj, c)
	if errors.Is(err, agentplugins.ErrPlugin) || errors.Is(err, ziparchive.ErrArchive) {
		fail(w, 400, "invalid_plugin", "Supply a plugin ZIP whose descriptors match the plugin name and version.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	fingerprint := crypt.Digest([]byte("agent.plugin.published\n" + repo + "\n" + c.Path() + "\n" + obj.Digest))
	err = s.DB.PublishAgentPlugin(ctx, i, repo, key, fingerprint, store.Artifact{Path: c.Path(), Digest: obj.Digest, Size: obj.Size, MediaType: store.AgentPluginMedia, Metadata: metadata})
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", obj.Digest)
	w.WriteHeader(http.StatusCreated)
}
