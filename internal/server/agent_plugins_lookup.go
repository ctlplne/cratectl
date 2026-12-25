// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/agentplugins"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const pluginQueryEndpoint = "/artifactory/api/search/aql"

type pluginItem struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
	Name string `json:"name"`
}

// pluginLookup accepts a lookup of one plugin archive or marketplace document.
func pluginLookup(body string) (string, string, bool) {
	repo, path, ok := exactLookup(body)
	return repo, path, ok && pluginLookupPath(path)
}

func pluginLookupPath(path string) bool {
	_, archive := agentplugins.ParsePath(path)
	_, index := pluginMarketplaces[path]
	return archive || index
}

// JF CLI resolves a single exact download through items.find. Accept
// only that shape with the download or digest projection. Never interpret
// arbitrary query language, properties, patterns or repository lists.
func exactLookup(body string) (string, string, bool) {
	const suffix = `).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created","property")`
	raw, ok := strings.CutPrefix(body, "items.find(")
	if !ok {
		return "", "", false
	}
	if exact, found := strings.CutSuffix(raw, `).include("repo", "path", "name", "sha256")`); found {
		var item pluginItem
		if json.Unmarshal([]byte(exact), &item, json.RejectUnknownMembers(true)) != nil || !store.Name.MatchString(item.Repo) || item.Repo == "api" || strings.Contains(item.Name, "/") {
			return "", "", false
		}
		path := item.Path + "/" + item.Name
		return item.Repo, path, item.Name != "" && !strings.ContainsAny(path, "*?")
	}
	raw, ok = strings.CutSuffix(raw, suffix)
	if !ok {
		return "", "", false
	}
	var filter struct {
		Path struct {
			NE string `json:"$ne"`
		} `json:"path"`
		Or []struct {
			And []pluginItem `json:"$and"`
		} `json:"$or"`
	}
	if json.Unmarshal([]byte(raw), &filter, json.RejectUnknownMembers(true)) != nil || len(filter.Or) != 1 || len(filter.Or[0].And) != 1 {
		return "", "", false
	}
	item := filter.Or[0].And[0]
	if !store.Name.MatchString(item.Repo) || item.Repo == "api" {
		return "", "", false
	}
	if item.Name == "" || strings.Contains(item.Name, "/") || strings.ContainsAny(item.Path+item.Name, "*?") {
		return "", "", false
	}
	if item.Path == "." && filter.Path.NE == "" {
		return item.Repo, item.Name, true
	}
	return item.Repo, item.Path + "/" + item.Name, filter.Path.NE == "."
}

func (s *Server) agentPluginQuery(w http.ResponseWriter, r *http.Request, i store.Identity) {
	w.Header().Set("Cache-Control", "private, no-cache")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		respondErr(w, store.ErrNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	repoName, path, ok := exactLookup(string(data))
	if err != nil || !ok {
		fail(w, 400, "unsupported_lookup", "Request one exact file. Patterns, properties and builds cannot be searched here.")
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, repoName)
	if err != nil {
		respondErr(w, err)
		return
	}
	if repo.Format == "generic" || repo.Format == "maven" {
		s.artifactoryFileQuery(w, r, i, repo, path)
		return
	}
	if repo.Format != store.AgentPluginsFormat {
		respondErr(w, store.ErrNotFound)
		return
	}
	if !pluginLookupPath(path) {
		fail(w, 400, "unsupported_lookup", "Request an exact plugin ZIP or marketplace document.")
		return
	}
	folder, file := ".", path
	var size int64
	var sum string
	var created time.Time
	if harness, index := pluginMarketplaces[path]; index {
		body, err := s.marketplaceBytes(r.Context(), i, repo, harness, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		size, sum = int64(len(body)), crypt.Digest(body)
	} else {
		resolved, err := s.agentPluginArchive(r.Context(), i, repo, path, "", false)
		if err != nil {
			respondErr(w, err)
			return
		}
		a := resolved.artifact
		index := strings.LastIndex(path, "/")
		folder, file = path[:index], path[index+1:]
		sum, size, created = a.Digest, a.Size, a.Created
	}
	item := map[string]any{"repo": repo.Name, "path": folder, "name": file, "type": "file", "size": size, "sha256": sum}
	if !created.IsZero() {
		item["created"] = created
		item["modified"] = created
	}
	writeAQL(w, item)
}

func writeAQL(w http.ResponseWriter, item map[string]any) {
	// The streaming client reads results before the range object.
	writeJSON(w, 200, struct {
		Results []any          `json:"results"`
		Range   map[string]int `json:"range"`
	}{[]any{item}, map[string]int{"start_pos": 0, "end_pos": 1, "total": 1}})
}
