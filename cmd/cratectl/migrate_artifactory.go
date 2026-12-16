// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Artifactory sources (ADR 0137) use the repository list, folder and file
// info APIs that every Artifactory edition serves; cutover uses repository
// blackout where the edition allows it.

const (
	artifactoryMaxAssets = 100000
	artifactoryMaxDepth  = 64
)

func artifactoryRepositories(ctx context.Context, n nexusSource) ([]nexusRepository, string, error) {
	raw, _, status, err := n.get(ctx, "/artifactory/api/repositories", 16<<20)
	if err != nil || status != 200 {
		return nil, "", fmt.Errorf("cannot list source repositories (HTTP %d)", status)
	}
	var listing []struct {
		Key         string `json:"key"`
		Type        string `json:"type"`
		PackageType string `json:"packageType"`
	}
	if json.Unmarshal(raw, &listing) != nil {
		return nil, "", errors.New("unreadable source repository list")
	}
	out := make([]nexusRepository, 0, len(listing))
	for _, r := range listing {
		kind := map[string]string{"LOCAL": "hosted", "FEDERATED": "hosted", "REMOTE": "proxy", "VIRTUAL": "group"}[strings.ToUpper(r.Type)]
		out = append(out, nexusRepository{Name: r.Key, Format: strings.ToLower(r.PackageType), Type: kind})
	}
	server := "Artifactory"
	if raw, _, status, err := n.get(ctx, "/artifactory/api/system/version", 1<<20); err == nil && status == 200 {
		var version struct {
			Version string `json:"version"`
			License string `json:"license"`
		}
		if json.Unmarshal(raw, &version) == nil && version.Version != "" {
			server = "Artifactory/" + version.Version
		}
	}
	return out, server, nil
}

// artifactoryAssets walks a repository's folders and reads each file's size
// and SHA-256.
func artifactoryAssets(ctx context.Context, n nexusSource, repo string) ([]nexusAsset, error) {
	out := []nexusAsset{}
	var walk func(folder string, depth int) error
	walk = func(folder string, depth int) error {
		if depth > artifactoryMaxDepth {
			return errors.New("source folder nesting exceeds its limit")
		}
		raw, _, status, err := n.get(ctx, "/artifactory/api/storage/"+url.PathEscape(repo)+(&url.URL{Path: folder}).EscapedPath(), 16<<20)
		if err != nil || status != 200 {
			return fmt.Errorf("cannot read %s%s (HTTP %d)", repo, folder, status)
		}
		var info struct {
			Children []struct {
				URI    string `json:"uri"`
				Folder bool   `json:"folder"`
			} `json:"children"`
			Size      string `json:"size"`
			Modified  string `json:"lastModified"`
			Checksums struct {
				SHA256 string `json:"sha256"`
			} `json:"checksums"`
		}
		if json.Unmarshal(raw, &info) != nil {
			return errors.New("unreadable source storage info")
		}
		for _, child := range info.Children {
			name := strings.TrimPrefix(child.URI, "/")
			if name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
				return errors.New("unsafe source path")
			}
			p := strings.TrimSuffix(folder, "/") + "/" + name
			if child.Folder {
				if err := walk(p, depth+1); err != nil {
					return err
				}
				continue
			}
			raw, _, status, err := n.get(ctx, "/artifactory/api/storage/"+url.PathEscape(repo)+(&url.URL{Path: p}).EscapedPath(), 1<<20)
			if err != nil || status != 200 {
				return fmt.Errorf("cannot read %s%s (HTTP %d)", repo, p, status)
			}
			var file struct {
				Size      string `json:"size"`
				Modified  string `json:"lastModified"`
				Checksums struct {
					SHA256 string `json:"sha256"`
				} `json:"checksums"`
			}
			if json.Unmarshal(raw, &file) != nil {
				return errors.New("unreadable source file info")
			}
			size, err := strconv.ParseInt(file.Size, 10, 64)
			if err != nil {
				size = -1
			}
			if len(out) >= artifactoryMaxAssets {
				return errors.New("source repository exceeds the asset limit")
			}
			out = append(out, nexusAsset{Path: strings.TrimPrefix(p, "/"), Size: size, SHA256: file.Checksums.SHA256, Modified: file.Modified})
		}
		return nil
	}
	if err := walk("/", 0); err != nil {
		return nil, err
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// artifactoryInventoryDigest fingerprints the mapped source repositories'
// paths, sizes and digests.
func artifactoryInventoryDigest(ctx context.Context, n nexusSource, pairs [][2]string) (string, error) {
	var b strings.Builder
	for _, pair := range pairs {
		assets, err := artifactoryAssets(ctx, n, pair[0])
		if err != nil {
			return "", err
		}
		for _, a := range assets {
			fmt.Fprintf(&b, "%s\x00%s\x00%d\x00%s\n", pair[0], a.Path, a.Size, a.SHA256)
		}
	}
	return crypt.Digest([]byte(b.String())), nil
}

// artifactorySwitch blacks out (cutover) or restores (rollback) the mapped
// repositories where the source's edition allows it. An edition without
// that API needs the operator to freeze writes by hand and pass
// --source-frozen; cutover then records the source inventory fingerprint,
// and rollback reports a later change.
func artifactorySwitch(ctx context.Context, n nexusSource, pairs [][2]string, state, command string, recorded map[string]string, out io.Writer) error {
	changed := map[string]string{}
	fingerprint, err := artifactoryInventoryDigest(ctx, n, pairs)
	if err != nil {
		return err
	}
	for _, pair := range pairs {
		if n.frozen {
			changed[pair[0]] = "frozen by operator"
			continue
		}
		body, _ := json.Marshal(map[string]bool{"blackedOut": command == "cutover"})
		req, err := http.NewRequestWithContext(ctx, "POST", n.base+"/artifactory/api/repositories/"+url.PathEscape(pair[0]), bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.SetBasicAuth(n.user, n.password)
		req.Header.Set("Content-Type", "application/json")
		response, err := n.client.Do(req)
		if err != nil {
			return err
		}
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		response.Body.Close()
		if response.StatusCode != 200 && response.StatusCode != 204 {
			if bytes.Contains(detail, []byte("Artifactory Pro")) {
				return fmt.Errorf("the source's edition cannot change repository state through its API: freeze writes to %s by hand, then rerun %s with --source-frozen", pair[0], command)
			}
			return fmt.Errorf("the source refused the change to %s (HTTP %d)", pair[0], response.StatusCode)
		}
		changed[pair[0]] = map[string]string{"cutover": "available -> blacked out", "rollback": "blacked out -> available"}[command]
	}
	result := map[string]any{command: changed, "at": time.Now().UTC().Format(time.RFC3339), "source_inventory_sha256": fingerprint}
	if command == "cutover" {
		recorded["source_inventory_sha256"] = fingerprint
		if err := writeState(state, "cutover.json", recorded); err != nil {
			return err
		}
	} else {
		result["source_changed_since_cutover"] = recorded["source_inventory_sha256"] != fingerprint
	}
	return json.NewEncoder(out).Encode(result)
}
