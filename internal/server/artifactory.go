// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// JFrog's client, and the CI jobs that run it, address the files of generic and
// Maven repositories below /artifactory/REPOSITORY/, record builds at
// /artifactory/api/build and try a connection at the last address (ADR 0260).
const (
	artifactoryBuildEndpoint = "/artifactory/api/build"
	artifactoryPingEndpoint  = "/artifactory/api/system/ping"
)

// artifactoryFiles reports a request for a file of a generic or Maven repository
// at the address that JFrog's client uses.
func artifactoryFiles(r *http.Request, parts []string, repo store.Repository) bool {
	return parts[0] == "artifactory" && !strings.HasPrefix(r.URL.Path, "/artifactory/api/") && (repo.Format == "generic" || repo.Format == "maven")
}

// artifactoryStored answers an upload in the client's own terms. It takes the
// SHA-256 for its build information from here.
func (s *Server) artifactoryStored(w http.ResponseWriter, repo, path string, object blob.Object) {
	address := s.url("/artifactory/" + repo + "/" + path)
	writeJSON(w, http.StatusCreated, map[string]any{"repo": repo, "path": "/" + path, "size": strconv.FormatInt(object.Size, 10), "uri": address, "downloadUri": address,
		"checksums": map[string]string{"sha256": object.Digest}})
}

// artifactoryFileQuery answers the client's question for one exact file of a
// generic or Maven repository, which it asks before a download.
func (s *Server) artifactoryFileQuery(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	i.Path = path
	resolved, err := s.resolve(r.Context(), i, repo, path, forceRefresh(r))
	if err == nil {
		_, err = s.guardResolved(r.Context(), i, resolved)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	folder, file := ".", path
	if at := strings.LastIndex(path, "/"); at >= 0 {
		folder, file = path[:at], path[at+1:]
	}
	a := resolved.artifact
	sums, _, err := s.legacyChecksums(r.Context(), i, a, a.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	writeAQL(w, map[string]any{"repo": repo.Name, "path": folder, "name": file, "type": "file", "size": a.Size, "sha256": a.Digest, "actual_sha1": sums.SHA1, "actual_md5": sums.MD5, "created": a.Created, "modified": a.Created})
}

// legacyChecksums are the checksums by which JFrog's client compares files. They
// decide nothing in cratectl, which knows files by their SHA-256.
type legacyChecksums struct {
	SHA1 string `json:"sha1"`
	MD5  string `json:"md5"`
}

// legacyChecksums are kept with a generic file that the client uploaded. For any
// other file they are computed from its bytes, of which at most budget are read.
func (s *Server) legacyChecksums(ctx context.Context, i store.Identity, a store.Artifact, budget int64) (sums legacyChecksums, read int64, err error) {
	if json.Unmarshal(a.Metadata, &sums) == nil && len(sums.SHA1) == 40 && len(sums.MD5) == 32 {
		return sums, 0, nil
	}
	if a.Size > budget {
		return sums, 0, store.ErrMetadataLimit
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		return sums, 0, err
	}
	defer file.Close()
	taken := newLegacyHashes()
	if _, err := io.Copy(taken, file); err != nil {
		return sums, 0, err
	}
	return taken.sums(), a.Size, nil
}

type legacyHashes struct{ sha1, md5 hash.Hash }

func newLegacyHashes() legacyHashes {
	return legacyHashes{crypt.CompatibilityHash("sha1"), crypt.CompatibilityHash("md5")}
}

func (h legacyHashes) Write(p []byte) (int, error) {
	h.sha1.Write(p)
	return h.md5.Write(p)
}

func (h legacyHashes) sums() legacyChecksums {
	return legacyChecksums{hex.EncodeToString(h.sha1.Sum(nil)), hex.EncodeToString(h.md5.Sum(nil))}
}

// matches compares the checksums that a client sent with an upload.
func (c legacyChecksums) matches(header http.Header) bool {
	for name, want := range map[string]string{"X-Checksum-Sha1": c.SHA1, "X-Checksum-Md5": c.MD5} {
		if sent := header.Get(name); sent != "" && !strings.EqualFold(sent, want) {
			return false
		}
	}
	return true
}

// maxDescribedBytes bounds what is read to find the files that one build
// describes by their old checksums.
const maxDescribedBytes = 4 << 30

// digestsOf finds the SHA-256 of files that a build describes by name, SHA-1 and
// MD5. A description that fits two different files names neither.
func (s *Server) digestsOf(ctx context.Context, i store.Identity, described map[string]legacyChecksums) (map[string]string, error) {
	names := []string{}
	for name := range described {
		names = append(names, name)
	}
	candidates, err := s.DB.ArtifactsNamed(ctx, i, names)
	if err != nil {
		return nil, err
	}
	found, compared, budget := map[string]string{}, map[string]legacyChecksums{}, int64(maxDescribedBytes)
	for _, a := range candidates {
		sums, known := compared[a.Digest]
		if !known {
			var read int64
			if sums, read, err = s.legacyChecksums(ctx, i, a, budget); err != nil {
				return nil, err
			}
			compared[a.Digest], budget = sums, budget-read
		}
		name := a.Path[strings.LastIndex(a.Path, "/")+1:]
		want := described[name]
		if !strings.EqualFold(sums.SHA1, want.SHA1) || want.MD5 != "" && !strings.EqualFold(sums.MD5, want.MD5) {
			continue
		}
		if earlier, twice := found[name]; twice && earlier != a.Digest {
			found[name] = ""
			continue
		}
		found[name] = a.Digest
	}
	return found, nil
}

// artifactoryBuild records a build that JFrog's client publishes. The client
// sends it again when it lost the answer, so the same build is no conflict.
func (s *Server) artifactoryBuild(w http.ResponseWriter, r *http.Request, i store.Identity) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPut || r.URL.RawQuery != "" {
		w.Header().Set("Allow", "PUT")
		fail(w, 405, "method_not_allowed", "Record a build with PUT, outside any JFrog project. Read builds at /api/v1/builds.")
		return
	}
	var document struct {
		Name, Number, Started string
		VCS                   []store.BuildVCS
		Agent                 *store.BuildAgent
		Properties            map[string]string
		Modules               []struct {
			ID        string
			Artifacts []struct {
				Name, Path, SHA256     string
				OriginalDeploymentRepo string
			}
			Dependencies []struct{ ID, SHA1, MD5, SHA256 string }
		}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil || json.Unmarshal(data, &document) != nil {
		fail(w, 400, "invalid_build_info", "Send the build information of JFrog's client in at most 4 MiB.")
		return
	}
	// The client gives no SHA-256 for a file that it downloaded.
	unknown := map[string]legacyChecksums{}
	for _, m := range document.Modules {
		for _, d := range m.Dependencies {
			if d.SHA256 == "" && d.SHA1 != "" {
				unknown[d.ID] = legacyChecksums{d.SHA1, d.MD5}
			}
		}
	}
	known, err := s.digestsOf(r.Context(), i, unknown)
	if errors.Is(err, store.ErrMetadataLimit) {
		fail(w, 409, "dependencies_alike", "Too many stored files have the names of files that this build downloaded. Give those files names of their own.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	build := store.BuildInfo{Name: document.Name, Number: document.Number, Started: document.Started, VCS: document.VCS, Agent: document.Agent, Props: document.Properties}
	for _, m := range document.Modules {
		module := store.BuildModule{ID: m.ID}
		for _, d := range m.Dependencies {
			digest := d.SHA256
			if digest == "" && unknown[d.ID] == (legacyChecksums{d.SHA1, d.MD5}) {
				digest = known[d.ID]
			}
			if digest == "" {
				fail(w, 409, "dependency_unknown", "The build names "+d.ID+" without its SHA-256, and no file of that name and SHA-1 is stored where you can read it.")
				return
			}
			module.Dependencies = append(module.Dependencies, store.BuildDependency{ID: d.ID, SHA256: digest})
		}
		for _, a := range m.Artifacts {
			output := store.BuildArtifact{Name: a.Name, SHA256: a.SHA256, Repository: a.OriginalDeploymentRepo}
			if output.Repository != "" {
				output.Path = a.Path
			}
			module.Artifacts = append(module.Artifacts, output)
		}
		build.Modules = append(build.Modules, module)
	}
	err = s.changed(w, r, func(ctx context.Context) error {
		_, err := s.DB.RecordBuild(ctx, i, build)
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		if recorded, readErr := s.DB.BuildByNumber(r.Context(), i, build.Name, build.Number); readErr == nil && recordedBefore(recorded, build) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if err != nil {
		respondErr(w, err)
	}
}

// recordedBefore reports whether a stored build has exactly the outputs and
// dependencies of a document, in its order.
func recordedBefore(recorded store.Build, build store.BuildInfo) bool {
	entries := []store.BuildEntry{}
	for _, m := range build.Modules {
		for _, a := range m.Artifacts {
			entries = append(entries, store.BuildEntry{Role: "output", Module: m.ID, Identifier: a.Name, Digest: a.SHA256})
		}
		for _, d := range m.Dependencies {
			entries = append(entries, store.BuildEntry{Role: "dependency", Module: m.ID, Identifier: d.ID, Digest: d.SHA256})
		}
	}
	return slices.EqualFunc(recorded.Entries, entries, func(a, b store.BuildEntry) bool {
		return a.Role == b.Role && a.Module == b.Module && a.Identifier == b.Identifier && a.Digest == b.Digest
	})
}
