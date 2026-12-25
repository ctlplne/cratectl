// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
)

const rubyGemsDependencyNames = 200

// rubyGems serves a hosted RubyGems source: the compact index used by Bundler
// and current RubyGems, the Marshal specs indexes, gemspecs and dependency API
// used by older RubyGems, archives, gem push and gem yank. Marshal documents
// are generated from validated metadata; the registry never loads Marshal.
func (s *Server) rubyGems(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if repo.Mode == "proxy" {
		s.rubyGemsProxy(w, r, i, repo, request)
		return
	}
	if repo.Mode == "group" {
		// A group (ADR 0098) serves the hosted read surface from the
		// member that owns each gem name and refuses every write.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "A RubyGems group is read-only; push to a hosted member.")
			return
		}
		if s.rubyGemsGroupFromProxy(w, r, i, repo, request) {
			return
		}
	} else if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch request {
	case "api/v1/gems":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method_not_allowed", "Publish with gem push.")
			return
		}
		s.pushRubyGem(w, r, i, repo)
		return
	case "api/v1/gems/yank":
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			fail(w, 405, "method_not_allowed", "Remove a version with gem yank.")
			return
		}
		s.yankRubyGem(w, r, i, repo)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the gem source with GET or HEAD.")
		return
	}
	switch {
	case request == "versions":
		s.rubyGemsVersions(w, r, i, repo)
	case request == "names":
		s.rubyGemsNames(w, r, i, repo)
	case strings.HasPrefix(request, "info/"):
		s.rubyGemsInfo(w, r, i, repo, strings.TrimPrefix(request, "info/"))
	case request == "api/v1/dependencies" || request == "api/v1/dependencies.json":
		s.rubyGemsDependencies(w, r, i, repo, strings.HasSuffix(request, ".json"))
	case request == "specs.4.8.gz" || request == "latest_specs.4.8.gz" || request == "prerelease_specs.4.8.gz":
		s.rubyGemsSpecs(w, r, i, repo, strings.TrimSuffix(request, ".4.8.gz"))
	case strings.HasPrefix(request, "quick/Marshal.4.8/") && strings.HasSuffix(request, ".gemspec.rz"):
		s.rubyGemsGemspec(w, r, i, repo, strings.TrimSuffix(strings.TrimPrefix(request, "quick/Marshal.4.8/"), ".gemspec.rz"))
	case strings.HasPrefix(request, rubygem.GemDirectory) && strings.HasSuffix(request, ".gem"):
		s.rubyGemsArchive(w, r, i, repo, request)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func (s *Server) rubyGemsEntries(ctx context.Context, i store.Identity, repo store.Repository, name string) ([]store.RubyGemEntry, error) {
	var entries []store.RubyGemEntry
	var err error
	if repo.Mode == "group" {
		entries, err = s.DB.RubyGemsGroup(ctx, i, repo.Name, name, repo.SourceRevision, s.NativeVersionLimit)
	} else {
		entries, err = s.DB.RubyGems(ctx, i, repo.Name, name, s.NativeVersionLimit)
	}
	slices.SortFunc(entries, func(a, b store.RubyGemEntry) int {
		return cmp.Or(strings.Compare(a.Spec.Name, b.Spec.Name), rubygem.CompareVersions(a.Spec.Version, b.Spec.Version),
			strings.Compare(a.Spec.Platform, b.Spec.Platform))
	})
	return entries, err
}

// serveRubyGemsText serves a compact index file. Bundler accepts a byte range
// of a file it already holds and checks the whole file against the quoted
// MD5 ETag, so the ETag is the MD5 of the complete body.
func (s *Server) serveRubyGemsText(w http.ResponseWriter, r *http.Request, name, body string) {
	if int64(len(body)) > s.NativeMetadataBytes {
		respondErr(w, store.ErrMetadataLimit)
		return
	}
	sum := crypt.CompatibilityHash("md5")
	_, _ = io.WriteString(sum, body)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum.Sum(nil))+`"`)
	w.Header().Set("Accept-Ranges", "bytes")
	http.ServeContent(w, r, name, time.Time{}, strings.NewReader(body))
}

func (s *Server) serveRubyGemsBinary(w http.ResponseWriter, r *http.Request, name, media string, body []byte) {
	if int64(len(body)) > s.NativeMetadataBytes {
		respondErr(w, store.ErrMetadataLimit)
		return
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(body)+`"`)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}

func rubyGemsInfoFile(entries []store.RubyGemEntry) string {
	var body strings.Builder
	body.WriteString("---\n")
	for _, entry := range entries {
		body.WriteString(entry.Spec.CompactInfoLine(entry.Digest))
	}
	return body.String()
}

func (s *Server) rubyGemsVersions(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	entries, err := s.rubyGemsEntries(r.Context(), i, repo, "")
	if err != nil {
		respondErr(w, err)
		return
	}
	lines, created := rubyGemsVersionLines(entries)
	s.serveRubyGemsText(w, r, "versions", "created_at: "+created.Format(time.RFC3339)+"\n---\n"+lines)
}

// rubyGemsVersionLines renders the versions index lines of sorted entries,
// one per gem name with the MD5 of its info file, and the newest creation
// time among them.
func rubyGemsVersionLines(entries []store.RubyGemEntry) (string, time.Time) {
	created := time.Unix(0, 0).UTC()
	var lines strings.Builder
	for start := 0; start < len(entries); {
		end := start
		for end < len(entries) && entries[end].Spec.Name == entries[start].Spec.Name {
			if entries[end].Created.After(created) {
				created = entries[end].Created.UTC().Truncate(time.Second)
			}
			end++
		}
		versions := make([]string, 0, end-start)
		for _, entry := range entries[start:end] {
			version := entry.Spec.Version
			if entry.Spec.Platform != "" {
				version += "-" + entry.Spec.Platform
			}
			versions = append(versions, version)
		}
		sum := crypt.CompatibilityHash("md5")
		_, _ = io.WriteString(sum, rubyGemsInfoFile(entries[start:end]))
		lines.WriteString(entries[start].Spec.Name + " " + strings.Join(versions, ",") + " " + hex.EncodeToString(sum.Sum(nil)) + "\n")
		start = end
	}
	return lines.String(), created
}

func (s *Server) rubyGemsNames(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	entries, err := s.rubyGemsEntries(r.Context(), i, repo, "")
	if err != nil {
		respondErr(w, err)
		return
	}
	var body strings.Builder
	body.WriteString("---\n")
	for index, entry := range entries {
		if index == 0 || entries[index-1].Spec.Name != entry.Spec.Name {
			body.WriteString(entry.Spec.Name + "\n")
		}
	}
	s.serveRubyGemsText(w, r, "names", body.String())
}

func (s *Server) rubyGemsInfo(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name string) {
	entries, err := s.rubyGemsEntries(r.Context(), i, repo, name)
	if err == nil && len(entries) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveRubyGemsText(w, r, name, rubyGemsInfoFile(entries))
}

// rubyGemsDependencies answers the legacy dependency API. Without a gems
// parameter it confirms the API exists, which RubyGems probes before use.
func (s *Server) rubyGemsDependencies(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, asJSON bool) {
	names, ok := rubyGemsDependencyQuery(w, r)
	if !ok {
		return
	}
	var specs []rubygem.Spec
	for _, name := range names {
		if !rubygem.ValidName(name) {
			continue
		}
		entries, err := s.rubyGemsEntries(r.Context(), i, repo, name)
		if err != nil {
			respondErr(w, err)
			return
		}
		for _, entry := range entries {
			specs = append(specs, entry.Spec)
		}
	}
	s.writeRubyGemsDependencies(w, r, specs, asJSON)
}

// rubyGemsDependencyQuery reads the distinct names of a dependency API
// request, refusing more than the budget.
func rubyGemsDependencyQuery(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	var names []string
	for _, value := range r.URL.Query()["gems"] {
		for name := range strings.SplitSeq(value, ",") {
			if name != "" && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) > rubyGemsDependencyNames {
		fail(w, 422, "rubygems_dependency_budget", "Request at most 200 gems at once.")
		return nil, false
	}
	return names, true
}

// writeRubyGemsDependencies answers the dependency API with specs, as JSON or
// as the Marshal list older RubyGems reads.
func (s *Server) writeRubyGemsDependencies(w http.ResponseWriter, r *http.Request, specs []rubygem.Spec, asJSON bool) {
	if asJSON {
		out := make([]map[string]any, 0, len(specs))
		for _, spec := range specs {
			dependencies := [][2]string{}
			for _, dependency := range spec.RuntimeDependencies() {
				dependencies = append(dependencies, [2]string{dependency.Name, dependency.Requirement.String()})
			}
			out = append(out, map[string]any{"name": spec.Name, "number": spec.Version, "platform": spec.PlatformName(), "dependencies": dependencies})
		}
		body, err := json.Marshal(out, json.Deterministic(true))
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveRubyGemsBinary(w, r, "dependencies.json", "application/json", body)
		return
	}
	s.serveRubyGemsBinary(w, r, "dependencies", "application/octet-stream", rubygem.DependencyList(specs))
}

// rubyGemsSpecs serves specs (released), latest_specs (newest released per
// name and platform) and prerelease_specs as gzip-compressed Marshal.
func (s *Server) rubyGemsSpecs(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, kind string) {
	entries, err := s.rubyGemsEntries(r.Context(), i, repo, "")
	if err != nil {
		respondErr(w, err)
		return
	}
	var tuples []rubygem.NameTuple
	latest := map[[2]string]int{}
	for _, entry := range entries {
		prerelease := rubygem.Prerelease(entry.Spec.Version)
		switch {
		case kind == "prerelease_specs" && prerelease, kind == "specs" && !prerelease:
			tuples = append(tuples, entry.Spec.Tuple())
		case kind == "latest_specs" && !prerelease:
			key := [2]string{entry.Spec.Name, entry.Spec.Platform}
			if index, ok := latest[key]; ok {
				tuples[index] = entry.Spec.Tuple()
			} else {
				latest[key] = len(tuples)
				tuples = append(tuples, entry.Spec.Tuple())
			}
		}
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err = writer.Write(rubygem.SpecsIndex(tuples))
	if closeErr := writer.Close(); err != nil || closeErr != nil {
		respondErr(w, errors.Join(err, closeErr))
		return
	}
	s.serveRubyGemsBinary(w, r, kind+".4.8.gz", "application/octet-stream", compressed.Bytes())
}

// rubyGem reads one archive through the shared resolution path, so review,
// denial, lifecycle and repository grants apply exactly as for downloads, and
// the holding repository's signature policy admits it (ADR 0218): in a
// group, the member that serves it.
func (s *Server) rubyGem(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, store.RubyGem, error) {
	resolved, gem, err := s.rubyGemUnchecked(ctx, i, repo, path)
	if err == nil {
		err = admitRubyGem(resolved.source, gem)
	}
	return resolved, gem, err
}

func (s *Server) rubyGemUnchecked(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, store.RubyGem, error) {
	if repo.Mode == "group" {
		// The owner's archive is admitted again with the group's revision,
		// so group and member policy and grants are rechecked on download.
		artifact, source, gem, err := s.DB.RubyGemsGroupArtifact(ctx, i, repo.Name, path, repo.SourceRevision)
		if errors.Is(err, store.ErrNotFound) {
			if resolved, gem, ok, err := s.rubyGemsGroupProxyArchive(ctx, i, repo, path); ok || err != nil {
				return resolved, gem, err
			}
		}
		return resolvedArtifact{artifact: artifact, source: source, groups: []string{repo.Name},
			groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}}, gem, err
	}
	resolved, err := s.resolve(ctx, i, repo, path, false)
	if err != nil {
		return resolved, store.RubyGem{}, err
	}
	gem, err := store.ValidateRubyGemArtifact(resolved.artifact)
	return resolved, gem, err
}

func (s *Server) rubyGemsGemspec(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, fullName string) {
	_, gem, err := s.rubyGem(r.Context(), i, repo, rubygem.GemDirectory+fullName+".gem")
	if err != nil {
		respondErr(w, err)
		return
	}
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	_, err = writer.Write(rubygem.Gemspec(gem.Spec))
	if closeErr := writer.Close(); err != nil || closeErr != nil {
		respondErr(w, errors.Join(err, closeErr))
		return
	}
	s.serveRubyGemsBinary(w, r, fullName+".gemspec.rz", "application/octet-stream", compressed.Bytes())
}

func (s *Server) rubyGemsArchive(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	resolved, gem, err := s.rubyGem(r.Context(), i, repo, path)
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+gem.Spec.FullName()+`.gem"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// pushRubyGem accepts the raw archive gem push sends. Bytes are staged and
// synced before inspection, and the reference commits through the journal.
func (s *Server) pushRubyGem(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	if r.ContentLength > rubygem.MaxGemBytes {
		fail(w, 413, "rubygems_archive_budget", "Reduce the gem within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, rubygem.MaxGemBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "rubygems_archive_budget", "Reduce the gem within the upload limit.")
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
	spec, signed, err := rubygem.InspectSigned(ctx, file, object.Size)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if errors.Is(err, rubygem.ErrPackage) {
		fail(w, 422, "invalid_rubygem", "Push a bounded .gem built by gem build: standard members, a plain YAML specification, contained file names and matching checksums.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	signature, err := rubyGemsSignature(repo, signed, time.Now())
	if err != nil {
		respondErr(w, err)
		return
	}
	encoded, err := json.Marshal(store.RubyGem{Spec: spec, Validated: true, Signature: signature}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishRubyGem(ctx, i, repo.Name, store.Artifact{Path: spec.GemPath(), Digest: object.Digest, Size: object.Size,
		MediaType: store.RubyGemsMedia, Metadata: encoded}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "Successfully registered gem: "+spec.Name+" ("+spec.Version+")")
}

// yankRubyGem maps gem yank onto the artifact lifecycle delete, bound to the
// exact digest and revision read in the same request. Restore stays an
// explicit lifecycle action.
func (s *Server) yankRubyGem(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil {
		fail(w, 413, "request_limit", "Limit the yank request to 4 KiB.")
		return
	}
	form, err := url.ParseQuery(string(data))
	if err != nil || len(form["gem_name"]) != 1 || len(form["version"]) != 1 || len(form["platform"]) > 1 {
		fail(w, 400, "invalid_rubygems_yank", "Name one gem and version.")
		return
	}
	tuple := rubygem.NameTuple{Name: form.Get("gem_name"), Version: form.Get("version"), Platform: form.Get("platform")}
	if tuple.Platform == "ruby" {
		tuple.Platform = ""
	}
	if !rubygem.ValidName(tuple.Name) || !rubygem.ValidVersion(tuple.Version) || len(tuple.Platform) > 128 {
		fail(w, 400, "invalid_rubygems_yank", "Name one gem and version.")
		return
	}
	path := rubygem.GemDirectory + tuple.FullName() + ".gem"
	state, err := s.DB.ArtifactState(r.Context(), i, repo.Name, path)
	if err == nil && state.Deleted {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	input := store.ArtifactStateRequest{Path: path, Digest: state.Digest, Action: "delete", ExpectedRevision: state.Revision, Reason: "gem yank"}
	body, err := json.Marshal(input, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	key := "rubygems-yank-" + state.Digest[:32] + "-" + strconv.FormatInt(state.Revision, 10)
	fingerprint := crypt.Digest(append([]byte("DELETE\n"+r.URL.Path+"\n"), body...))
	if _, err := s.DB.ChangeArtifactState(r.Context(), i, repo.Name, key, fingerprint, input, s.NativeVersionLimit, nil); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "Successfully deleted gem: "+tuple.Name+" ("+tuple.Version+")")
}
