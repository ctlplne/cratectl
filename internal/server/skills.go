// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/skills"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	skillsUploadScope   = "skills-file-upload"
	skillsStorageScope  = "skills-file-stored"
	skillsGrantLifetime = time.Hour
	skillsPublishBytes  = 1 << 20
	skillsPublishWait   = 10 * time.Minute
	skillsPageLimit     = 200
)

// skillsProtocolResponse marks a Skills repository request, whose errors are
// plain text as ClawHub's are.
type skillsProtocolResponse struct{ http.ResponseWriter }

func (w skillsProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w skillsProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

// skillsView is the set of consumable versions a request may see, each with
// the repository that holds it: the hosted repository itself, or in a group
// the member that owns the slug.
type skillsView struct {
	entries []store.SkillsEntry
	holder  map[string]string
	// cache is the cache outcome of the proxy catalog one slug's view was
	// read from; empty for hosted views and listings.
	cache string
}

// skillsRegistry serves a Skills repository (ADR 0158) at /skills/REPO as a
// ClawHub registry: stock clawhub searches, inspects, installs and publishes
// with --registry naming this URL. Nothing a skill contains is executed.
func (s *Server) skillsRegistry(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" && repo.Mode != "group" && repo.Mode != "proxy" {
		respondErr(w, store.ErrNotFound)
		return
	}
	base := "/skills/" + repo.Name
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	if write && repo.Mode != "hosted" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Skills "+repo.Mode+" is read-only; publish to a hosted repository.")
		return
	}
	switch {
	case p == "api/v1/whoami":
		if skillsRead(w, r) {
			role := "user"
			if i.Role == "admin" {
				role = "admin"
			}
			writeJSON(w, 200, map[string]any{"user": map[string]any{"handle": i.Actor, "displayName": i.Actor, "image": nil, "role": role}})
		}
	case p == "api/v1/search":
		if skillsRead(w, r) {
			s.skillsSearch(w, r, i, repo)
		}
	case p == "api/v1/skills" && r.Method == http.MethodPost:
		s.skillsPublish(w, r, i, repo)
	case p == "api/v1/skills":
		if skillsRead(w, r) {
			s.skillsList(w, r, i, repo)
		}
	case p == "api/v1/skills/-/upload-url":
		if skillsMethod(w, r, http.MethodPost) {
			s.skillsUploadURL(w, r, i, repo, base)
		}
	case strings.HasPrefix(p, "api/v1/skills/-/uploads/"):
		if skillsMethod(w, r, http.MethodPost) {
			s.skillsUpload(w, r, i, repo, strings.TrimPrefix(p, "api/v1/skills/-/uploads/"))
		}
	case p == "api/v1/resolve":
		if skillsRead(w, r) {
			s.skillsResolve(w, r, i, repo)
		}
	case p == "api/v1/download":
		if skillsRead(w, r) {
			s.skillsDownload(w, r, i, repo)
		}
	case strings.HasPrefix(p, "api/v1/skills/"):
		parts := strings.Split(strings.TrimPrefix(p, "api/v1/skills/"), "/")
		slug := parts[0]
		if !skills.ValidSlug(slug) {
			respondErr(w, store.ErrNotFound)
			return
		}
		switch {
		case len(parts) == 1 && r.Method == http.MethodDelete:
			s.skillsChangeState(w, r, i, repo, slug, "", "delete")
		case len(parts) == 1:
			if skillsRead(w, r) {
				s.skillsDetail(w, r, i, repo, slug)
			}
		case len(parts) == 2 && parts[1] == "undelete":
			if skillsMethod(w, r, http.MethodPost) {
				s.skillsChangeState(w, r, i, repo, slug, "", "restore")
			}
		case len(parts) == 3 && parts[1] == "versions" && r.Method == http.MethodDelete:
			s.skillsChangeState(w, r, i, repo, slug, parts[2], "delete")
		case len(parts) == 4 && parts[1] == "versions" && parts[3] == "restore":
			if skillsMethod(w, r, http.MethodPost) {
				s.skillsChangeState(w, r, i, repo, slug, parts[2], "restore")
			}
		case len(parts) == 2 && parts[1] == "versions":
			if skillsRead(w, r) {
				s.skillsVersions(w, r, i, repo, slug)
			}
		case len(parts) == 3 && parts[1] == "versions":
			if skillsRead(w, r) {
				s.skillsVersion(w, r, i, repo, slug, parts[2])
			}
		default:
			respondErr(w, store.ErrNotFound)
		}
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func skillsRead(w http.ResponseWriter, r *http.Request) bool {
	return skillsMethod(w, r, http.MethodGet, http.MethodHead)
}

func skillsMethod(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	if slices.Contains(allowed, r.Method) {
		return true
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	fail(w, 405, "method_not_allowed", "Use "+strings.Join(allowed, " or ")+" for this ClawHub endpoint.")
	return false
}

// skillsView reads the consumable versions of one slug, or of every slug. A
// proxy answers one slug from its admitted upstream catalog and every slug
// from the catalogs it holds.
func (s *Server) skillsView(ctx context.Context, i store.Identity, repo store.Repository, slug string, force bool) (skillsView, error) {
	view := skillsView{holder: map[string]string{}}
	if repo.Mode == "proxy" {
		var err error
		if slug == "" {
			view.entries, err = s.skillsProxyCatalogEntries(ctx, i, repo)
		} else {
			view.entries, view.cache, err = s.skillsProxyEntries(ctx, i, repo, slug, force)
		}
		for _, e := range view.entries {
			view.holder[e.Version.Slug] = repo.Name
		}
		return view, err
	}
	if repo.Mode == "group" {
		byMember, err := s.DB.SkillsGroupVersions(ctx, i, repo.Name, slug, repo.SourceRevision, s.NativeVersionLimit)
		if err != nil && !(errors.Is(err, store.ErrNotFound) && slug != "") {
			return view, err
		}
		for member, entries := range byMember {
			for _, e := range entries {
				view.entries = append(view.entries, e)
				view.holder[e.Version.Slug] = member
			}
		}
		// Proxy members, in member order, answer only for slugs no hosted
		// member holds. A hosted owner keeps its slug even while none of its
		// versions is consumable, so a denial there is never answered by a
		// proxy's copy (ADR 0094).
		proxies, err := s.DB.SkillsGroupProxies(ctx, i, repo.Name, slug, repo.SourceRevision)
		if err != nil {
			return view, err
		}
		for _, proxy := range proxies {
			if slug != "" {
				if len(view.entries) > 0 || len(byMember) > 0 {
					break
				}
				entries, cache, err := s.skillsProxyEntries(ctx, i, proxy, slug, force)
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				if err != nil {
					return view, err
				}
				view.cache = cache
				for _, e := range entries {
					view.entries = append(view.entries, e)
					view.holder[e.Version.Slug] = proxy.Name
				}
				continue
			}
			entries, err := s.skillsProxyCatalogEntries(ctx, i, proxy)
			if err != nil {
				return view, err
			}
			slugs := make([]string, 0, len(entries))
			for _, e := range entries {
				slugs = append(slugs, e.Version.Slug)
			}
			owned, err := s.DB.SkillsGroupHostedSlugs(ctx, i, repo.Name, repo.SourceRevision, slugs)
			if err != nil {
				return view, err
			}
			for _, e := range entries {
				if _, held := view.holder[e.Version.Slug]; held && view.holder[e.Version.Slug] != proxy.Name || owned[e.Version.Slug] {
					continue
				}
				// A namespace owner confines a slug to its member.
				if !slices.Contains(store.MembersForPath(repo, e.Version.Slug+"/"), proxy.Name) {
					continue
				}
				view.entries = append(view.entries, e)
				view.holder[e.Version.Slug] = proxy.Name
			}
		}
		if slug != "" && len(view.entries) == 0 {
			return view, store.ErrNotFound
		}
		return view, nil
	}
	entries, err := s.DB.SkillsVersions(ctx, i, repo.Name, slug, s.NativeVersionLimit)
	for _, e := range entries {
		view.holder[e.Version.Slug] = repo.Name
	}
	view.entries = entries
	return view, err
}

// skillSummary is one slug's consumable versions, newest publication first,
// and the version its latest tag names.
type skillSummary struct {
	slug     string
	versions []store.SkillsEntry
	latest   store.SkillsEntry
	tags     map[string]string
}

// summarize groups versions by slug. Each tag names the most recently
// published version that carried it; a version published without tags
// carries latest. With no tagged version left, latest is the highest
// version.
func summarize(entries []store.SkillsEntry) []skillSummary {
	bySlug := map[string][]store.SkillsEntry{}
	for _, e := range entries {
		bySlug[e.Version.Slug] = append(bySlug[e.Version.Slug], e)
	}
	out := make([]skillSummary, 0, len(bySlug))
	for slug, versions := range bySlug {
		slices.SortFunc(versions, func(a, b store.SkillsEntry) int {
			if c := cmp.Compare(b.Version.Published, a.Version.Published); c != 0 {
				return c
			}
			return skillsVersionCompare(b.Version.Version, a.Version.Version)
		})
		sum := skillSummary{slug: slug, versions: versions, tags: map[string]string{}}
		for _, e := range versions {
			tags := e.Version.Tags
			if len(tags) == 0 {
				tags = []string{"latest"}
			}
			for _, tag := range tags {
				if _, set := sum.tags[tag]; !set {
					sum.tags[tag] = e.Version.Version
				}
			}
		}
		sum.latest = versions[0]
		if latest, ok := sum.tags["latest"]; ok {
			for _, e := range versions {
				if e.Version.Version == latest {
					sum.latest = e
					break
				}
			}
		} else {
			for _, e := range versions {
				if skillsVersionCompare(e.Version.Version, sum.latest.Version.Version) > 0 {
					sum.latest = e
				}
			}
			sum.tags["latest"] = sum.latest.Version.Version
		}
		out = append(out, sum)
	}
	slices.SortFunc(out, func(a, b skillSummary) int { return cmp.Compare(a.slug, b.slug) })
	return out
}

func skillsVersionCompare(a, b string) int {
	left, errLeft := semver.StrictNewVersion(a)
	right, errRight := semver.StrictNewVersion(b)
	if errLeft != nil || errRight != nil {
		return cmp.Compare(a, b)
	}
	return left.Compare(right)
}

func (sum skillSummary) owner() string { return sum.latest.Version.Owner }

func (sum skillSummary) created() int64 { return sum.versions[len(sum.versions)-1].Version.Published }

func (sum skillSummary) updated() int64 { return sum.versions[0].Version.Published }

func skillsOwnerJSON(handle string) map[string]any {
	return map[string]any{"handle": handle, "displayName": handle, "image": nil}
}

func skillsVersionJSON(e store.SkillsEntry) map[string]any {
	return map[string]any{"version": e.Version.Version, "createdAt": e.Version.Published, "changelog": e.Version.Changelog, "license": nil}
}

func (sum skillSummary) skillJSON() map[string]any {
	return map[string]any{"slug": sum.slug, "displayName": sum.latest.Version.DisplayName, "summary": sum.latest.Version.Summary,
		"tags": sum.tags, "stats": map[string]int{"versions": len(sum.versions)},
		"createdAt": sum.created(), "updatedAt": sum.updated()}
}

// skillsFind reads one slug's summary; ownerHandle, when given, must name
// its owner.
func (s *Server) skillsFind(ctx context.Context, i store.Identity, repo store.Repository, slug, ownerHandle string, force bool) (skillSummary, skillsView, error) {
	view, err := s.skillsView(ctx, i, repo, slug, force)
	if err != nil {
		return skillSummary{}, view, err
	}
	all := summarize(view.entries)
	if len(all) != 1 || ownerHandle != "" && !strings.EqualFold(strings.TrimPrefix(ownerHandle, "@"), all[0].owner()) {
		return skillSummary{}, view, store.ErrNotFound
	}
	return all[0], view, nil
}

// labelSkillsCache reports, on a response rendered from a proxy catalog,
// that catalog's cache outcome, as other proxied metadata does.
func labelSkillsCache(w http.ResponseWriter, view skillsView) {
	if view.cache != "" {
		w.Header().Set("X-Cratectl-Cache", view.cache)
	}
}

func (s *Server) skillsDetail(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, slug string) {
	sum, view, err := s.skillsFind(r.Context(), i, repo, slug, r.URL.Query().Get("ownerHandle"), forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	labelSkillsCache(w, view)
	s.writeSkillsJSON(w, r, map[string]any{"skill": sum.skillJSON(), "latestVersion": skillsVersionJSON(sum.latest), "metadata": nil,
		"owner": skillsOwnerJSON(sum.owner()), "moderation": nil})
}

// skillsVersions lists a skill's versions, newest publication first, in
// pages of at most 200; the cursor is the last version of the page.
func (s *Server) skillsVersions(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, slug string) {
	q := r.URL.Query()
	sum, view, err := s.skillsFind(r.Context(), i, repo, slug, q.Get("ownerHandle"), forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	labelSkillsCache(w, view)
	limit, ok := skillsLimit(q.Get("limit"), 50)
	if !ok {
		fail(w, 400, "invalid_limit", "Ask for 1 to 200 items.")
		return
	}
	start := 0
	if cursor := q.Get("cursor"); cursor != "" {
		start = slices.IndexFunc(sum.versions, func(e store.SkillsEntry) bool { return e.Version.Version == cursor }) + 1
		if start == 0 {
			fail(w, 400, "invalid_cursor", "Continue from a cursor this listing returned.")
			return
		}
	}
	items := []map[string]any{}
	var next any
	for n := start; n < len(sum.versions); n++ {
		if len(items) == limit {
			next = sum.versions[n-1].Version.Version
			break
		}
		e := sum.versions[n]
		items = append(items, map[string]any{"version": e.Version.Version, "createdAt": e.Version.Published, "changelog": e.Version.Changelog, "changelogSource": nil})
	}
	s.writeSkillsJSON(w, r, map[string]any{"items": items, "nextCursor": next})
}

func (s *Server) skillsVersion(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, slug, version string) {
	sum, view, err := s.skillsFind(r.Context(), i, repo, slug, r.URL.Query().Get("ownerHandle"), forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	labelSkillsCache(w, view)
	for _, e := range sum.versions {
		if e.Version.Version == version {
			detail := skillsVersionJSON(e)
			detail["changelogSource"] = nil
			s.writeSkillsJSON(w, r, map[string]any{"version": detail, "skill": map[string]string{"slug": slug, "displayName": e.Version.DisplayName},
				"fingerprint": e.Version.Fingerprint, "sha256": e.Digest})
			return
		}
	}
	respondErr(w, store.ErrNotFound)
}

func skillsLimit(value string, fallback int) (int, bool) {
	if value == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(value)
	return n, err == nil && n >= 1 && n <= skillsPageLimit
}

// skillsSearch matches the query against slugs, display names and summaries
// of the skills the caller may consume: exact slugs first, then slug
// prefixes, then other matches.
func (s *Server) skillsSearch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	limit, ok := skillsLimit(q.Get("limit"), 20)
	if query == "" || len(query) > 256 || !ok {
		fail(w, 400, "invalid_search", "Search with q of 1 to 256 characters and a limit of 1 to 200.")
		return
	}
	view, err := s.skillsView(r.Context(), i, repo, "", false)
	if err != nil {
		respondErr(w, err)
		return
	}
	lower := strings.ToLower(query)
	type hit struct {
		sum   skillSummary
		score float64
	}
	hits := []hit{}
	for _, sum := range summarize(view.entries) {
		if !store.SkillsSlugMatches(sum.latest.Version, query) {
			continue
		}
		score := 1.0
		switch {
		case sum.slug == lower:
			score = 3
		case strings.HasPrefix(sum.slug, lower):
			score = 2
		}
		if q.Get("mode") == "exact" && score < 3 {
			continue
		}
		hits = append(hits, hit{sum, score})
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return cmp.Compare(b.score, a.score) })
	results := []map[string]any{}
	for _, h := range hits[:min(len(hits), limit)] {
		results = append(results, map[string]any{"slug": h.sum.slug, "displayName": h.sum.latest.Version.DisplayName, "summary": h.sum.latest.Version.Summary,
			"version": h.sum.latest.Version.Version, "score": h.score, "updatedAt": h.sum.updated(),
			"ownerHandle": h.sum.owner(), "owner": skillsOwnerJSON(h.sum.owner())})
	}
	s.writeSkillsJSON(w, r, map[string]any{"results": results})
}

// skillsList browses skills, most recently updated first, in pages of at
// most 200; the cursor names the last slug of the page.
func (s *Server) skillsList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	q := r.URL.Query()
	limit, ok := skillsLimit(q.Get("limit"), 25)
	if !ok {
		fail(w, 400, "invalid_limit", "Ask for 1 to 200 items.")
		return
	}
	view, err := s.skillsView(r.Context(), i, repo, "", false)
	if err != nil {
		respondErr(w, err)
		return
	}
	all := summarize(view.entries)
	prefix := strings.ToLower(q.Get("prefix"))
	all = slices.DeleteFunc(all, func(sum skillSummary) bool {
		return !strings.HasPrefix(sum.slug, prefix) || q.Get("owner") != "" && !strings.EqualFold(q.Get("owner"), sum.owner())
	})
	slices.SortStableFunc(all, func(a, b skillSummary) int {
		if c := cmp.Compare(b.updated(), a.updated()); c != 0 {
			return c
		}
		return cmp.Compare(a.slug, b.slug)
	})
	start := 0
	if cursor := q.Get("cursor"); cursor != "" {
		start = slices.IndexFunc(all, func(sum skillSummary) bool { return sum.slug == cursor }) + 1
		if start == 0 {
			fail(w, 400, "invalid_cursor", "Continue from a cursor this listing returned.")
			return
		}
	}
	items := []map[string]any{}
	var next any
	for n := start; n < len(all); n++ {
		if len(items) == limit {
			next = all[n-1].slug
			break
		}
		item := all[n].skillJSON()
		item["ownerHandle"] = all[n].owner()
		item["latestVersion"] = skillsVersionJSON(all[n].latest)
		item["metadata"] = nil
		items = append(items, item)
	}
	s.writeSkillsJSON(w, r, map[string]any{"items": items, "nextCursor": next})
}

// skillsResolve names the version whose files carry a fingerprint, so the
// client can tell an installed skill from a locally changed one.
func (s *Server) skillsResolve(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	q := r.URL.Query()
	sum, view, err := s.skillsFind(r.Context(), i, repo, q.Get("slug"), q.Get("ownerHandle"), forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	labelSkillsCache(w, view)
	var match any
	for _, e := range sum.versions {
		if e.Version.Fingerprint == q.Get("hash") {
			match = map[string]string{"version": e.Version.Version}
			break
		}
	}
	s.writeSkillsJSON(w, r, map[string]any{"match": match, "latestVersion": map[string]string{"version": sum.latest.Version.Version}})
}

// skillsDownload serves a version's ZIP (the latest without a version)
// through the common read path, so lifecycle, review and policy apply.
func (s *Server) skillsDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	q := r.URL.Query()
	slug, version := q.Get("slug"), q.Get("version")
	if !skills.ValidSlug(slug) || version != "" && !skills.ValidVersion(version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	if version == "" || q.Get("ownerHandle") != "" || q.Get("tag") != "" {
		sum, _, err := s.skillsFind(r.Context(), i, repo, slug, q.Get("ownerHandle"), forceRefresh(r))
		if err != nil {
			respondErr(w, err)
			return
		}
		if tag := q.Get("tag"); tag != "" {
			version = sum.tags[tag]
		} else if version == "" {
			version = sum.latest.Version.Version
		}
		if version == "" {
			respondErr(w, store.ErrNotFound)
			return
		}
	}
	path := skills.PackagePath(slug, version)
	if repo.Mode == "proxy" {
		resolved, err := s.skillsProxyFile(r.Context(), i, repo, slug, version, forceRefresh(r))
		if err == nil {
			_, err = store.ValidateSkillsArtifact(resolved.artifact)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+slug+"-"+version+`.zip"`)
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	if repo.Mode == "group" {
		artifact, source, err := s.DB.SkillsGroupArtifact(r.Context(), i, repo.Name, slug, version, repo.SourceRevision)
		if errors.Is(err, store.ErrNotFound) && source.Name == "" {
			// No hosted member holds the slug: the first proxy member that
			// offers it serves the version, under the group's policy too. A
			// hosted owner lacking the version answers for it, so a proxy
			// never supplies a version of a slug a hosted member owns.
			if resolved, ok, perr := s.skillsGroupProxyFile(r, i, repo, slug, version); ok || perr != nil {
				if perr != nil {
					respondErr(w, perr)
					return
				}
				w.Header().Set("Content-Disposition", `attachment; filename="`+slug+"-"+version+`.zip"`)
				s.serveResolvedArtifact(w, r, i, resolved)
				return
			}
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+slug+"-"+version+`.zip"`)
		s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
			groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
		return
	}
	resolved, err := s.resolve(r.Context(), i, repo, path, false)
	if err == nil {
		_, err = store.ValidateSkillsArtifact(resolved.artifact)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+slug+"-"+version+`.zip"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// skillsGroupProxyFile resolves a version through the group's first proxy
// member whose catalog offers the slug; ok is false when none does.
func (s *Server) skillsGroupProxyFile(r *http.Request, i store.Identity, group store.Repository, slug, version string) (resolvedArtifact, bool, error) {
	proxies, err := s.DB.SkillsGroupProxies(r.Context(), i, group.Name, slug, group.SourceRevision)
	if err != nil {
		return resolvedArtifact{}, false, err
	}
	for _, proxy := range proxies {
		entries, _, err := s.skillsProxyEntries(r.Context(), i, proxy, slug, forceRefresh(r))
		if errors.Is(err, store.ErrNotFound) || err == nil && len(entries) == 0 {
			continue
		}
		if err != nil {
			return resolvedArtifact{}, false, err
		}
		resolved, err := s.skillsProxyFile(r.Context(), i, proxy, slug, version, forceRefresh(r))
		if err == nil {
			_, err = store.ValidateSkillsArtifact(resolved.artifact)
		}
		if err != nil {
			return resolvedArtifact{}, false, err
		}
		resolved.groups, resolved.groupRevisions = []string{group.Name}, map[string]int64{group.Name: group.SourceRevision}
		return resolved, true, nil
	}
	return resolvedArtifact{}, false, nil
}

func (s *Server) writeSkillsJSON(w http.ResponseWriter, r *http.Request, value any) {
	body, err := json.Marshal(value)
	if err == nil && int64(len(body)) > s.NativeMetadataBytes {
		err = store.ErrMetadataLimit
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// skillsUploadURL issues a sealed ticket for one file of a publication. The
// ticket names the caller's credential, the repository and the file's path,
// size and SHA-256; redeeming it authenticates again.
func (s *Server) skillsUploadURL(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	if err := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); err != nil {
		respondErr(w, err)
		return
	}
	var v struct {
		Path        string `json:"path"`
		Size        int64  `json:"size"`
		SHA256      string `json:"sha256"`
		ContentType string `json:"contentType"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	if err != nil || json.Unmarshal(body, &v) != nil || !skills.ValidFilePath(v.Path) || v.Size < 0 || v.Size > skills.MaxFileBytes ||
		!skills.ValidDigest(v.SHA256) || len(v.ContentType) > 255 {
		fail(w, 400, "invalid_skills_upload", "Name one file with a clean relative path, a size of at most 20 MiB and its SHA-256.")
		return
	}
	ticket, err := s.PaginationKey.SealGrant(skillsUploadScope, []string{i.Tenant, i.Actor, i.CredentialHash, repo.Name, v.Path, v.SHA256,
		strconv.FormatInt(v.Size, 10)}, time.Now().Add(skillsGrantLifetime))
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"uploadUrl": s.url(base + "/api/v1/skills/-/uploads/" + ticket), "uploadTicket": ticket})
}

// skillsUpload stores one file's bytes, checked against the ticket's size
// and SHA-256, and answers a sealed storage ID that publication redeems.
func (s *Server) skillsUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, ticket string) {
	fields, err := s.PaginationKey.OpenGrant(skillsUploadScope, ticket, time.Now())
	if err != nil || len(fields) != 7 || fields[0] != i.Tenant || fields[1] != i.Actor || fields[2] != i.CredentialHash || fields[3] != repo.Name {
		fail(w, 404, "not_found", "Request a new upload URL.")
		return
	}
	if err := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); err != nil {
		respondErr(w, err)
		return
	}
	size, _ := strconv.ParseInt(fields[6], 10, 64)
	if r.ContentLength >= 0 && r.ContentLength != size {
		fail(w, 422, "skills_size_mismatch", "Upload exactly the file's declared size.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), skillsPublishWait)
	defer cancel()
	_, err = s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, size), fields[5], size)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLength):
		fail(w, 422, "skills_size_mismatch", "Upload exactly the file's declared size.")
		return
	case errors.Is(err, blob.ErrDigest):
		fail(w, 422, "skills_digest_mismatch", "The uploaded bytes do not match the file's SHA-256.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	storage, err := s.PaginationKey.SealGrant(skillsStorageScope, fields, time.Now().Add(skillsGrantLifetime))
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"storageId": storage})
}

// skillsPublish assembles the uploaded files into one deterministic ZIP,
// reads SKILL.md's frontmatter as data, and commits the version through the
// mutation journal.
func (s *Server) skillsPublish(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	var v struct {
		Slug              string   `json:"slug"`
		DisplayName       string   `json:"displayName"`
		OwnerHandle       string   `json:"ownerHandle"`
		SourceOwnerHandle string   `json:"sourceOwnerHandle"`
		MigrateOwner      bool     `json:"migrateOwner"`
		Version           string   `json:"version"`
		Changelog         string   `json:"changelog"`
		AcceptLicense     bool     `json:"acceptLicenseTerms"`
		Tags              []string `json:"tags"`
		Categories        []string `json:"categories"`
		Topics            []string `json:"topics"`
		Source            any      `json:"source"`
		ForkOf            any      `json:"forkOf"`
		Files             []struct {
			Path         string `json:"path"`
			Size         int64  `json:"size"`
			StorageID    string `json:"storageId"`
			SHA256       string `json:"sha256"`
			ContentType  string `json:"contentType"`
			UploadTicket string `json:"uploadTicket"`
		} `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, skillsPublishBytes))
	if err != nil || json.Unmarshal(body, &v) != nil {
		fail(w, 400, "invalid_skills_publish", "Send the publication as JSON of at most 1 MiB.")
		return
	}
	if !skills.ValidSlug(v.Slug) || !skills.ValidVersion(v.Version) || strings.TrimSpace(v.DisplayName) == "" || len(v.DisplayName) > 256 ||
		len(v.Changelog) > 64<<10 || len(v.Tags) > 32 || slices.ContainsFunc(v.Tags, func(t string) bool { return !store.Name.MatchString(t) }) {
		fail(w, 422, "invalid_skills_publish", "Publish a valid slug and semantic version with a display name, a changelog of at most 64 KiB and at most 32 tags.")
		return
	}
	if v.MigrateOwner || v.SourceOwnerHandle != "" {
		fail(w, 422, "skills_owner_migration", "This registry does not migrate owners; publish as the skill's owner.")
		return
	}
	if v.OwnerHandle != "" && !strings.EqualFold(strings.TrimPrefix(v.OwnerHandle, "@"), i.Actor) && i.Role != "admin" {
		fail(w, 403, "skills_owner", "Publish as yourself; the skill's first publisher owns it.")
		return
	}
	files := make([]skills.File, 0, len(v.Files))
	for _, f := range v.Files {
		fields, err := s.PaginationKey.OpenGrant(skillsStorageScope, f.StorageID, time.Now())
		if err != nil || len(fields) != 7 || fields[0] != i.Tenant || fields[1] != i.Actor || fields[2] != i.CredentialHash || fields[3] != repo.Name ||
			fields[4] != f.Path || fields[5] != f.SHA256 || fields[6] != strconv.FormatInt(f.Size, 10) {
			fail(w, 422, "invalid_skills_file", "Upload every file through an upload URL from this repository before publishing.")
			return
		}
		files = append(files, skills.File{Path: f.Path, Size: f.Size, SHA256: f.SHA256})
	}
	if err := skills.ValidateFiles(files); err != nil {
		fail(w, 422, "invalid_skills_package", "Publish 1 to 1000 files of at most 50 MiB in all, with unique clean paths and exactly one SKILL.md at the root.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), skillsPublishWait)
	defer cancel()
	open := func(f skills.File) (io.ReadCloser, error) {
		return s.Blobs.OpenVerified(ctx, i.Tenant, f.SHA256, f.Size)
	}
	var manifest skills.Frontmatter
	for _, f := range files {
		if !skills.IsManifest(f.Path) {
			continue
		}
		file, err := open(f)
		if err != nil {
			respondErr(w, err)
			return
		}
		data, err := io.ReadAll(io.LimitReader(file, skills.MaxManifestBytes+1))
		file.Close()
		if err == nil {
			manifest, err = skills.ParseManifest(data)
		}
		if err != nil {
			fail(w, 422, "invalid_skills_manifest", "Give SKILL.md UTF-8 YAML frontmatter between --- lines, or none.")
			return
		}
	}
	reader, writer := io.Pipe()
	go func() { writer.CloseWithError(skills.WriteZip(writer, files, open)) }()
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(reader, skills.MaxPackageBytes+1<<20), "", -1)
	reader.CloseWithError(io.ErrClosedPipe)
	if err != nil {
		if errors.Is(err, skills.ErrInvalid) {
			fail(w, 422, "invalid_skills_package", "Every uploaded file must match its size and SHA-256.")
			return
		}
		respondErr(w, err)
		return
	}
	summary := manifest.Description
	if len(summary) > 1024 {
		summary = summary[:1024]
	}
	version := store.SkillsVersion{Slug: v.Slug, Version: v.Version, DisplayName: strings.TrimSpace(v.DisplayName), Summary: summary, Changelog: v.Changelog,
		Tags: v.Tags, Owner: i.Actor, Fingerprint: skills.Fingerprint(files), Files: len(files), Manifest: manifest, Published: time.Now().UnixMilli(), Validated: true}
	metadata, err := json.Marshal(version)
	if err != nil {
		respondErr(w, err)
		return
	}
	artifact := store.Artifact{Path: skills.PackagePath(v.Slug, v.Version), Digest: object.Digest, Size: object.Size, MediaType: store.SkillsPackageMedia, Metadata: metadata}
	if err := s.DB.PublishSkillsVersion(ctx, i, repo.Name, artifact); err != nil {
		if errors.Is(err, store.ErrDenied) {
			fail(w, 403, "skills_owner", "Only the skill's owner or an administrator publishes its versions.")
			return
		}
		respondErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "skillId": v.Slug, "versionId": v.Slug + "@" + v.Version, "status": "published",
		"slug": v.Slug, "version": v.Version, "publicationStatus": "published"})
}

// skillsChangeState maps clawhub delete and undelete onto the artifact
// lifecycle: one version, or every version of the slug, is deleted or
// restored, each bound to the digest and revision read in this request. Only
// the owner or an administrator changes a skill; restore can return a
// version, never its purged bytes.
func (s *Server) skillsChangeState(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, slug, version, action string) {
	if repo.Mode != "hosted" || version != "" && !skills.ValidVersion(version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	paths, owner, err := s.DB.SkillsVersionPaths(r.Context(), i, repo.Name, slug)
	if version != "" {
		paths = slices.DeleteFunc(paths, func(p string) bool { return p != skills.PackagePath(slug, version) })
	}
	if err == nil && len(paths) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if owner != i.Actor && i.Role != "admin" {
		fail(w, 403, "skills_owner", "Only the skill's owner or an administrator deletes or restores it.")
		return
	}
	changed := 0
	for _, path := range paths {
		state, err := s.DB.ArtifactState(r.Context(), i, repo.Name, path)
		if err != nil {
			respondErr(w, err)
			return
		}
		if state.Deleted == (action == "delete") {
			continue
		}
		input := store.ArtifactStateRequest{Path: path, Digest: state.Digest, Action: action, ExpectedRevision: state.Revision, Reason: "clawhub " + map[string]string{"delete": "delete", "restore": "undelete"}[action]}
		body, err := json.Marshal(input)
		if err != nil {
			respondErr(w, err)
			return
		}
		key := "skills-" + action + "-" + state.Digest[:32] + "-" + strconv.FormatInt(state.Revision, 10)
		fingerprint := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), body...))
		// A restore first verifies every retained object it returns.
		var verified []store.Artifact
		if action == "restore" {
			if verified, err = s.DB.RestorationGraph(r.Context(), i, repo.Name, input); err == nil {
				err = s.verifyRestoration(r, i, verified)
			}
			if err != nil {
				respondErr(w, err)
				return
			}
		}
		if _, err := s.DB.ChangeArtifactState(r.Context(), i, repo.Name, key, fingerprint, input, s.NativeVersionLimit, verified); err != nil {
			respondErr(w, err)
			return
		}
		changed++
	}
	if changed == 0 && action == "delete" {
		respondErr(w, store.ErrNotFound)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// replicationDeriveSkills recomputes a replicated version's files,
// fingerprint and SKILL.md metadata from its ZIP. Its display name,
// changelog, tags and owner are publication metadata, taken from the source.
func (s *Server) replicationDeriveSkills(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	slug, version, ok := skills.ParsePackagePath(e.Path)
	var v store.SkillsVersion
	if !ok || json.Unmarshal(e.Metadata, &v) != nil || v.Slug != slug || v.Version != version {
		return "upstream_metadata_invalid"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	files, manifest, err := skills.Inspect(ctx, file, object.Size)
	if err != nil {
		return "upstream_archive_invalid"
	}
	v.Fingerprint, v.Files, v.Manifest, v.Validated = skills.Fingerprint(files), len(files), manifest, true
	v.Summary = manifest.Description
	if len(v.Summary) > 1024 {
		v.Summary = v.Summary[:1024]
	}
	e.Metadata, _ = json.Marshal(v)
	e.MediaType = store.SkillsPackageMedia
	return ""
}
