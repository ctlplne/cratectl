// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// A Conan proxy keeps the remote's revision and file lists as catalogs under
// conan-catalog/ and its revision files at the hosted storage paths
// (ADR 0101).
const (
	ConanProxyCatalogMedia = "application/vnd.cratectl.conan-catalog+json"
	conanProxyCatalogLimit = 16 << 20
	conanCatalogDirectory  = "conan-catalog/"
)

// ConanProxyRevision is one revision a remote lists, with its upstream time.
type ConanProxyRevision struct {
	ID   string    `json:"revision"`
	Time time.Time `json:"time"`
}

// ConanProxyCatalog is a checked remote listing: the revisions of a recipe
// or package, or the files of one revision.
type ConanProxyCatalog struct {
	Revisions []ConanProxyRevision `json:"revisions,omitempty"`
	Files     []string             `json:"files,omitempty"`
	// Results are the references a remote's search answered, as
	// name/version@user/channel.
	Results []string `json:"results,omitempty"`
}

// ConanProxyCatalogKind says what a catalog path lists.
type ConanProxyCatalogKind int

const (
	ConanRecipeRevisions ConanProxyCatalogKind = iota + 1
	ConanRecipeFiles
	ConanPackageRevisions
	ConanPackageFiles
	// ConanSearchResults is a remote's answer to one search pattern.
	ConanSearchResults
)

// conanSearchDirectory holds the remote's search answers, one per pattern
// and case rule, the pattern hex-encoded.
const conanSearchDirectory = conanCatalogDirectory + "search/"

// ConanProxySearchPath is the catalog of a remote's answer to one search.
func ConanProxySearchPath(pattern string, ignoreCase bool) string {
	rule := "s"
	if ignoreCase {
		rule = "i"
	}
	return conanSearchDirectory + hex.EncodeToString([]byte(pattern)) + "/" + rule
}

// ParseConanProxySearchPath reverses ConanProxySearchPath for a canonical
// path of a pattern of at most 256 bytes.
func ParseConanProxySearchPath(p string) (string, bool, bool) {
	rest, ok := strings.CutPrefix(p, conanSearchDirectory)
	encoded, rule, split := strings.Cut(rest, "/")
	pattern, err := hex.DecodeString(encoded)
	if !ok || !split || err != nil || len(pattern) == 0 || len(pattern) > 256 || rule != "i" && rule != "s" {
		return "", false, false
	}
	return string(pattern), rule == "i", ConanProxySearchPath(string(pattern), rule == "i") == p
}

// MaxConanProxySearchResults bounds one remote search answer.
const MaxConanProxySearchResults = 10000

func conanCatalogBase(ref conanpkg.Reference) string {
	return conanCatalogDirectory + strings.TrimPrefix(ref.Prefix(), conanpkg.Directory)
}

// ConanProxyCatalogPath is the catalog of one listing. A recipe revision list
// takes only ref; a recipe file list adds the revision; a package revision
// list adds the package ID; a package file list adds the package revision.
func ConanProxyCatalogPath(l conanpkg.Location) string {
	base := conanCatalogBase(l.Reference)
	switch {
	case l.Revision == "":
		return base + "revisions"
	case l.PackageID == "":
		return base + l.Revision + "/files"
	case l.PackageRevision == "":
		return base + l.Revision + "/packages/" + l.PackageID + "/revisions"
	default:
		return base + l.Revision + "/packages/" + l.PackageID + "/" + l.PackageRevision + "/files"
	}
}

// ParseConanProxyCatalogPath reverses ConanProxyCatalogPath for a canonical
// path.
func ParseConanProxyCatalogPath(p string) (conanpkg.Location, ConanProxyCatalogKind, bool) {
	rest, ok := strings.CutPrefix(p, conanCatalogDirectory)
	parts := strings.Split(rest, "/")
	if !ok || len(parts) < 5 {
		return conanpkg.Location{}, 0, false
	}
	ref, ok := conanpkg.ParseReference(parts[0], parts[1], parts[2], parts[3])
	if !ok {
		return conanpkg.Location{}, 0, false
	}
	l := conanpkg.Location{Reference: ref}
	var kind ConanProxyCatalogKind
	switch tail := parts[4:]; {
	case len(tail) == 1 && tail[0] == "revisions":
		kind = ConanRecipeRevisions
	case len(tail) == 2 && tail[1] == "files" && conanpkg.ValidRevision(tail[0]):
		l.Revision, kind = tail[0], ConanRecipeFiles
	case len(tail) == 4 && tail[1] == "packages" && tail[3] == "revisions" && conanpkg.ValidRevision(tail[0]) && conanpkg.ValidPackageID(tail[2]):
		l.Revision, l.PackageID, kind = tail[0], tail[2], ConanPackageRevisions
	case len(tail) == 5 && tail[1] == "packages" && tail[4] == "files" && conanpkg.ValidRevision(tail[0]) && conanpkg.ValidPackageID(tail[2]) && conanpkg.ValidRevision(tail[3]):
		l.Revision, l.PackageID, l.PackageRevision, kind = tail[0], tail[2], tail[3], ConanPackageFiles
	default:
		return conanpkg.Location{}, 0, false
	}
	return l, kind, ConanProxyCatalogPath(l) == p
}

// MaxConanProxyMetadataFiles bounds the metadata files a proxy caches with
// one revision.
const MaxConanProxyMetadataFiles = 64

// DecodeConanProxyCatalog checks a stored catalog against its path.
func DecodeConanProxyCatalog(a Artifact, limit int) (ConanProxyCatalog, error) {
	var c ConanProxyCatalog
	_, kind, ok := ParseConanProxyCatalogPath(a.Path)
	if _, _, search := ParseConanProxySearchPath(a.Path); search {
		kind, ok = ConanSearchResults, true
	}
	if !ok || a.MediaType != ConanProxyCatalogMedia || len(a.Metadata) > conanProxyCatalogLimit || json.Unmarshal(a.Metadata, &c) != nil {
		return c, ErrConflict
	}
	switch kind {
	case ConanSearchResults:
		if c.Revisions != nil || c.Files != nil || len(c.Results) > MaxConanProxySearchResults || !slices.IsSorted(c.Results) ||
			len(slices.Compact(slices.Clone(c.Results))) != len(c.Results) {
			return c, ErrConflict
		}
		for _, result := range c.Results {
			if ref, ok := conanpkg.ParseReferenceString(result); !ok || ref.String() != result {
				return c, ErrConflict
			}
		}
	case ConanRecipeRevisions, ConanPackageRevisions:
		seen := map[string]bool{}
		if c.Files != nil || len(c.Revisions) > limit {
			return c, ErrConflict
		}
		for _, rev := range c.Revisions {
			if !conanpkg.ValidRevision(rev.ID) || seen[rev.ID] || rev.Time.IsZero() {
				return c, ErrConflict
			}
			seen[rev.ID] = true
		}
	default:
		allowed := conanpkg.RecipeFiles
		if kind == ConanPackageFiles {
			allowed = conanpkg.PackageFiles
		}
		if c.Revisions != nil || !slices.IsSorted(c.Files) || !slices.Contains(c.Files, conanpkg.ManifestFile) || len(slices.Compact(slices.Clone(c.Files))) != len(c.Files) {
			return c, ErrConflict
		}
		metadata := 0
		for _, name := range c.Files {
			if conanpkg.IsMetadata(name) {
				if metadata++; metadata > MaxConanProxyMetadataFiles {
					return c, ErrConflict
				}
				continue
			}
			if !slices.Contains(allowed, name) {
				return c, ErrConflict
			}
		}
	}
	return c, nil
}

// ConanProxyVisible lists the revisions of a catalog that current policy lets
// the caller see, newest first by upstream time. A revision is withdrawn when
// a cached file of it is denied or deleted, or its fill failed within the
// retry window without a usable stale copy. A transient outage can keep a
// complete revision visible until the stale deadline, as for downloads.
// Under review only complete cached revisions whose files are
// all allowed are listed. revisions is the catalog's list; at is the recipe
// revision and package ID of a package listing, or the bare reference.
func (s *Store) ConanProxyVisible(ctx context.Context, i Identity, repo Repository, at conanpkg.Location, revisions []ConanProxyRevision, limit int) ([]ConanProxyRevision, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var visible []ConanProxyRevision
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		visible = nil
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err != nil {
			return err
		}
		if r.Format != ConanFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		if r.SourceRevision != repo.SourceRevision {
			return ErrSourceChanged
		}
		prefix := at.Reference.Prefix()
		if at.PackageID != "" {
			prefix = at.Reference.Prefix() + at.Revision + "/package/" + at.PackageID + "/"
		}
		withdrawn := map[string]bool{}
		stale := map[string]bool{}
		revisionOf := func(p string) (string, bool) {
			l, ok := conanpkg.ParsePath(p)
			if !ok || l.Reference != at.Reference || l.PackageID != at.PackageID || at.PackageID != "" && l.Revision != at.Revision {
				return "", false
			}
			if at.PackageID != "" {
				return l.PackageRevision, true
			}
			return l.Revision, l.PackageID == ""
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,2049),false FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=ANY($2) AND starts_with(a.path,$3)
 AND (COALESCE(nl.deleted,false) OR COALESCE(d.decision,a.decision)='denied')
UNION ALL SELECT left(r.path,2049),
 r.state='failed' AND r.last_error='transient_upstream_failure' AND r.stale_until>clock_timestamp()
 AND r.source_revision=$5 AND EXISTS (SELECT 1 FROM cratectl.artifacts a
  WHERE (a.tenant,a.repository,a.path,a.source_revision)=(r.tenant,r.repository,r.path,r.source_revision))
FROM cratectl.retrievals r WHERE repository=$1 AND starts_with(path,$3)
 AND state IN ('negative','failed') AND fresh_until>clock_timestamp() LIMIT $4`,
			r.Name, conanMediaTypes, prefix, limit+1, r.SourceRevision)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var p string
			var usable bool
			if err := rows.Scan(&p, &usable); err != nil {
				rows.Close()
				return err
			}
			if count++; count > limit {
				rows.Close()
				return ErrMetadataLimit
			}
			if id, ok := revisionOf(p); ok {
				if usable {
					stale[id] = true
				} else {
					withdrawn[id] = true
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var complete map[string]bool
		if r.RequireReview || len(stale) != 0 {
			entries, err := conanFilesInTx(ctx, tx, r.Name, r.RequireReview, prefix, limit)
			if err != nil {
				return err
			}
			complete = conanCompleteRevisions(entries, at)
		}
		for _, rev := range revisions {
			if !withdrawn[rev.ID] && ((!r.RequireReview && !stale[rev.ID]) || complete[rev.ID]) {
				visible = append(visible, rev)
			}
		}
		return nil
	})
	slices.SortStableFunc(visible, func(a, b ConanProxyRevision) int { return b.Time.Compare(a.Time) })
	return visible, err
}

// conanCompleteRevisions lists the revisions at a listing whose manifest and
// every file it bound are among entries.
func conanCompleteRevisions(entries []ConanEntry, at conanpkg.Location) map[string]bool {
	files := map[string]map[string]string{}
	manifests := map[string]map[string]string{}
	for _, e := range entries {
		l := e.Location
		if l.Reference != at.Reference || l.PackageID != at.PackageID || at.PackageID != "" && l.Revision != at.Revision {
			continue
		}
		id := l.Revision
		if at.PackageID != "" {
			id = l.PackageRevision
		}
		if files[id] == nil {
			files[id] = map[string]string{}
		}
		files[id][l.File] = e.Digest
		if l.File == conanpkg.ManifestFile {
			manifests[id] = e.File.Revision
		}
	}
	complete := map[string]bool{}
	for id, bound := range manifests {
		ok := true
		for name, digest := range bound {
			ok = ok && files[id][name] == digest
		}
		complete[id] = ok
	}
	return complete
}

// validateConanRetrieval checks a filled catalog or revision file. A file a
// cached manifest bound never changes, and a manifest commits only while every
// file it binds is still the cached file.
func validateConanRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	_, _, catalog := ParseConanProxyCatalogPath(lease.Path)
	if _, _, search := ParseConanProxySearchPath(lease.Path); catalog || search {
		if result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := DecodeConanProxyCatalog(a, 50000)
		return err
	}
	l, f, err := ValidateConanArtifact(a)
	if err != nil {
		return err
	}
	pinned, err := conanProxyPinned(ctx, tx, repo.Name, l)
	if err != nil {
		return err
	}
	if pinned != "" && pinned != a.Digest {
		return ErrConflict
	}
	if l.PackageID != "" && l.File == conanpkg.ManifestFile {
		recipe := conanpkg.RecipePath(l.Reference, l.Revision, conanpkg.ManifestFile)
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo.Name, recipe).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrConflict
		}
	}
	for _, name := range slices.Sorted(maps.Keys(f.Revision)) {
		p := conanpkg.RecipePath(l.Reference, l.Revision, name)
		if l.PackageID != "" {
			p = conanpkg.PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, name)
		}
		var digest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo.Name, p).Scan(&digest); err != nil || digest != f.Revision[name] {
			return ErrConflict
		}
	}
	return nil
}

// ConanProxyCached reads a cached revision file of a proxy whatever its
// decision, review or lifecycle state. It binds a manifest to the files a
// fill fetched and is never served.
func (s *Store) ConanProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	if _, ok := conanpkg.ParsePath(path); !ok {
		return a, ErrNotFound
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ConanFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		a = Artifact{Repository: repo, Path: path}
		err = tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path, conanMetadataLimit).Scan(&a.Digest, &a.Size, &a.MediaType, &a.Metadata)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, _, err = ValidateConanArtifact(a)
		return err
	})
	return a, err
}

// conanProxyPinned returns the digest a cached manifest fixes for a revision
// file: the manifest's own digest, or the digest it bound for the file. A
// file no manifest binds yet is not pinned: a remote that sent bytes that did
// not verify cannot keep a revision from completing later.
func conanProxyPinned(ctx context.Context, tx pgx.Tx, repo string, l conanpkg.Location) (string, error) {
	p := conanpkg.RecipePath(l.Reference, l.Revision, conanpkg.ManifestFile)
	if l.PackageID != "" {
		p = conanpkg.PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, conanpkg.ManifestFile)
	}
	var digest string
	var metadata []byte
	err := tx.QueryRow(ctx, `SELECT left(digest,65),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END FROM cratectl.artifacts WHERE repository=$1 AND path=$2`,
		repo, p, conanMetadataLimit).Scan(&digest, &metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if l.File == conanpkg.ManifestFile {
		return digest, nil
	}
	var f ConanFile
	if json.Unmarshal(metadata, &f) != nil {
		return "", ErrConflict
	}
	return f.Revision[l.File], nil
}

// ConanProxyPinned returns the digest a cached manifest fixes for a proxy's
// revision file, or "" when none does.
func (s *Store) ConanProxyPinned(ctx context.Context, i Identity, repo, path string) (string, error) {
	l, ok := conanpkg.ParsePath(path)
	if !ok {
		return "", ErrNotFound
	}
	var pinned string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ConanFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		pinned, err = conanProxyPinned(ctx, tx, repo, l)
		return err
	})
	return pinned, err
}
