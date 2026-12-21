// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"maps"
	"slices"

	"ctlplne.dev/cratectl/internal/conanpkg"
	"github.com/jackc/pgx/v5"
)

// ConanRevisions groups consumable files by revision (Location with File
// empty). Download and replication both require a complete parent recipe.
func ConanRevisions(entries []ConanEntry) map[conanpkg.Location]map[string]ConanEntry {
	revisions := conanRevisionsByManifest(entries)
	for at := range revisions {
		if at.PackageID != "" {
			parent := conanpkg.Location{Reference: at.Reference, Revision: at.Revision}
			if revisions[parent] == nil {
				delete(revisions, at)
			}
		}
	}
	return revisions
}

// conanRevisionsByManifest also handles package-only proxy listings, which
// have already resolved the recipe. A manifest binds every required file.
// Only metadata may accompany the revision without a manifest binding.
func conanRevisionsByManifest(entries []ConanEntry) map[conanpkg.Location]map[string]ConanEntry {
	groups := make(map[conanpkg.Location]map[string]ConanEntry)
	for _, entry := range entries {
		at := entry.Location
		at.File = ""
		if groups[at] == nil {
			groups[at] = make(map[string]ConanEntry)
		}
		groups[at][entry.Location.File] = entry
	}
	for at, files := range groups {
		bound := files[conanpkg.ManifestFile].File.Revision
		complete := bound[conanpkg.RecipeFile] != ""
		if at.PackageID != "" {
			complete = bound[conanpkg.InfoFile] != "" && bound[conanpkg.PackageArchive] != ""
		}
		for name, digest := range bound {
			if digest == "" || files[name].Digest != digest {
				complete = false
				break
			}
		}
		if !complete {
			delete(groups, at)
			continue
		}
		for name := range files {
			if name != conanpkg.ManifestFile && bound[name] == "" && !conanpkg.IsMetadata(name) {
				delete(files, name)
			}
		}
	}
	return groups
}

// conanGroupPage checks at most one feed page from one owner. A page may
// start or end inside a revision. Read its exact dependencies, including
// parent recipes, in the same snapshot, never the entire owner's history.
func conanGroupPage(ctx context.Context, tx pgx.Tx, owner string, review bool, paths []string) (map[string]string, error) {
	if len(paths) < 1 || len(paths) > ReplicationPageLimit {
		return nil, ErrMetadataLimit
	}
	needed := make(map[string]bool)
	for _, path := range paths {
		at, ok := conanpkg.ParsePath(path)
		if !ok {
			return nil, ErrNotFound
		}
		needed[path] = true
		for _, name := range conanpkg.RecipeFiles {
			needed[conanpkg.RecipePath(at.Reference, at.Revision, name)] = true
		}
		if at.PackageID != "" {
			for _, name := range conanpkg.PackageFiles {
				needed[conanpkg.PackagePath(at.Reference, at.Revision, at.PackageID, at.PackageRevision, name)] = true
			}
		}
	}
	files, err := conanFilesMatching(ctx, tx, owner, review, "", slices.Collect(maps.Keys(needed)), len(needed))
	if err != nil {
		return nil, err
	}
	visible := make(map[string]string)
	for _, revision := range ConanRevisions(files) {
		for _, file := range revision {
			visible[file.Path] = file.Digest
		}
	}
	return visible, nil
}
