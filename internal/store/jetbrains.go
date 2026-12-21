// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"ctlplne.dev/cratectl/internal/jetbrains"
	"github.com/jackc/pgx/v5"
)

const JetBrainsFormat = "jetbrains"
const jetBrainsMetadataLimit = 24 << 10

type JetBrainsVersion struct {
	jetbrains.Plugin
	Validated bool `json:"jetbrains_validated"`
}

type JetBrainsEntry struct {
	jetbrains.Plugin
	Digest string
}

func JetBrainsMedia(c jetbrains.Coordinate) string {
	if c.Extension == ".jar" {
		return "application/java-archive"
	}
	return "application/zip"
}

func ValidateJetBrainsArtifact(a Artifact) (jetbrains.Plugin, error) {
	var v JetBrainsVersion
	if len(a.Metadata) > jetBrainsMetadataLimit || json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || !v.Valid() || v.Path() != a.Path ||
		a.MediaType != JetBrainsMedia(v.Coordinate) || !uploadDigest.MatchString(a.Digest) || a.Size < 22 || a.Size > jetbrains.UploadBytes {
		return jetbrains.Plugin{}, ErrConflict
	}
	return v.Plugin, nil
}

// A version is immutable across both packaging styles. Check the other
// spelling under the same tenant lock as publication or promotion.
func jetBrainsTarget(ctx context.Context, tx pgx.Tx, repo string, c jetbrains.Coordinate) error {
	if c.Extension == ".zip" {
		c.Extension = ".jar"
	} else {
		c.Extension = ".zip"
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, c.Path()).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	return nil
}

var jetBrainsGallery = editorGallery[jetbrains.Plugin]{
	format: JetBrainsFormat, prefix: "plugins/", event: "jetbrains.plugin.published", metadataLimit: jetBrainsMetadataLimit,
	validate: ValidateJetBrainsArtifact,
	id:       func(p jetbrains.Plugin) string { return p.ID },
	checkTarget: func(ctx context.Context, tx pgx.Tx, repo string, p jetbrains.Plugin) error {
		return jetBrainsTarget(ctx, tx, repo, p.Coordinate)
	},
}

func (s *Store) PublishJetBrains(ctx context.Context, i Identity, repo, key, fingerprint string, a Artifact) error {
	return jetBrainsGallery.publish(s, ctx, i, repo, key, fingerprint, a)
}

// JetBrainsGallery chooses one compatible release per visible ID.
func (s *Store) JetBrainsGallery(ctx context.Context, i Identity, repo Repository, build string, limit int, budget int64) ([]JetBrainsEntry, error) {
	best := map[string]JetBrainsEntry{}
	err := jetBrainsGallery.visit(s, ctx, i, repo, limit, budget, func(p jetbrains.Plugin, a Artifact) {
		if old, ok := best[p.ID]; p.Supports(build) && (!ok || jetbrains.Compare(p.Version, old.Version) > 0) {
			best[p.ID] = JetBrainsEntry{Plugin: p, Digest: a.Digest}
		}
	})
	if err != nil {
		return nil, err
	}
	if len(best) == 0 {
		return nil, ErrNotFound
	}
	out := make([]JetBrainsEntry, 0, len(best))
	for _, id := range slices.Sorted(maps.Keys(best)) {
		out = append(out, best[id])
	}
	return out, nil
}

// JetBrainsArtifact re-evaluates whole-ID ownership for a pinned URL,
// including when an earlier member acquired the ID after XML generation.
func (s *Store) JetBrainsArtifact(ctx context.Context, i Identity, repo Repository, path string) (Artifact, Repository, error) {
	c, ok := jetbrains.ParsePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	return jetBrainsGallery.artifact(s, ctx, i, repo, path, c.ID)
}
