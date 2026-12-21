// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"

	"ctlplne.dev/cratectl/internal/vsix"
)

const (
	VSIXFormat        = "ai-editor-extensions"
	VSIXMedia         = "application/vsix"
	vsixMetadataLimit = 96 << 10
)

type VSIXVersion struct {
	vsix.Extension
	Validated bool `json:"vsix_validated"`
}

func ValidateVSIXArtifact(a Artifact) (vsix.Extension, error) {
	var v VSIXVersion
	if a.MediaType != VSIXMedia || a.Size < 22 || a.Size > vsix.UploadBytes || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > vsixMetadataLimit ||
		json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || !v.Valid() || a.Path != v.Path() {
		return vsix.Extension{}, ErrConflict
	}
	return v.Extension, nil
}

var extensionGallery = editorGallery[vsix.Extension]{
	format: VSIXFormat, prefix: "extensions/", event: "vsix.extension.published", metadataLimit: vsixMetadataLimit,
	validate: ValidateVSIXArtifact, id: func(p vsix.Extension) string { return p.ID },
}

func (s *Store) PublishVSIX(ctx context.Context, i Identity, repo, key, fingerprint string, a Artifact) error {
	return extensionGallery.publish(s, ctx, i, repo, key, fingerprint, a)
}

func (s *Store) VSIXQuery(ctx context.Context, i Identity, repo Repository, q vsix.Query, limit int, budget int64) ([]vsix.Result, int, error) {
	var eligible []vsix.Entry
	err := extensionGallery.visit(s, ctx, i, repo, limit, budget, func(p vsix.Extension, a Artifact) {
		eligible = append(eligible, vsix.Entry{Extension: p, Digest: a.Digest, Created: a.Created})
	})
	if err != nil {
		return nil, 0, err
	}
	return q.Select(ctx, eligible)
}

func (s *Store) VSIXArtifact(ctx context.Context, i Identity, repo Repository, path string) (Artifact, Repository, error) {
	c, ok := vsix.ParsePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	return extensionGallery.artifact(s, ctx, i, repo, path, c.ID)
}
