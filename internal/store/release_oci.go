// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// An OCI release names image manifests in hosted OCI repositories, by tag or
// digest; a tag resolves to its digest when the release is created. Each
// named manifest brings its evidence along: its OCI referrers (signatures,
// attestations, SBOMs) and the manifests its cosign .sig, .att and .sbom
// tags name, as stored when the release is created. Promotion records each
// manifest's whole graph at the stage's target under the same image, tags
// the image manifest with the release version and latest, and recreates the
// cosign tags. A rollback moves latest back.

// MaxReleaseReferrers bounds the referrers one manifest brings to a release.
const MaxReleaseReferrers = 64

var ociTagName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

// ociReleaseTag is the OCI tag of a release version. OCI tags allow no "+",
// so build metadata takes "_" instead, as Helm does.
func ociReleaseTag(version string) string {
	tag := strings.ReplaceAll(version, "+", "_")
	if !ociTagName.MatchString(tag) {
		return ""
	}
	return tag
}

// ociManifestPath splits IMAGE/manifests/REFERENCE.
func ociManifestPath(p string) (image, ref string, ok bool) {
	at := strings.LastIndex(p, "/manifests/")
	if at <= 0 || !ValidOCIImage(p[:at]) {
		return "", "", false
	}
	return p[:at], p[at+len("/manifests/"):], true
}

// releasePathInTx resolves an OCI manifest named by tag to its digest path,
// and a Hugging Face revision to its commit, so the release records exact
// bytes. Other formats keep their paths.
func releasePathInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, p string) (string, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return "", err
	}
	if r.Format == HuggingFaceFormat {
		return hfReleasePathInTx(ctx, tx, r, p)
	}
	if r.Format != "oci" {
		return p, nil
	}
	image, ref, ok := ociManifestPath(p)
	if !ok {
		return "", fmt.Errorf("%w: name an OCI image as IMAGE/manifests/TAG or IMAGE/manifests/sha256:DIGEST", ErrConflict)
	}
	if strings.HasPrefix(ref, "sha256:") {
		return p, nil
	}
	var digest string
	err = tx.QueryRow(ctx, `SELECT digest FROM cratectl.tags WHERE repository=$1 AND image=$2 AND tag=$3 AND NOT deleted`, repo, image, ref).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return image + "/manifests/" + digest, nil
}

// readReleaseGraphInTx reads one manifest entry as the caller under the
// repository's current grants, review, decisions and lifecycle. For an OCI
// manifest it also returns the stored graph, each blob and child manifest
// before the manifests that reference it and the manifest last.
func readReleaseGraphInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, p string) (Artifact, []Artifact, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return Artifact{}, nil, err
	}
	if !releaseFormat(r.Format) || r.Mode == "group" {
		return Artifact{}, nil, ErrConflict
	}
	b := repositoryReadBudget(r)
	if r.Format != "oci" {
		a, err := readArtifact(ctx, tx, repo, p, r.RequireReview, b)
		if err == nil {
			err = checkReleasePackage(ctx, r.Format, a)
		}
		return a, nil, err
	}
	if _, ref, ok := ociManifestPath(p); r.Mode != "hosted" || !ok || !strings.HasPrefix(ref, "sha256:") {
		return Artifact{}, nil, ErrConflict
	}
	a, err := readArtifact(ctx, tx, repo, p, r.RequireReview, b)
	if err != nil {
		return a, nil, err
	}
	if !isManifest(a.MediaType) {
		return a, nil, fmt.Errorf("%w: %s/%s is not an OCI manifest", ErrConflict, repo, p)
	}
	graph, err := ociGraph(p, b.checked)
	return a, graph, err
}

// ociGraph orders a manifest's graph from a completed read: every blob and
// child manifest before the manifests that reference it.
func ociGraph(root string, checked map[string]Artifact) ([]Artifact, error) {
	out := []Artifact{}
	seen := map[string]bool{}
	var visit func(p string, depth int) error
	visit = func(p string, depth int) error {
		if seen[p] {
			return nil
		}
		a, ok := checked[p]
		if !ok || depth > 32 {
			return ErrDenied
		}
		seen[p] = true
		if isManifest(a.MediaType) {
			var m OCIManifestMetadata
			if json.Unmarshal(a.Metadata, &m) != nil || !m.Validated {
				return ErrOCIUnvalidated
			}
			for _, ref := range m.References {
				if err := visit(ref, depth+1); err != nil {
					return err
				}
			}
		}
		out = append(out, a)
		return nil
	}
	return out, visit(root, 0)
}

// releaseEvidenceInTx adds each named OCI manifest's evidence to a release:
// its referrers and the manifests its cosign tags name, as readable under
// current policy, and each Helm chart's provenance file. Evidence policy
// withholds is not released.
func releaseEvidenceInTx(ctx context.Context, tx pgx.Tx, i Identity, named []ReleaseArtifact) ([]ReleaseArtifact, error) {
	out := slices.Clone(named)
	have := map[string]bool{}
	for _, a := range named {
		have[a.Repository+"\x00"+a.Path] = true
	}
	type evidence struct{ path, tag string }
	for _, a := range named {
		r, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
		if err != nil {
			return nil, err
		}
		if r.Format != "oci" {
			evidence, err := releasePackageEvidenceInTx(ctx, tx, r, a)
			if err != nil {
				return nil, err
			}
			if evidence != nil && !have[a.Repository+"\x00"+evidence.Path] {
				have[a.Repository+"\x00"+evidence.Path] = true
				out = append(out, *evidence)
			}
			continue
		}
		image, _, _ := ociManifestPath(a.Path)
		found := []evidence{}
		rows, err := tx.Query(ctx, `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND metadata->'oci_subject'->>'digest'=$3 ORDER BY path LIMIT $4`,
			a.Repository, image+"/manifests/", "sha256:"+a.Digest, MaxReleaseReferrers+1)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return nil, err
			}
			found = append(found, evidence{path: p})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if len(found) > MaxReleaseReferrers {
			return nil, fmt.Errorf("%w: %s/%s has more than %d referrers", ErrMetadataLimit, a.Repository, a.Path, MaxReleaseReferrers)
		}
		for _, suffix := range []string{".att", ".sbom", ".sig"} {
			tag := "sha256-" + a.Digest + suffix
			var digest string
			err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.tags WHERE repository=$1 AND image=$2 AND tag=$3 AND NOT deleted`, a.Repository, image, tag).Scan(&digest)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			found = append(found, evidence{image + "/manifests/" + digest, tag})
		}
		for _, e := range found {
			if have[a.Repository+"\x00"+e.path] {
				continue
			}
			stored, err := readArtifact(ctx, tx, a.Repository, e.path, r.RequireReview, repositoryReadBudget(r))
			if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !isManifest(stored.MediaType) {
				continue
			}
			have[a.Repository+"\x00"+e.path] = true
			out = append(out, ReleaseArtifact{Repository: a.Repository, Path: e.path, Digest: stored.Digest, Size: stored.Size, EvidenceFor: a.Path, Tag: e.tag})
		}
	}
	if len(out) > MaxReleaseArtifacts {
		return nil, fmt.Errorf("%w: a release holds at most %d artifacts with their evidence", ErrConflict, MaxReleaseArtifacts)
	}
	return out, nil
}

// ociImageManifestInTx reports whether a release entry stored at repo is an
// OCI image manifest that takes the release's tags: an OCI manifest that is
// neither evidence nor a referrer of another manifest.
func ociImageManifestInTx(ctx context.Context, tx pgx.Tx, repo string, a ReleaseArtifact) (bool, error) {
	r, err := repositoryRowInTx(ctx, tx, repo)
	if err != nil || r.Format != "oci" || a.EvidenceFor != "" || a.Tag != "" {
		return false, err
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT metadata FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND digest=$3`, repo, a.Path, a.Digest).Scan(&raw); err != nil {
		return false, err
	}
	var m OCIManifestMetadata
	if json.Unmarshal(raw, &m) != nil {
		return false, ErrOCIUnvalidated
	}
	return m.Subject == nil, nil
}

// releaseImagesInTx refuses a release naming two image manifests of one OCI
// image, since the image's release tags name one manifest: an index names
// several platforms.
func releaseImagesInTx(ctx context.Context, tx pgx.Tx, manifest []ReleaseArtifact) error {
	images := map[string]string{}
	for _, a := range manifest {
		image, err := ociImageManifestInTx(ctx, tx, a.Repository, a)
		if err != nil {
			return err
		}
		if !image {
			continue
		}
		name, _, _ := ociManifestPath(a.Path)
		key := a.Repository + "\x00" + name
		if prior, ok := images[key]; ok {
			return fmt.Errorf("%w: %s and %s are both image manifests of %s/%s; release one, or an index of both", ErrConflict, prior, a.Path, a.Repository, name)
		}
		images[key] = a.Path
	}
	return nil
}

// copyOCIGraphInTx records an OCI manifest's graph at a hosted OCI
// repository under the same image: blobs as stored, and each manifest
// through the publication checks once everything it references is there.
func copyOCIGraphInTx(ctx context.Context, tx pgx.Tx, i Identity, target string, graph []Artifact) error {
	r, err := repositoryInTx(ctx, tx, i, target, "write")
	if err != nil {
		return err
	}
	if r.Format != "oci" || r.Mode != "hosted" {
		return ErrConflict
	}
	for _, a := range graph {
		if !isManifest(a.MediaType) {
			if err := insertOCIObject(ctx, tx, i, target, a); err != nil {
				return err
			}
			continue
		}
		var m OCIManifestMetadata
		image, _, ok := ociManifestPath(a.Path)
		if json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || !ok {
			return ErrOCIUnvalidated
		}
		if err := publishOCI(ctx, tx, i, target, image, "", a, m); err != nil {
			return err
		}
	}
	return enqueueIntegrity(ctx, tx, i, target, graph)
}

// releaseOCITagsInTx tags a release's OCI manifests at a stage's targets.
// The image manifest's release version tag and a cosign tag must be new or
// already name the same manifest; latest moves to the image manifest.
func releaseOCITagsInTx(ctx context.Context, tx pgx.Tx, i Identity, stage ReleaseStage, release Release) error {
	images := map[string]string{}
	for _, a := range release.Manifest {
		target := stage.Targets[a.Repository]
		r, err := repositoryRowInTx(ctx, tx, target)
		if err != nil {
			return err
		}
		if r.Format != "oci" {
			continue
		}
		image, _, ok := ociManifestPath(a.Path)
		if !ok {
			return ErrConflict
		}
		digest := "sha256:" + a.Digest
		if a.Tag != "" {
			if err := pinOCITagInTx(ctx, tx, i, target, image, a.Tag, digest); err != nil {
				return err
			}
			continue
		}
		primary, err := ociImageManifestInTx(ctx, tx, target, a)
		if err != nil {
			return err
		}
		if !primary {
			continue
		}
		if prior, ok := images[target+"\x00"+image]; ok {
			return fmt.Errorf("%w: %s and %s are both image manifests of %s/%s", ErrConflict, prior, a.Path, target, image)
		}
		images[target+"\x00"+image] = a.Path
		if tag := ociReleaseTag(release.Version); tag != "" {
			if err := pinOCITagInTx(ctx, tx, i, target, image, tag, digest); err != nil {
				return err
			}
		}
		if err := setOCITagInTx(ctx, tx, i, target, image, "latest", digest); err != nil {
			return err
		}
	}
	return nil
}

// pinOCITagInTx creates a tag that must keep naming one manifest.
func pinOCITagInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, image, tag, digest string) error {
	var current string
	err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.tags WHERE repository=$1 AND image=$2 AND tag=$3 AND NOT deleted`, repo, image, tag).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && current != digest {
		return fmt.Errorf("%w: %s/%s:%s already names another manifest", ErrConflict, repo, image, tag)
	}
	return setOCITagInTx(ctx, tx, i, repo, image, tag, digest)
}

// setOCITagInTx points a tag at a manifest, recording a change only when the
// tag moves.
func setOCITagInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, image, tag, digest string) error {
	sequence, err := nextEventSequence(ctx, tx, i)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest,change_sequence) VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT(tenant,repository,image,tag) DO UPDATE SET digest=excluded.digest,deleted=false,version=cratectl.tags.version+1,changed_at=clock_timestamp(),change_sequence=excluded.change_sequence
 WHERE cratectl.tags.digest<>excluded.digest OR cratectl.tags.deleted`, i.Tenant, repo, image, tag, digest, sequence)
	return err
}
