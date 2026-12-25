// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Release distribution (ADR 0122) delivers a release's exact bytes to remote
// or disconnected destinations as a bundle: a deterministic archive of a
// bundle document, an optional customer signature over it and every
// manifest file. Destinations verify the bundle offline and return a
// receipt; distributions roll out in waves and can be withdrawn.

const (
	ReleaseBundleFormat = "cratectl-release-bundle-v1"
	// ReleaseBundleFormatV2 is a bundle that carries VCS tags with the
	// objects they reach (ADR 0186); bundles without tags stay v1.
	ReleaseBundleFormatV2    = "cratectl-release-bundle-v2"
	ReleaseBundlePayloadType = "application/vnd.cratectl.release-bundle.v1+json"
	ReleaseReceiptFormat     = "cratectl-release-receipt-v1"
)

// MaxBundleDocumentBytes bounds a bundle document: a release's 1000 files
// with long paths fit. MaxBundleSignatureBytes bounds the DSSE envelope
// over one, which carries the document in base64 beside its signatures.
const (
	MaxBundleDocumentBytes  = 4 << 20
	MaxBundleSignatureBytes = 6 << 20
)

var (
	ErrRolloutPending = errors.New("an earlier rollout wave is not acknowledged")
	ErrWithdrawn      = errors.New("the distribution is withdrawn")
)

// BundleFile is one file in a bundle.
type BundleFile struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	// Closure, on a VCS tag, records the objects it reaches; the bundle
	// lists them beside the document and carries their files.
	Closure *ReleaseClosure `json:"closure,omitempty"`
}

// BundleDocument is the signed description of a release bundle.
type BundleDocument struct {
	Format         string       `json:"format"`
	Tenant         string       `json:"tenant"`
	Name           string       `json:"name"`
	Version        string       `json:"version"`
	ManifestDigest string       `json:"manifest_digest"`
	Files          []BundleFile `json:"files"`
}

// ReleaseBundleDocument renders the canonical bundle document for a
// visible release whose every file current policy still offers: a bundle is
// an export, so a file since denied, held for review or retired in its
// repository, or a VCS object it reaches, withholds the whole bundle as it
// withholds promotion (DEFECT.0212).
func (s *Store) ReleaseBundleDocument(ctx context.Context, i Identity, name, version string) (BundleDocument, []byte, *crypt.DSSEEnvelope, error) {
	var doc BundleDocument
	var raw []byte
	var envelope *crypt.DSSEEnvelope
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if doc, raw, err = bundleDocumentInTx(ctx, tx, i, name, version); err != nil {
			return err
		}
		var stored []byte
		err = tx.QueryRow(ctx, `SELECT envelope FROM cratectl.release_bundle_signatures WHERE name=$1 AND version=$2`, name, version).Scan(&stored)
		if err == nil {
			envelope = &crypt.DSSEEnvelope{}
			if json.Unmarshal(stored, envelope) != nil {
				return errors.New("invalid durable bundle signature")
			}
			return nil
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return doc, raw, envelope, err
}

// releaseConsumableInTx checks every manifest entry as the caller under its
// repository's current grants, review, decisions and lifecycle, as
// promotion does, with the exact recorded bytes, and every object a VCS tag
// reaches. An OCI manifest's graph is read entry by entry; other files are
// checked together in one query, so a release of a thousand files costs one
// read per repository and one per release.
func releaseConsumableInTx(ctx context.Context, tx pgx.Tx, i Identity, release Release) error {
	withheld := func(repo, path string, why any) error {
		return fmt.Errorf("%w: %s/%s is withheld by current policy (%v)", ErrConflict, repo, path, why)
	}
	sources := map[string]Repository{}
	var repos, paths, digests []string
	var sizes, revisions []int64
	var reviews []bool
	for _, a := range release.Manifest {
		r, seen := sources[a.Repository]
		if !seen {
			var err error
			if r, err = repositoryInTx(ctx, tx, i, a.Repository, "read"); err != nil {
				return withheld(a.Repository, a.Path, err)
			}
			sources[a.Repository] = r
		}
		if r.Format == "oci" {
			stored, _, err := readReleaseGraphInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return withheld(a.Repository, a.Path, err)
			}
			if stored.Digest != a.Digest || stored.Size != a.Size {
				return withheld(a.Repository, a.Path, "changed since the release was recorded")
			}
			continue
		}
		revision := int64(-1)
		if r.Mode == "proxy" {
			revision = r.SourceRevision
		}
		repos, paths, digests = append(repos, a.Repository), append(paths, a.Path), append(digests, a.Digest)
		sizes, revisions, reviews = append(sizes, a.Size), append(revisions, revision), append(reviews, r.RequireReview)
		if a.Closure != nil {
			if _, err := releaseClosureObjectsInTx(ctx, tx, i, release, a); err != nil {
				return fmt.Errorf("%w: %v", ErrConflict, err)
			}
		}
	}
	if len(repos) == 0 {
		return nil
	}
	var repo, path, reason string
	err := tx.QueryRow(ctx, `SELECT m.repo,m.path,CASE WHEN a.path IS NULL THEN 'missing' WHEN a.digest<>m.digest OR a.size<>m.size THEN 'changed since the release was recorded'
 WHEN COALESCE(nl.deleted,false) THEN 'retired' WHEN COALESCE(d.decision,a.decision)='denied' THEN 'denied'
 WHEN m.revision>=0 AND a.source_revision<>m.revision THEN 'its source changed' ELSE 'awaiting review' END
FROM unnest($1::text[],$2::text[],$3::text[],$4::bigint[],$5::bigint[],$6::boolean[]) AS m(repo,path,digest,size,revision,review)
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path)=($7,m.repo,m.path)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=(a.tenant,a.repository,a.digest)
LEFT JOIN cratectl.artifact_lifecycle nl ON (nl.tenant,nl.repository,nl.path)=(a.tenant,a.repository,a.path)
WHERE a.path IS NULL OR a.digest<>m.digest OR a.size<>m.size OR COALESCE(nl.deleted,false) OR COALESCE(d.decision,a.decision)='denied'
 OR m.revision>=0 AND a.source_revision<>m.revision OR m.review AND COALESCE(d.decision,a.decision)<>'allowed' LIMIT 1`,
		repos, paths, digests, sizes, revisions, reviews, i.Tenant).Scan(&repo, &path, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return withheld(repo, path, reason)
}

// ReleaseBundleClosures reads the objects each VCS tag of a visible release
// reaches, by the tag's index among the bundle document's files, checked
// against the closure its manifest entry records.
func (s *Store) ReleaseBundleClosures(ctx context.Context, i Identity, name, version string) (map[int][]ReleaseArtifact, error) {
	out := map[int][]ReleaseArtifact{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return err
		}
		if err := releaseVisibleInTx(ctx, tx, i, release); err != nil {
			return err
		}
		for n, a := range release.Manifest {
			if a.Closure == nil {
				continue
			}
			objects, err := releaseClosureRowsInTx(ctx, tx, release, a)
			if err != nil {
				return err
			}
			if closureDigest(objects) != *a.Closure {
				return fmt.Errorf("%w: %s/%s's closure differs from its record", ErrConflict, a.Repository, a.Path)
			}
			out[n] = objects
		}
		return nil
	})
	return out, err
}

// bundleDocumentInTx writes the document of a release that the caller may see
// and whose artifacts current policy lets it take.
func bundleDocumentInTx(ctx context.Context, tx pgx.Tx, i Identity, name, version string) (BundleDocument, []byte, error) {
	var doc BundleDocument
	release, err := releaseInTx(ctx, tx, name, version)
	if err == nil {
		err = releaseVisibleInTx(ctx, tx, i, release)
	}
	if err == nil {
		err = releaseConsumableInTx(ctx, tx, i, release)
	}
	if err != nil {
		return doc, nil, err
	}
	doc = BundleDocument{Format: ReleaseBundleFormat, Tenant: i.Tenant, Name: name, Version: version, ManifestDigest: release.ManifestDigest, Files: []BundleFile{}}
	for _, a := range release.Manifest {
		// A VCS tag is unusable without the objects it reaches, which
		// the bundle carries beside it (ADR 0186).
		if a.Closure != nil {
			doc.Format = ReleaseBundleFormatV2
		}
		doc.Files = append(doc.Files, BundleFile{Repository: a.Repository, Path: a.Path, SHA256: a.Digest, Size: a.Size, Closure: a.Closure})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return doc, nil, err
	}
	if len(raw) > MaxBundleDocumentBytes {
		return doc, nil, fmt.Errorf("%w: its bundle document would exceed %d MiB", ErrConflict, MaxBundleDocumentBytes>>20)
	}
	return doc, raw, nil
}

// AttachBundleSignature records a customer's DSSE signature over the bundle
// document; it must sign exactly the current document. Writers only.
func (s *Store) AttachBundleSignature(ctx context.Context, i Identity, name, version string, envelope crypt.DSSEEnvelope) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	encoded, _ := json.Marshal(envelope)
	if len(encoded) > MaxBundleSignatureBytes {
		return fmt.Errorf("%w: a bundle signature envelope is at most %d MiB", ErrConflict, MaxBundleSignatureBytes>>20)
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.bundle.signed", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		_, raw, err := bundleDocumentInTx(ctx, tx, i, name, version)
		if err != nil {
			return nil, 0, err
		}
		payload, err := decodeBase64(envelope.Payload)
		if err != nil || envelope.PayloadType != ReleaseBundlePayloadType || string(payload) != string(raw) || len(envelope.Signatures) == 0 {
			return nil, 0, fmt.Errorf("%w: the signature must cover this release's exact bundle document", ErrConflict)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_bundle_signatures(tenant,name,version,envelope,signed_by) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant,name,version) DO UPDATE SET envelope=excluded.envelope,signed_by=excluded.signed_by,signed_at=clock_timestamp()`, i.Tenant, name, version, encoded, i.Actor); err != nil {
			return nil, 0, err
		}
		return answered{map[string]any{"name": name, "version": version, "document_sha256": crypt.Digest(raw)}, map[string]any{"name": name, "version": version, "signed": true}}, 200, nil
	})
	return err
}

// Distribution is one destination's delivery of a release.
type Distribution struct {
	Destination string          `json:"destination"`
	Wave        int             `json:"wave"`
	State       string          `json:"state"`
	Receipt     json.RawMessage `json:"receipt,omitempty"`
	ChangedAt   time.Time       `json:"changed_at"`
}

func distributionsInTx(ctx context.Context, tx pgx.Tx, name, version string) ([]Distribution, error) {
	rows, err := tx.Query(ctx, `SELECT destination,wave,state,receipt,changed_at FROM cratectl.release_distributions WHERE name=$1 AND version=$2 ORDER BY wave,destination`, name, version)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Distribution, error) {
		var d Distribution
		err := row.Scan(&d.Destination, &d.Wave, &d.State, &d.Receipt, &d.ChangedAt)
		return d, err
	})
}

// Distributions lists a release's distributions.
func (s *Store) Distributions(ctx context.Context, i Identity, name, version string) ([]Distribution, error) {
	var out []Distribution
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return err
		}
		if err := releaseVisibleInTx(ctx, tx, i, release); err != nil {
			return err
		}
		out, err = distributionsInTx(ctx, tx, name, version)
		return err
	})
	return out, err
}

// Distribute opens a destination's distribution in a rollout wave. A wave
// opens only when every earlier wave's destinations have acknowledged.
// Writers only.
func (s *Store) Distribute(ctx context.Context, i Identity, name, version, destination string, wave int) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	if !Name.MatchString(destination) || wave < 1 || wave > 100 {
		return ErrConflict
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.distribution.opened", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		existing, err := distributionsInTx(ctx, tx, name, version)
		if err != nil {
			return nil, 0, err
		}
		if slices.ContainsFunc(existing, func(d Distribution) bool { return d.Wave < wave && d.State != "acknowledged" }) {
			return nil, 0, ErrRolloutPending
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_distributions(tenant,name,version,destination,wave,state,created_by) VALUES($1,$2,$3,$4,$5,'pending',$6)`,
			i.Tenant, name, version, destination, wave, i.Actor); err != nil {
			return nil, 0, fmt.Errorf("%w: %s already has a distribution", ErrConflict, destination)
		}
		event := map[string]any{"name": name, "version": version, "destination": destination, "wave": wave}
		return answered{event, map[string]any{"name": name, "version": version, "destination": destination, "wave": wave, "state": "pending"}}, 201, nil
	})
	return err
}

// BundleAvailable reports whether any distribution of the release is open
// (pending); withdrawn or never-opened releases have no bundle.
func (s *Store) BundleAvailable(ctx context.Context, i Identity, name, version, destination string) error {
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var state string
		err := tx.QueryRow(ctx, `SELECT state FROM cratectl.release_distributions WHERE name=$1 AND version=$2 AND destination=$3`, name, version, destination).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state == "withdrawn" {
			return ErrWithdrawn
		}
		return nil
	})
}

// Receipt is a destination's statement of what it imported.
type Receipt struct {
	Format         string       `json:"format"`
	Destination    string       `json:"destination"`
	Name           string       `json:"name"`
	Version        string       `json:"version"`
	ManifestDigest string       `json:"manifest_digest"`
	Files          []BundleFile `json:"files"`
	ImportedAt     time.Time    `json:"imported_at"`
}

// Acknowledge records a destination's receipt. It must name exactly the
// release's manifest and every file with its digest. A receipt proves
// receipt or publication at the destination, not that an earlier copy
// stopped running.
func (s *Store) Acknowledge(ctx context.Context, i Identity, name, version, destination string, receipt Receipt) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	raw, _ := json.Marshal(receipt)
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.distribution.acknowledged", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return nil, 0, err
		}
		if receipt.Format != ReleaseReceiptFormat || receipt.Destination != destination || receipt.Name != name || receipt.Version != version ||
			receipt.ManifestDigest != release.ManifestDigest || len(receipt.Files) != len(release.Manifest) {
			return nil, 0, fmt.Errorf("%w: the receipt does not match this release and destination", ErrConflict)
		}
		for n, a := range release.Manifest {
			f := receipt.Files[n]
			if f.Repository != a.Repository || f.Path != a.Path || f.SHA256 != a.Digest || f.Size != a.Size {
				return nil, 0, fmt.Errorf("%w: the receipt's files differ from the manifest", ErrConflict)
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE cratectl.release_distributions SET state='acknowledged',receipt=$4,changed_at=clock_timestamp() WHERE name=$1 AND version=$2 AND destination=$3 AND state='pending'`,
			name, version, destination, raw)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, fmt.Errorf("%w: no pending distribution to this destination", ErrConflict)
		}
		return answered{map[string]any{"name": name, "version": version, "destination": destination, "receipt_sha256": crypt.Digest(raw)}, map[string]any{"destination": destination, "state": "acknowledged"}}, 200, nil
	})
	return err
}

// Withdraw ends a distribution: its bundle is no longer served and the
// withdrawal is journaled. Destinations act on the withdrawal notice; it does
// not prove that copies already downloaded stopped running. Writers only.
func (s *Store) Withdraw(ctx context.Context, i Identity, name, version, destination, reason string) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	if !validReason(reason) || reason == "" {
		return ErrConflict
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.distribution.withdrawn", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `UPDATE cratectl.release_distributions SET state='withdrawn',changed_at=clock_timestamp() WHERE name=$1 AND version=$2 AND destination=$3 AND state<>'withdrawn'`, name, version, destination)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, ErrNotFound
		}
		return answered{map[string]any{"name": name, "version": version, "destination": destination, "reason": reason}, map[string]any{"destination": destination, "state": "withdrawn"}}, 200, nil
	})
	return err
}

func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// DestinationDistribution is one release distribution to a destination.
type DestinationDistribution struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Wave      int       `json:"wave"`
	State     string    `json:"state"`
	ChangedAt time.Time `json:"changed_at"`
}

// DestinationPage is one page of the releases distributed to a destination.
// Hidden counts those of the page that name a repository the caller may not
// read. An empty Next ends the list, whatever the page holds.
type DestinationPage struct {
	Items  []DestinationDistribution `json:"items"`
	Hidden int                       `json:"hidden"`
	Next   string                    `json:"next"`
}

// DestinationDistributions lists the releases distributed to destination, for
// an edge agent that keeps the destination in step (ADR 0147). They are
// ordered by their last change, so one that changes while the list is read
// moves behind the reader and none is missed. cursor is the Next of the page
// before.
func (s *Store) DestinationDistributions(ctx context.Context, i Identity, destination, cursor string, limit int) (DestinationPage, error) {
	page := DestinationPage{Items: []DestinationDistribution{}}
	var changed *time.Time
	var name, version string
	if cursor != "" {
		parts := strings.Split(cursor, ",")
		if len(parts) != 3 || !Name.MatchString(parts[1]) || !ValidReleaseVersion(parts[2]) {
			return page, ErrConflict
		}
		at, err := time.Parse(time.RFC3339Nano, parts[0])
		if err != nil {
			return page, ErrConflict
		}
		changed, name, version = &at, parts[1], parts[2]
	}
	if !Name.MatchString(destination) || limit < 1 || limit > 1000 {
		return page, ErrConflict
	}
	type candidate struct {
		DestinationDistribution
		repositories []string
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.name,d.version,d.wave,d.state,d.changed_at,ARRAY(SELECT DISTINCT a->>'repository' FROM cratectl.releases r,jsonb_array_elements(r.manifest) a WHERE r.name=d.name AND r.version=d.version)
FROM (SELECT name,version,wave,state,changed_at FROM cratectl.release_distributions WHERE destination=$1 AND ($2::timestamptz IS NULL OR (changed_at,name,version)>($2,$3,$4)) ORDER BY changed_at,name,version LIMIT $5) d ORDER BY d.changed_at,d.name,d.version`, destination, changed, name, version, limit+1)
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
			var c candidate
			err := row.Scan(&c.Name, &c.Version, &c.Wave, &c.State, &c.ChangedAt, &c.repositories)
			return c, err
		})
		if err != nil {
			return err
		}
		if len(found) > limit {
			found = found[:limit]
			last := found[limit-1]
			page.Next = last.ChangedAt.UTC().Format(time.RFC3339Nano) + "," + last.Name + "," + last.Version
		}
		readable := map[string]bool{}
		for _, c := range found {
			visible := true
			for _, repository := range c.repositories {
				ok, checked := readable[repository]
				if !checked {
					_, err := repositoryRecordInTx(ctx, tx, i, repository, "read")
					if err != nil && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotFound) {
						return err
					}
					ok = err == nil
					readable[repository] = ok
				}
				visible = visible && ok
			}
			if visible {
				page.Items = append(page.Items, c.DestinationDistribution)
			} else {
				page.Hidden++
			}
		}
		return nil
	})
	return page, err
}
