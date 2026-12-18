// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Release evidence (ADR 0167) carries, beside the release and its builds,
// each artifact's security assessment and each signature or attestation the
// manifest holds as evidence. It also carries the original journal events
// that recorded the release and those assessments, so an offline verifier
// can bind both to a separately signed journal checkpoint.

// MaxReleaseEvidenceBytes bounds an evidence bundle's encoded size, below
// what cratectl release-verify reads.
const MaxReleaseEvidenceBytes = 48 << 20

// releaseEventKinds and assessmentEventKinds match the partial expression
// indexes events_release_selection and events_assessment_selection.
const releaseEventKinds = `('release.created','release.decided','release.promoted','release.promotion.denied','release.promotion.failed','release.rolled_back')`
const assessmentEventKinds = `('artifact.scanned','artifact.sbom.attached','artifact.vex.attached')`

// ReleaseAssessment is one release artifact's recorded security evidence at
// export.
type ReleaseAssessment struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	// Decision is the artifact's content decision in its repository:
	// allowed, denied or unassessed.
	Decision string `json:"decision"`
	// Scan is its scan under the repository's vulnerability policy, as last
	// evaluated; the journaled scan event proves its identity, while later
	// re-evaluation may have changed its decision.
	Scan  *Scan             `json:"scan,omitempty"`
	SBOMs []ReleaseDocument `json:"sboms"`
	VEX   *ReleaseDocument  `json:"vex,omitempty"`
}

// ReleaseDocument identifies an attached SBOM or VEX document.
type ReleaseDocument struct {
	Format         string `json:"format"`
	SpecVersion    string `json:"spec_version,omitempty"`
	DocumentSHA256 string `json:"document_sha256"`
	// Entries counts an SBOM's components or a VEX document's statements.
	Entries    int    `json:"entries"`
	RecordedBy string `json:"recorded_by"`
}

// ReleaseAttestation describes one evidence entry of a release manifest.
type ReleaseAttestation struct {
	For        string `json:"for"`
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	// Kind is oci-referrer, cosign-tag or helm-provenance.
	Kind          string `json:"kind"`
	ArtifactType  string `json:"artifact_type,omitempty"`
	PredicateType string `json:"predicate_type,omitempty"`
	Tag           string `json:"tag,omitempty"`
}

// releaseAssessmentsInTx reads each primary manifest artifact's assessment.
func releaseAssessmentsInTx(ctx context.Context, tx pgx.Tx, release Release) ([]ReleaseAssessment, error) {
	out := []ReleaseAssessment{}
	for _, a := range release.Manifest {
		if a.EvidenceFor != "" {
			continue
		}
		r, err := repositoryRowInTx(ctx, tx, a.Repository)
		if err != nil {
			return nil, err
		}
		assessment := ReleaseAssessment{Repository: a.Repository, Path: a.Path, Digest: a.Digest, Decision: "unassessed", SBOMs: []ReleaseDocument{}}
		err = tx.QueryRow(ctx, `SELECT COALESCE(d.decision,a.decision) FROM cratectl.artifacts a `+decisionJoin+` WHERE a.repository=$1 AND a.path=$2 AND a.digest=$3`,
			a.Repository, a.Path, a.Digest).Scan(&assessment.Decision)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if r.Settings.VulnerabilityPolicy != nil {
			scan, err := scanInTx(ctx, tx, a.Repository, a.Path, r.Settings.VulnerabilityPolicy.Feed)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			if err == nil && scan.ArtifactDigest == a.Digest {
				assessment.Scan = &scan
			}
		}
		rows, err := tx.Query(ctx, `SELECT format,spec_version,document_sha256,component_count,recorded_by FROM cratectl.artifact_sboms WHERE repository=$1 AND path=$2 AND artifact_digest=$3 ORDER BY format`,
			a.Repository, a.Path, a.Digest)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var d ReleaseDocument
			if err := rows.Scan(&d.Format, &d.SpecVersion, &d.DocumentSHA256, &d.Entries, &d.RecordedBy); err != nil {
				rows.Close()
				return nil, err
			}
			assessment.SBOMs = append(assessment.SBOMs, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		var document, statements []byte
		var recordedBy string
		err = tx.QueryRow(ctx, `SELECT document,statements,recorded_by FROM cratectl.artifact_vex WHERE repository=$1 AND path=$2 AND artifact_digest=$3`,
			a.Repository, a.Path, a.Digest).Scan(&document, &statements, &recordedBy)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			var parsed []VEXStatement
			if json.Unmarshal(statements, &parsed) != nil {
				return nil, errors.New("invalid durable VEX statements")
			}
			assessment.VEX = &ReleaseDocument{Format: "openvex", DocumentSHA256: crypt.Digest(document), Entries: len(parsed), RecordedBy: recordedBy}
		}
		out = append(out, assessment)
	}
	return out, nil
}

// releaseAttestationsInTx describes the manifest's evidence entries from
// their stored metadata.
func releaseAttestationsInTx(ctx context.Context, tx pgx.Tx, release Release) ([]ReleaseAttestation, error) {
	out := []ReleaseAttestation{}
	for _, a := range release.Manifest {
		if a.EvidenceFor == "" {
			continue
		}
		attestation := ReleaseAttestation{For: a.EvidenceFor, Repository: a.Repository, Path: a.Path, Digest: a.Digest, Tag: a.Tag}
		r, err := repositoryRowInTx(ctx, tx, a.Repository)
		if err != nil {
			return nil, err
		}
		switch {
		case r.Format == HelmFormat:
			attestation.Kind = "helm-provenance"
		case a.Tag != "":
			attestation.Kind = "cosign-tag"
		default:
			attestation.Kind = "oci-referrer"
		}
		if r.Format == "oci" {
			var raw []byte
			err := tx.QueryRow(ctx, `SELECT metadata FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND digest=$3`, a.Repository, a.Path, a.Digest).Scan(&raw)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			var m OCIManifestMetadata
			if err == nil && json.Unmarshal(raw, &m) == nil {
				attestation.ArtifactType = m.ArtifactType
				attestation.PredicateType = m.Annotations["dev.sigstore.bundle.predicateType"]
			}
		}
		out = append(out, attestation)
	}
	return out, nil
}

// releaseEventsInTx selects the release's journal events, and for each
// assessment the latest journaled events that recorded its scan, SBOMs and
// VEX document, through the selection indexes.
func releaseEventsInTx(ctx context.Context, tx pgx.Tx, release Release, assessments []ReleaseAssessment) ([]crypt.JournalEvent, error) {
	out := []crypt.JournalEvent{}
	add := func(e crypt.JournalEvent) error {
		if slices.ContainsFunc(out, func(o crypt.JournalEvent) bool { return o.Sequence == e.Sequence }) {
			return nil
		}
		if len(out) >= MaxReleaseEvidenceEvents {
			return ErrMetadataLimit
		}
		out = append(out, e)
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT sequence,payload,previous_hash,hash FROM cratectl.events
 WHERE (payload::jsonb->>'kind') IN `+releaseEventKinds+`
 AND ((payload::jsonb->'data')->>'name')=$1 AND ((payload::jsonb->'data')->>'version')=$2 ORDER BY sequence LIMIT $3`, release.Name, release.Version, MaxReleaseEvidenceEvents+1)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e crypt.JournalEvent
		if err := rows.Scan(&e.Sequence, &e.Payload, &e.PreviousHash, &e.Hash); err != nil {
			rows.Close()
			return nil, err
		}
		if err := add(e); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type recorded struct {
		Digest          string `json:"artifact_digest"`
		Feed            string `json:"feed"`
		SnapshotVersion int64  `json:"snapshot_version"`
		Scanner         string `json:"scanner"`
		Status          string `json:"status"`
		Format          string `json:"format"`
		DocumentSHA256  string `json:"document_sha256"`
	}
	for _, a := range assessments {
		rows, err := tx.Query(ctx, `SELECT sequence,payload,previous_hash,hash FROM cratectl.events
 WHERE (payload::jsonb->>'kind') IN `+assessmentEventKinds+`
 AND ((payload::jsonb->'data')->>'repository')=$1 AND ((payload::jsonb->'data')->>'path')=$2 ORDER BY sequence DESC LIMIT 64`, a.Repository, a.Path)
		if err != nil {
			return nil, err
		}
		wanted := map[string]bool{}
		if a.Scan != nil {
			wanted["scan"] = true
		}
		for _, d := range a.SBOMs {
			wanted["sbom\x00"+d.Format+"\x00"+d.DocumentSHA256] = true
		}
		if a.VEX != nil {
			wanted["vex\x00"+a.VEX.DocumentSHA256] = true
		}
		for rows.Next() {
			var e crypt.JournalEvent
			if err := rows.Scan(&e.Sequence, &e.Payload, &e.PreviousHash, &e.Hash); err != nil {
				rows.Close()
				return nil, err
			}
			var p struct {
				Kind string   `json:"kind"`
				Data recorded `json:"data"`
			}
			if json.Unmarshal([]byte(e.Payload), &p) != nil || p.Data.Digest != a.Digest {
				continue
			}
			key := ""
			switch p.Kind {
			case "artifact.scanned":
				if a.Scan != nil && p.Data.Feed == a.Scan.Feed && p.Data.SnapshotVersion == a.Scan.SnapshotVersion && p.Data.Scanner == a.Scan.Scanner && p.Data.Status == a.Scan.Status {
					key = "scan"
				}
			case "artifact.sbom.attached":
				key = "sbom\x00" + p.Data.Format + "\x00" + p.Data.DocumentSHA256
			case "artifact.vex.attached":
				key = "vex\x00" + p.Data.DocumentSHA256
			}
			if !wanted[key] {
				continue
			}
			delete(wanted, key)
			if err := add(e); err != nil {
				rows.Close()
				return nil, err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(x, y crypt.JournalEvent) int { return cmp.Compare(x.Sequence, y.Sequence) })
	return out, nil
}
