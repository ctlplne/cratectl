// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// A release is an immutable manifest of exact artifacts. Stages are ordered;
// promoting a release into a stage needs the stage's approvals from actors
// other than the release's creator, the previous stage's promotion, and every
// manifest artifact still readable under current policy with the recorded
// digest. Promotion records the same content-addressed bytes at the stage's
// target repositories.

const (
	MaxReleaseArtifacts = 1000
	MaxReleaseStages    = 64
	// MaxReleaseManifestBytes bounds a release's recorded manifest, so its
	// bundle document fits MaxBundleDocumentBytes (DEFECT.0206).
	MaxReleaseManifestBytes = 3 << 20
)

var (
	releaseVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

	// ErrReleasePending reports a promotion that lacks approvals or the
	// previous stage.
	ErrReleasePending = errors.New("release promotion is pending")
	// ErrReleaseDenied reports a manifest artifact that current policy no
	// longer allows, or a rejection.
	ErrReleaseDenied = errors.New("release promotion is denied")
	// ErrSeparationOfDuties refuses an approval by the release's creator.
	ErrSeparationOfDuties = errors.New("the release creator cannot approve it")
)

// ValidReleaseVersion accepts a release version.
func ValidReleaseVersion(v string) bool { return releaseVersion.MatchString(v) }

// ReleaseStage is one ordered promotion stage.
type ReleaseStage struct {
	Name              string            `json:"name"`
	Position          int               `json:"position"`
	RequiredApprovals int               `json:"required_approvals"`
	Targets           map[string]string `json:"targets"`
	// RequiredEvidence gates promotion to the stage on every manifest
	// artifact's evidence: "assessment" needs its bytes allowed in their
	// source repository, by review or scan; "build" needs a recorded build
	// that produced those bytes.
	RequiredEvidence []string `json:"required_evidence,omitempty"`
}

// releaseEvidence names the evidence a stage can require.
var releaseEvidence = map[string]bool{"assessment": true, "build": true}

func validEvidence(evidence []string) bool {
	for n, kind := range evidence {
		if !releaseEvidence[kind] || slices.Contains(evidence[:n], kind) {
			return false
		}
	}
	return true
}

// ReleaseArtifact is one exact manifest entry.
type ReleaseArtifact struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
	// EvidenceFor names the OCI manifest entry this signature, attestation
	// or other referrer is evidence of. It travels with that entry.
	EvidenceFor string `json:"evidence_for,omitempty"`
	// Tag is the cosign tag that names this evidence at its source, which
	// promotion recreates at the target.
	Tag string `json:"tag,omitempty"`
	// Closure records the objects a VCS tag reaches, which the release keeps
	// beside its manifest (ADR 0183).
	Closure *ReleaseClosure `json:"closure,omitempty"`
	// ClosureObjects is a VCS tag's closure as the server derived it from the
	// stored objects, for CreateRelease to check and record.
	ClosureObjects []ReleaseArtifact `json:"-"`
}

// ReleaseApproval is one stage decision.
type ReleaseApproval struct {
	Stage    string `json:"stage"`
	Approver string `json:"approver"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// ReleasePromotion is one stage outcome.
type ReleasePromotion struct {
	Stage  string `json:"stage"`
	State  string `json:"state"`
	Actor  string `json:"actor"`
	Detail string `json:"detail"`
}

// Release is a stored release with its approvals and promotions.
type Release struct {
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	Manifest       []ReleaseArtifact  `json:"manifest"`
	ManifestDigest string             `json:"manifest_digest"`
	Creator        string             `json:"creator"`
	Approvals      []ReleaseApproval  `json:"approvals"`
	Promotions     []ReleasePromotion `json:"promotions"`
}

// ReleaseStatus is a stage's current release, re-evaluated against current
// policy: verified when every manifest artifact is still served with its
// recorded digest at the stage's targets, otherwise at_risk with findings.
type ReleaseStatus struct {
	Stage    string   `json:"stage"`
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	State    string   `json:"state"`
	Findings []string `json:"findings"`
}

func validTargets(targets map[string]string) bool {
	if len(targets) == 0 || len(targets) > 64 {
		return false
	}
	for source, target := range targets {
		if !Name.MatchString(source) || !Name.MatchString(target) || source == target {
			return false
		}
	}
	return true
}

// SetReleaseStage creates or replaces a stage; administrators only. Targets
// map each source repository to a hosted repository of the same format.
func (s *Store) SetReleaseStage(ctx context.Context, i Identity, stage ReleaseStage) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if !Name.MatchString(stage.Name) || stage.Position < 1 || stage.Position > MaxReleaseStages || stage.RequiredApprovals < 0 || stage.RequiredApprovals > 16 || !validTargets(stage.Targets) ||
		!validEvidence(stage.RequiredEvidence) {
		return ErrConflict
	}
	targets, err := json.Marshal(stage.Targets)
	if err != nil {
		return err
	}
	if stage.RequiredEvidence == nil {
		stage.RequiredEvidence = []string{}
	}
	evidence, err := json.Marshal(stage.RequiredEvidence)
	if err != nil {
		return err
	}
	_, err = s.Mutate(ctx, i, "", "", "release.stage.changed", func(tx pgx.Tx) (any, int, error) {
		for source, target := range stage.Targets {
			from, err := repositoryRecordInTx(ctx, tx, i, source, "read")
			if err != nil {
				return nil, 0, err
			}
			to, err := repositoryRecordInTx(ctx, tx, i, target, "read")
			if err != nil {
				return nil, 0, err
			}
			if to.Mode != "hosted" || from.Format != to.Format || !releaseFormat(to.Format) {
				return nil, 0, ErrConflict
			}
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.release_stages WHERE position=$1 AND name<>$2)`, stage.Position, stage.Name).Scan(&taken); err != nil {
			return nil, 0, err
		}
		if taken {
			return nil, 0, ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_stages(tenant,name,position,required_approvals,targets,required_evidence) VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT(tenant,name) DO UPDATE SET position=excluded.position,required_approvals=excluded.required_approvals,targets=excluded.targets,required_evidence=excluded.required_evidence`, i.Tenant, stage.Name, stage.Position, stage.RequiredApprovals, targets, evidence); err != nil {
			return nil, 0, err
		}
		return stage, 200, nil
	})
	return err
}

// Promotion copies path-addressed content whose served form is the stored
// bytes and their validated metadata. A PyPI index is derived from those
// distribution records, so promoted distributions are listed at the target.
// Other index-derived formats need format-aware promotion.
// An npm target also moves its latest dist-tag to the promoted version, so
// npm installs the stage's current release. OCI releases are in
// release_oci.go and the other index-derived formats in release_packages.go.
func releaseFormat(format string) bool {
	return format == "generic" || format == "maven" || format == "pypi" || format == "npm" || format == "oci" || releasePackages[format] != nil
}

// releaseTagsInTx points each npm package of a release at its stage's
// targets to the release's version with the latest dist-tag, and tags its
// OCI manifests, after promotion or rollback. Other formats have no tags.
func releaseTagsInTx(ctx context.Context, tx pgx.Tx, i Identity, stage ReleaseStage, release Release) error {
	if err := releaseOCITagsInTx(ctx, tx, i, stage, release); err != nil {
		return err
	}
	for _, a := range release.Manifest {
		target := stage.Targets[a.Repository]
		r, err := repositoryRowInTx(ctx, tx, target)
		if err != nil {
			return err
		}
		if r.Format != "npm" {
			continue
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT metadata FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND digest=$3`, target, a.Path, a.Digest).Scan(&raw); err != nil {
			return err
		}
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &pkg) != nil || pkg.Name == "" || a.Path != NPMPath(pkg.Name, pkg.Version) {
			return fmt.Errorf("%w: %s/%s is not an npm package version", ErrConflict, target, a.Path)
		}
		if err := npmTag(ctx, tx, i, target, pkg.Name, "latest", pkg.Version, false, 128); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseStages lists the stages in order for any tenant member. Of a stage's
// targets, a caller sees those whose two repositories it can read.
func (s *Store) ReleaseStages(ctx context.Context, i Identity) ([]ReleaseStage, error) {
	out := []ReleaseStage{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if out, err = releaseStagesInTx(ctx, tx); err != nil {
			return err
		}
		readable := map[string]bool{}
		for _, stage := range out {
			for source, target := range stage.Targets {
				for _, name := range []string{source, target} {
					if _, known := readable[name]; known {
						continue
					}
					_, err := repositoryRecordInTx(ctx, tx, i, name, "read")
					if err != nil && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotFound) {
						return err
					}
					readable[name] = err == nil
				}
				if !readable[source] || !readable[target] {
					delete(stage.Targets, source)
				}
			}
		}
		return nil
	})
	return out, err
}

func releaseStagesInTx(ctx context.Context, tx pgx.Tx) ([]ReleaseStage, error) {
	out := []ReleaseStage{}
	rows, err := tx.Query(ctx, `SELECT name,position,required_approvals,targets,required_evidence FROM cratectl.release_stages ORDER BY position LIMIT $1`, MaxReleaseStages)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var stage ReleaseStage
		var targets, evidence []byte
		if err := rows.Scan(&stage.Name, &stage.Position, &stage.RequiredApprovals, &targets, &evidence); err != nil {
			return nil, err
		}
		if json.Unmarshal(targets, &stage.Targets) != nil || json.Unmarshal(evidence, &stage.RequiredEvidence) != nil || !validEvidence(stage.RequiredEvidence) {
			return nil, errors.New("invalid durable release stage")
		}
		if len(stage.RequiredEvidence) == 0 {
			stage.RequiredEvidence = nil
		}
		out = append(out, stage)
	}
	return out, rows.Err()
}

// readReleaseArtifactInTx reads one manifest artifact as the caller under the
// repository's current grants, review, decisions and lifecycle.
func readReleaseArtifactInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, p string) (Artifact, error) {
	a, _, err := readReleaseGraphInTx(ctx, tx, i, repo, p)
	return a, err
}

// ReleaseManifestDigest is the SHA-256 of a manifest's canonical JSON.
func ReleaseManifestDigest(manifest []ReleaseArtifact) string { return manifestDigest(manifest) }

func manifestDigest(manifest []ReleaseArtifact) string {
	raw, _ := json.Marshal(manifest)
	return crypt.Digest(raw)
}

// CreateRelease records an immutable manifest of the exact artifacts named,
// resolved under current policy. A digest in the request must match.
func (s *Store) CreateRelease(ctx context.Context, i Identity, name, version string, requested []ReleaseArtifact) (Release, error) {
	out := Release{Name: name, Version: version, Creator: i.Actor, Approvals: []ReleaseApproval{}, Promotions: []ReleasePromotion{}}
	if !i.CanWrite() {
		return out, ErrDenied
	}
	if !Name.MatchString(name) || !ValidReleaseVersion(version) || len(requested) == 0 || len(requested) > MaxReleaseArtifacts {
		return out, ErrConflict
	}
	seen := map[string]bool{}
	for _, a := range requested {
		key := a.Repository + "\x00" + a.Path
		if !Name.MatchString(a.Repository) || a.Path == "" || len(a.Path) > 2048 || path.Clean(a.Path) != a.Path || strings.HasPrefix(a.Path, "/") || path.Base(a.Path) == "maven-metadata.xml" || seen[key] ||
			a.EvidenceFor != "" || a.Tag != "" || a.Closure != nil {
			return out, ErrConflict
		}
		seen[key] = true
	}
	authorize := func(tx pgx.Tx) error { return releaseVisibleInTx(ctx, tx, i, Release{Manifest: requested}) }
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.created", true, authorize, func(tx pgx.Tx) (any, int, error) {
		manifest := make([]ReleaseArtifact, 0, len(requested))
		named := map[string]bool{}
		// The objects each VCS tag reaches, recorded once the release is.
		closures := map[string][]ReleaseArtifact{}
		closureObjects := 0
		for _, a := range requested {
			p, err := releasePathInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, 0, err
			}
			if named[a.Repository+"\x00"+p] {
				return nil, 0, fmt.Errorf("%w: %s/%s is named twice", ErrConflict, a.Repository, p)
			}
			named[a.Repository+"\x00"+p] = true
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, p)
			if err != nil {
				return nil, 0, err
			}
			if a.Digest != "" && strings.TrimPrefix(a.Digest, "sha256:") != stored.Digest {
				return nil, 0, fmt.Errorf("%w: %s/%s no longer has the requested digest", ErrConflict, a.Repository, a.Path)
			}
			entry := ReleaseArtifact{Repository: a.Repository, Path: p, Digest: stored.Digest, Size: stored.Size}
			if stored.MediaType == VCSRefMedia {
				objects, closure, err := releaseClosureInTx(ctx, tx, i, ReleaseArtifact{Repository: a.Repository, Path: p, ClosureObjects: a.ClosureObjects})
				if err != nil {
					return nil, 0, err
				}
				if closureObjects += len(objects); closureObjects > MaxReleaseClosureObjects {
					return nil, 0, fmt.Errorf("%w: a release's VCS tags reach at most %d objects", ErrConflict, MaxReleaseClosureObjects)
				}
				entry.Closure, closures[a.Repository+"\x00"+p] = &closure, objects
			}
			manifest = append(manifest, entry)
		}
		manifest, err := releaseCompanionsInTx(ctx, tx, i, manifest)
		if err != nil {
			return nil, 0, err
		}
		manifest, err = releaseEvidenceInTx(ctx, tx, i, manifest)
		if err != nil {
			return nil, 0, err
		}
		if err := releaseImagesInTx(ctx, tx, manifest); err != nil {
			return nil, 0, err
		}
		sort.Slice(manifest, func(x, y int) bool {
			return manifest[x].Repository+"\x00"+manifest[x].Path < manifest[y].Repository+"\x00"+manifest[y].Path
		})
		raw, err := json.Marshal(manifest)
		if err != nil {
			return nil, 0, err
		}
		if len(raw) > MaxReleaseManifestBytes {
			return nil, 0, fmt.Errorf("%w: the release manifest would exceed %d MiB", ErrConflict, MaxReleaseManifestBytes>>20)
		}
		out.Manifest, out.ManifestDigest = manifest, manifestDigest(manifest)
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.releases(tenant,name,version,manifest,manifest_digest,creator) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, i.Tenant, name, version, raw, out.ManifestDigest, i.Actor)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() == 0 {
			// Releases are immutable: a version is never redefined.
			return nil, 0, fmt.Errorf("%w: release %s %s already exists", ErrConflict, name, version)
		}
		for _, a := range manifest {
			if a.Closure != nil {
				if err := insertReleaseClosureInTx(ctx, tx, i, name, version, a, closures[a.Repository+"\x00"+a.Path]); err != nil {
					return nil, 0, err
				}
			}
		}
		return out, 201, nil
	})
	return out, err
}

// ReleaseRequested reports whether the request that the context carries
// created its release before, to a caller who may still read what it names.
func (s *Store) ReleaseRequested(ctx context.Context, i Identity, requested []ReleaseArtifact) (bool, error) {
	if c := changeOf(ctx); c == nil || c.Key == "" || !i.CanWrite() || len(requested) > MaxReleaseArtifacts {
		return false, nil // CreateRelease decides
	}
	if err := s.Tx(ctx, i, false, func(tx pgx.Tx) error { return releaseVisibleInTx(ctx, tx, i, Release{Manifest: requested}) }); err != nil {
		return false, err
	}
	return s.Repeated(ctx, i)
}

func releaseInTx(ctx context.Context, tx pgx.Tx, name, version string) (Release, error) {
	out := Release{Name: name, Version: version, Approvals: []ReleaseApproval{}, Promotions: []ReleasePromotion{}}
	var manifest []byte
	err := tx.QueryRow(ctx, `SELECT manifest,manifest_digest,creator FROM cratectl.releases WHERE name=$1 AND version=$2`, name, version).Scan(&manifest, &out.ManifestDigest, &out.Creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal(manifest, &out.Manifest) != nil || manifestDigest(out.Manifest) != out.ManifestDigest {
		return out, errors.New("release manifest does not match its recorded digest")
	}
	rows, err := tx.Query(ctx, `SELECT stage,approver,decision,reason FROM cratectl.release_approvals WHERE name=$1 AND version=$2 ORDER BY stage,approver`, name, version)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var a ReleaseApproval
		if err := rows.Scan(&a.Stage, &a.Approver, &a.Decision, &a.Reason); err != nil {
			rows.Close()
			return out, err
		}
		out.Approvals = append(out.Approvals, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.Query(ctx, `SELECT p.stage,p.state,p.actor,p.detail FROM cratectl.release_promotions p JOIN cratectl.release_stages s ON (s.tenant,s.name)=(p.tenant,p.stage) WHERE p.name=$1 AND p.version=$2 ORDER BY s.position`, name, version)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var p ReleasePromotion
		if err := rows.Scan(&p.Stage, &p.State, &p.Actor, &p.Detail); err != nil {
			return out, err
		}
		out.Promotions = append(out.Promotions, p)
	}
	return out, rows.Err()
}

// ReleaseByVersion reads a release for a caller who can read every manifest
// artifact's repository.
func (s *Store) ReleaseByVersion(ctx context.Context, i Identity, name, version string) (Release, error) {
	var out Release
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if out, err = releaseInTx(ctx, tx, name, version); err != nil {
			return err
		}
		return releaseVisibleInTx(ctx, tx, i, out)
	})
	return out, err
}

func releaseVisibleInTx(ctx context.Context, tx pgx.Tx, i Identity, release Release) error {
	checked := map[string]bool{}
	for _, a := range release.Manifest {
		if checked[a.Repository] {
			continue
		}
		if _, err := repositoryRecordInTx(ctx, tx, i, a.Repository, "read"); err != nil {
			return err
		}
		checked[a.Repository] = true
	}
	return nil
}

func validReason(reason string) bool {
	return len(reason) <= 1024 && strings.IndexFunc(reason, unicode.IsControl) < 0
}

// DecideRelease records an approval or rejection for one stage. Writers and
// administrators decide, never the release's creator; a decision can be
// replaced until the stage is promoted.
func (s *Store) DecideRelease(ctx context.Context, i Identity, name, version, stage, decision, reason string) error {
	if !i.CanWrite() {
		return ErrDenied
	}
	if decision != "approve" && decision != "reject" || !validReason(reason) || !Name.MatchString(stage) {
		return ErrConflict
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.decided", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return nil, 0, err
		}
		if release.Creator == i.Actor {
			return nil, 0, ErrSeparationOfDuties
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.release_stages WHERE name=$1)`, stage).Scan(&exists); err != nil {
			return nil, 0, err
		}
		if !exists {
			return nil, 0, ErrNotFound
		}
		if slices.ContainsFunc(release.Promotions, func(p ReleasePromotion) bool { return p.Stage == stage && p.State == "promoted" }) {
			return nil, 0, ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_approvals(tenant,name,version,stage,approver,decision,reason) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(tenant,name,version,stage,approver) DO UPDATE SET decision=excluded.decision,reason=excluded.reason,decided_at=clock_timestamp()`, i.Tenant, name, version, stage, i.Actor, decision, reason); err != nil {
			return nil, 0, err
		}
		release, err = releaseInTx(ctx, tx, name, version)
		return answered{map[string]any{"name": name, "version": version, "stage": stage, "decision": decision, "reason": reason}, release}, 200, err
	})
	return err
}

// visibleRelease lets only a caller who may read every repository of a release
// act on it.
func visibleRelease(ctx context.Context, i Identity, name, version string) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return err
		}
		return releaseVisibleInTx(ctx, tx, i, release)
	}
}

// ReleasePlan is what a promotion will verify and write, checked again in the
// promoting transaction.
type ReleasePlan struct {
	Release Release
	Stage   ReleaseStage
	// Objects are the stored objects promotion records: each manifest entry;
	// for an OCI manifest, every blob and manifest of its graph; and for a
	// VCS tag, every object of its recorded closure.
	Objects []ReleaseArtifact
}

// PlanPromotion checks approvals and stage order and returns the objects
// whose stored bytes the caller must verify before Promote.
func (s *Store) PlanPromotion(ctx context.Context, i Identity, name, version, stage string) (ReleasePlan, error) {
	var plan ReleasePlan
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if plan, err = planPromotionInTx(ctx, tx, i, name, version, stage); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, a := range plan.Release.Manifest {
			// A graph that cannot be read now fails promotion, which reads
			// it again; the entry itself is still verified first.
			objects := []ReleaseArtifact{a}
			if _, graph, err := readReleaseGraphInTx(ctx, tx, i, a.Repository, a.Path); err == nil && graph != nil {
				objects = nil
				for _, o := range graph {
					objects = append(objects, ReleaseArtifact{Repository: a.Repository, Path: o.Path, Digest: o.Digest, Size: o.Size})
				}
			}
			if a.Closure != nil {
				closure, err := releaseClosureRowsInTx(ctx, tx, plan.Release, a)
				if err != nil {
					return err
				}
				objects = append(objects, closure...)
			}
			for _, o := range objects {
				if !seen[o.Digest] {
					seen[o.Digest] = true
					plan.Objects = append(plan.Objects, o)
				}
			}
		}
		return nil
	})
	return plan, err
}

func planPromotionInTx(ctx context.Context, tx pgx.Tx, i Identity, name, version, stage string) (ReleasePlan, error) {
	var plan ReleasePlan
	if !i.CanWrite() {
		return plan, ErrDenied
	}
	release, err := releaseInTx(ctx, tx, name, version)
	if err != nil {
		return plan, err
	}
	if err := releaseVisibleInTx(ctx, tx, i, release); err != nil {
		return plan, err
	}
	stages, err := releaseStagesInTx(ctx, tx)
	if err != nil {
		return plan, err
	}
	at := slices.IndexFunc(stages, func(s ReleaseStage) bool { return s.Name == stage })
	if at < 0 {
		return plan, ErrNotFound
	}
	plan.Release, plan.Stage = release, stages[at]
	if slices.ContainsFunc(release.Promotions, func(p ReleasePromotion) bool { return p.Stage == stage && p.State == "promoted" }) {
		return plan, nil
	}
	if at > 0 && !slices.ContainsFunc(release.Promotions, func(p ReleasePromotion) bool { return p.Stage == stages[at-1].Name && p.State == "promoted" }) {
		return plan, fmt.Errorf("%w: promote to %s first", ErrReleasePending, stages[at-1].Name)
	}
	approvals := 0
	for _, a := range release.Approvals {
		if a.Stage != stage || a.Approver == release.Creator {
			continue
		}
		if a.Decision == "reject" {
			return plan, fmt.Errorf("%w: %s rejected it: %s", ErrReleaseDenied, a.Approver, a.Reason)
		}
		approvals++
	}
	if approvals < stages[at].RequiredApprovals {
		return plan, fmt.Errorf("%w: %d of %d approvals", ErrReleasePending, approvals, stages[at].RequiredApprovals)
	}
	for _, a := range release.Manifest {
		if _, ok := stages[at].Targets[a.Repository]; !ok {
			return plan, fmt.Errorf("%w: stage %s has no target for %s", ErrConflict, stage, a.Repository)
		}
	}
	// Evidence gates: missing evidence keeps the release pending until it
	// exists; a denial of its bytes denies promotion. Signatures and other
	// evidence carried with an OCI manifest are not themselves gated.
	for _, a := range release.Manifest {
		if a.EvidenceFor != "" {
			continue
		}
		for _, kind := range stages[at].RequiredEvidence {
			switch kind {
			case "assessment":
				decision := "unassessed"
				err := tx.QueryRow(ctx, `SELECT decision FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2`, a.Repository, a.Digest).Scan(&decision)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return plan, err
				}
				if decision == "denied" {
					return plan, fmt.Errorf("%w: %s/%s is denied in %s", ErrReleaseDenied, a.Repository, a.Path, a.Repository)
				}
				if decision != "allowed" {
					return plan, fmt.Errorf("%w: stage %s requires an allowed assessment of %s/%s", ErrReleasePending, stage, a.Repository, a.Path)
				}
			case "build":
				var built bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.build_artifacts WHERE role='output' AND digest=$1)`, a.Digest).Scan(&built); err != nil {
					return plan, err
				}
				if !built {
					return plan, fmt.Errorf("%w: stage %s requires a recorded build that produced %s/%s", ErrReleasePending, stage, a.Repository, a.Path)
				}
			}
		}
	}
	return plan, nil
}

// Promote re-checks approvals, order and current policy, then records every
// manifest artifact's exact bytes at the stage's targets and makes this the
// stage's current release. The caller verified the stored bytes first.
func (s *Store) Promote(ctx context.Context, i Identity, name, version, stage string) (Release, error) {
	var out Release
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.promoted", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		plan, err := planPromotionInTx(ctx, tx, i, name, version, stage)
		if err != nil {
			return nil, 0, err
		}
		if slices.ContainsFunc(plan.Release.Promotions, func(p ReleasePromotion) bool { return p.Stage == stage && p.State == "promoted" }) {
			out = plan.Release
			return out, 200, nil
		}
		byTarget, targetSet, spellings := map[string][]Artifact{}, map[string]bool{}, map[string]string{}
		closureObjects := 0
		type graph struct {
			target  string
			objects []Artifact
		}
		graphs := []graph{}
		// Image manifests are recorded before the evidence that refers to
		// them.
		evidence := func(a ReleaseArtifact) int {
			if a.EvidenceFor != "" {
				return 1
			}
			return 0
		}
		entries := slices.Clone(plan.Release.Manifest)
		slices.SortStableFunc(entries, func(x, y ReleaseArtifact) int { return evidence(x) - evidence(y) })
		for _, a := range entries {
			stored, objects, err := readReleaseGraphInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, 0, fmt.Errorf("%w: %s/%s: %v", ErrReleaseDenied, a.Repository, a.Path, err)
			}
			if stored.Digest != a.Digest || stored.Size != a.Size {
				return nil, 0, fmt.Errorf("%w: %s/%s changed since the release was recorded", ErrReleaseDenied, a.Repository, a.Path)
			}
			target := plan.Stage.Targets[a.Repository]
			targetSet[target] = true
			if objects != nil {
				graphs = append(graphs, graph{target, objects})
				continue
			}
			source, err := repositoryRowInTx(ctx, tx, a.Repository)
			if err != nil {
				return nil, 0, err
			}
			if err := releasePackageTargetInTx(ctx, tx, i, source.Format, a.Repository, target, stored, spellings); err != nil {
				return nil, 0, err
			}
			at, err := releaseTargetPathInTx(ctx, tx, a.Repository, target, a.Path)
			if err != nil {
				return nil, 0, err
			}
			metadata := stored.Metadata
			if at != a.Path {
				if metadata, err = terraformProviderAt(stored, target); err != nil {
					return nil, 0, err
				}
			}
			if a.Closure != nil {
				// A VCS tag brings the objects it reaches.
				objects, err := releaseClosureObjectsInTx(ctx, tx, i, plan.Release, a)
				if err != nil {
					return nil, 0, err
				}
				byTarget[target] = append(byTarget[target], objects...)
				closureObjects += len(objects)
			}
			byTarget[target] = append(byTarget[target], Artifact{Path: at, Digest: stored.Digest, Size: stored.Size, MediaType: stored.MediaType, Metadata: metadata})
		}
		targets := make([]string, 0, len(targetSet))
		for target := range targetSet {
			targets = append(targets, target)
		}
		sort.Strings(targets)
		for _, target := range targets {
			if len(byTarget[target]) == 0 {
				continue
			}
			if err := InsertArtifacts(ctx, tx, i, target, byTarget[target]); err != nil {
				return nil, 0, err
			}
		}
		for _, g := range graphs {
			if err := copyOCIGraphInTx(ctx, tx, i, g.target, g.objects); err != nil {
				return nil, 0, err
			}
		}
		if err := releaseTagsInTx(ctx, tx, i, plan.Stage, plan.Release); err != nil {
			return nil, 0, err
		}
		if err := releasePropertiesInTx(ctx, tx, plan.Stage, plan.Release); err != nil {
			return nil, 0, err
		}
		detail := fmt.Sprintf("%d artifacts at %s", len(plan.Release.Manifest), strings.Join(targets, ", "))
		if closureObjects > 0 {
			detail = fmt.Sprintf("%d artifacts and %d objects their VCS tags reach at %s", len(plan.Release.Manifest), closureObjects, strings.Join(targets, ", "))
		}
		if err := recordPromotionInTx(ctx, tx, i, name, version, stage, "promoted", detail); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_stage_current(tenant,stage,name,version,actor) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant,stage,name) DO UPDATE SET version=excluded.version,actor=excluded.actor,changed_at=clock_timestamp()`, i.Tenant, stage, name, version, i.Actor); err != nil {
			return nil, 0, err
		}
		out, err = releaseInTx(ctx, tx, name, version)
		return out, 200, err
	})
	return out, err
}

func recordPromotionInTx(ctx context.Context, tx pgx.Tx, i Identity, name, version, stage, state, detail string) error {
	if len(detail) > 4096 {
		detail = detail[:4096]
	}
	_, err := tx.Exec(ctx, `INSERT INTO cratectl.release_promotions(tenant,name,version,stage,state,actor,detail) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(tenant,name,version,stage) DO UPDATE SET state=excluded.state,actor=excluded.actor,detail=excluded.detail,changed_at=clock_timestamp() WHERE cratectl.release_promotions.state<>'promoted'`, i.Tenant, name, version, stage, state, i.Actor, detail)
	return err
}

// RecordPromotionOutcome records a denied or failed promotion attempt so the
// outcome stays visible; a promoted stage is never overwritten.
func (s *Store) RecordPromotionOutcome(ctx context.Context, i Identity, name, version, stage, state, detail string) error {
	if state != "denied" && state != "failed" || !i.CanWrite() {
		return ErrConflict
	}
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, detail)
	// The request that was refused may be repeated once its cause is gone.
	_, err := s.Mutate(apart(ctx), i, "", "", "release.promotion."+state, func(tx pgx.Tx) (any, int, error) {
		if _, err := releaseInTx(ctx, tx, name, version); err != nil {
			return nil, 0, err
		}
		return map[string]any{"name": name, "version": version, "stage": stage, "state": state}, 200, recordPromotionInTx(ctx, tx, i, name, version, stage, state, detail)
	})
	return err
}

// Rollback makes an earlier release version, promoted to this stage before,
// the stage's current release again after re-checking it against current
// policy at the stage's targets.
func (s *Store) Rollback(ctx context.Context, i Identity, name, stage, version string) (ReleaseStatus, error) {
	var out ReleaseStatus
	if !i.CanWrite() {
		return out, ErrDenied
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "release.rolled_back", true, visibleRelease(ctx, i, name, version), func(tx pgx.Tx) (any, int, error) {
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return nil, 0, err
		}
		if !slices.ContainsFunc(release.Promotions, func(p ReleasePromotion) bool { return p.Stage == stage && p.State == "promoted" }) {
			return nil, 0, fmt.Errorf("%w: %s %s was never promoted to %s", ErrConflict, name, version, stage)
		}
		out, err = releaseStatusInTx(ctx, tx, i, stage, release)
		if err != nil {
			return nil, 0, err
		}
		if out.State != "verified" {
			return nil, 0, fmt.Errorf("%w: %s", ErrReleaseDenied, strings.Join(out.Findings, "; "))
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.release_stage_current SET version=$3,actor=$4,changed_at=clock_timestamp() WHERE stage=$1 AND name=$2`, stage, name, version, i.Actor); err != nil {
			return nil, 0, err
		}
		stages, err := releaseStagesInTx(ctx, tx)
		if err != nil {
			return nil, 0, err
		}
		if at := slices.IndexFunc(stages, func(s ReleaseStage) bool { return s.Name == stage }); at >= 0 {
			if err := releaseTagsInTx(ctx, tx, i, stages[at], release); err != nil {
				return nil, 0, err
			}
		}
		return out, 200, nil
	})
	return out, err
}

// CurrentRelease reports a stage's current release and re-checks every
// manifest artifact at the stage's targets under current policy.
func (s *Store) CurrentRelease(ctx context.Context, i Identity, name, stage string) (ReleaseStatus, error) {
	var out ReleaseStatus
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var version string
		err := tx.QueryRow(ctx, `SELECT version FROM cratectl.release_stage_current WHERE stage=$1 AND name=$2`, stage, name).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		release, err := releaseInTx(ctx, tx, name, version)
		if err != nil {
			return err
		}
		if err := releaseVisibleInTx(ctx, tx, i, release); err != nil {
			return err
		}
		out, err = releaseStatusInTx(ctx, tx, i, stage, release)
		return err
	})
	return out, err
}

func releaseStatusInTx(ctx context.Context, tx pgx.Tx, i Identity, stage string, release Release) (ReleaseStatus, error) {
	out := ReleaseStatus{Stage: stage, Name: release.Name, Version: release.Version, State: "verified", Findings: []string{}}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT targets FROM cratectl.release_stages WHERE name=$1`, stage).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	var targets map[string]string
	if json.Unmarshal(raw, &targets) != nil {
		return out, errors.New("invalid durable release stage")
	}
	for _, a := range release.Manifest {
		target, ok := targets[a.Repository]
		if !ok {
			out.Findings = append(out.Findings, a.Repository+"/"+a.Path+": the stage no longer targets this repository")
			continue
		}
		at, err := releaseTargetPathInTx(ctx, tx, a.Repository, target, a.Path)
		if err != nil {
			return out, err
		}
		served, err := readReleaseArtifactInTx(ctx, tx, i, target, at)
		switch {
		case err != nil && (errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrRepositorySuspended) || errors.Is(err, ErrRepositoryRemoved)):
			out.Findings = append(out.Findings, target+"/"+at+": "+err.Error())
		case err != nil:
			return out, err
		case served.Digest != a.Digest:
			out.Findings = append(out.Findings, target+"/"+at+": serves different bytes")
		}
	}
	if len(out.Findings) > 0 {
		out.State = "at_risk"
	}
	return out, nil
}

// MaxReleaseEvidenceEvents bounds the journal events one evidence bundle
// carries. A scan, two SBOMs and a VEX document of every file of the largest
// release fit, and 1,000 events of the release itself.
const MaxReleaseEvidenceEvents = 4*MaxReleaseArtifacts + 1000

// cratectl release-verify can select as many from a journal export.
const _ = uint(crypt.MaxJournalVerifiedEvents - MaxReleaseEvidenceEvents)

// MaxReleaseEvidenceBuilds bounds the builds one evidence bundle carries. The
// same bytes can come out of every nightly build.
const MaxReleaseEvidenceBuilds = 256

// ReleaseEvidenceFormat names the bundle format cratectl release-verify reads.
const ReleaseEvidenceFormat = "cratectl-release-evidence-v1"

// ReleaseEvidence is a release with the builds that produced its artifacts,
// their security assessments, the signatures and attestations its manifest
// holds, and the original hash-chained journal events that recorded the
// release and the assessments. Offline, cratectl release-verify checks the
// events against a separately verified journal export and checkpoint, the
// assessments and attestations against those events and the manifest, and
// the manifest against artifact bytes.
type ReleaseEvidence struct {
	Format  string  `json:"format"`
	Tenant  string  `json:"tenant"`
	Release Release `json:"release"`
	Builds  []Build `json:"builds"`
	// BuildsOmitted counts the other builds that produced these bytes: older
	// ones, and any that the exporting caller may not see.
	BuildsOmitted int                  `json:"builds_omitted"`
	Assessments   []ReleaseAssessment  `json:"assessments"`
	Attestations  []ReleaseAttestation `json:"attestations"`
	Events        []crypt.JournalEvent `json:"events"`
}

// ExportReleaseEvidence assembles the evidence for one visible release.
func (s *Store) ExportReleaseEvidence(ctx context.Context, i Identity, name, version string) (ReleaseEvidence, error) {
	out := ReleaseEvidence{Format: ReleaseEvidenceFormat, Tenant: i.Tenant, Builds: []Build{}, Events: []crypt.JournalEvent{}}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if out.Release, err = releaseInTx(ctx, tx, name, version); err != nil {
			return err
		}
		if err := releaseVisibleInTx(ctx, tx, i, out.Release); err != nil {
			return err
		}
		digests := make([]string, 0, len(out.Release.Manifest))
		for _, a := range out.Release.Manifest {
			digests = append(digests, a.Digest)
		}
		rows, err := tx.Query(ctx, `SELECT name,number,count(*) OVER () FROM cratectl.builds b
 WHERE EXISTS(SELECT 1 FROM cratectl.build_artifacts a WHERE (a.tenant,a.name,a.number)=(b.tenant,b.name,b.number) AND a.role='output' AND a.digest=ANY($1::text[]))
 ORDER BY recorded_at DESC,name,number LIMIT $2`, digests, MaxReleaseEvidenceBuilds)
		if err != nil {
			return err
		}
		pairs, produced := [][2]string{}, 0
		for rows.Next() {
			var pair [2]string
			if err := rows.Scan(&pair[0], &pair[1], &produced); err != nil {
				rows.Close()
				return err
			}
			pairs = append(pairs, pair)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, pair := range pairs {
			b, err := buildInTx(ctx, tx, i, pair[0], pair[1])
			if err != nil && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotFound) {
				return err
			}
			if err == nil {
				out.Builds = append(out.Builds, b)
			}
		}
		out.BuildsOmitted = produced - len(out.Builds)
		if out.Assessments, err = releaseAssessmentsInTx(ctx, tx, out.Release); err != nil {
			return err
		}
		if out.Attestations, err = releaseAttestationsInTx(ctx, tx, out.Release); err != nil {
			return err
		}
		out.Events, err = releaseEventsInTx(ctx, tx, out.Release, out.Assessments)
		return err
	})
	if err != nil {
		return out, err
	}
	if raw, err := json.Marshal(out); err != nil || len(raw) > MaxReleaseEvidenceBytes {
		return out, ErrMetadataLimit
	}
	return out, nil
}
