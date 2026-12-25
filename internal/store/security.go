// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// The intake security workflow: vulnerability intelligence arrives offline
// as signed, versioned snapshots; a maintained scanner evaluates an
// artifact's SBOM against the current snapshot outside the registry process;
// a repository's policy turns the findings, minus VEX statements and active
// waivers, plus license rules, into a decision bound to the artifact digest,
// policy and snapshot. A missing, failed or stale scan never means clean: it
// leaves the content unassessed.

const (
	IntelligenceManifestType = "application/vnd.cratectl.intelligence.manifest.v1+json"
	MaxScanFindings          = 10000
	MaxEvaluationArtifacts   = 1000
)

var (
	ErrIntelligenceRollback = errors.New("intelligence snapshot is not newer than the current one")
	ecosystemName           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_ -]{0,63}$`)
)

// IntelligenceFeed names the keys that sign a feed's manifests and the
// hosted repository holding its archives.
type IntelligenceFeed struct {
	Name          string   `json:"name"`
	PublicKeys    []string `json:"public_keys"`
	Repository    string   `json:"repository"`
	MaxAgeSeconds int      `json:"max_age_seconds"`
}

// SnapshotArchive is one ecosystem database archive in a snapshot.
type SnapshotArchive struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// IntelligenceSnapshot is one imported, verified snapshot.
type IntelligenceSnapshot struct {
	Feed        string                     `json:"feed"`
	Version     int64                      `json:"version"`
	PublishedAt time.Time                  `json:"published_at"`
	Archives    map[string]SnapshotArchive `json:"archives"`
	Repository  string                     `json:"repository,omitempty"`
	Stale       bool                       `json:"stale"`
	AgeSeconds  int64                      `json:"age_seconds"`
}

// VulnerabilityPolicy is a repository's assessment policy.
//
// Only ScannerActors may report scan results, so a publisher cannot assess
// its own content.
type VulnerabilityPolicy struct {
	Feed           string   `json:"feed"`
	MaxCVSS        float64  `json:"max_cvss"`
	DenyUnscored   bool     `json:"deny_unscored"`
	DeniedLicenses []string `json:"denied_licenses,omitempty"`
	ScannerActors  []string `json:"scanner_actors"`
	// MinAgeSeconds holds content unassessed until its bytes have been
	// stored this long, so newly published packages wait out a
	// maturity period before they are served.
	MinAgeSeconds int `json:"min_age_seconds,omitempty"`
	// MaturityClock "published" measures the maturity period from the
	// upstream's publication time of a proxied version, where its catalog
	// stated one and it is earlier than the time cratectl stored the
	// bytes. The upstream's clock is then trusted (ADR 0173). Empty or
	// "stored" measures from the stored time.
	MaturityClock string `json:"maturity_clock,omitempty"`
	// DenySecrets denies content in which the scan agent's secret scanner
	// found credentials; the agent then also scans package bytes.
	DenySecrets bool `json:"deny_secrets,omitempty"`
	// DenyMalicious denies any package named by a malicious-package
	// advisory (an OSV ID or alias starting with MAL-) whatever its score.
	DenyMalicious bool `json:"deny_malicious,omitempty"`
	// AnalyzeReachability asks the scan agent for call-graph evidence of
	// each vulnerability in Go executables (ADR 0140).
	AnalyzeReachability bool `json:"analyze_reachability,omitempty"`
	// DenyReachableOnly stops threshold and unscored denials for
	// vulnerabilities the analysis proved unreachable. A finding without
	// analysis still counts.
	DenyReachableOnly bool `json:"deny_reachable_only,omitempty"`
	// AnalyzeCode asks the scan agent for static analysis of package
	// source (ADR 0142).
	AnalyzeCode bool `json:"analyze_code,omitempty"`
	// CodeLanguages names the languages code analysis covers: "python"
	// (Bandit), "javascript" (ESLint with eslint-plugin-security, ADR 0188)
	// "jvm" (SpotBugs with find-sec-bugs over jar and war bytecode, ADR
	// 0194) and "go" (gosec over Go module source, ADR 0195). Empty means
	// Python alone, as before.
	CodeLanguages []string `json:"code_languages,omitempty"`
	// DenyCodeSeverity denies content with a code-analysis finding of at
	// least this severity ("low", "medium" or "high") and at least medium
	// confidence.
	DenyCodeSeverity string `json:"deny_code_severity,omitempty"`
	// GenerateSBOMs asks the scan agent to generate an SBOM with its pinned
	// syft for content that has none, and attach it before scanning; the
	// agent then reads package bytes (ADR 0180).
	GenerateSBOMs bool `json:"generate_sboms,omitempty"`
}

func (p VulnerabilityPolicy) valid() bool {
	if !Name.MatchString(p.Feed) || math.IsNaN(p.MaxCVSS) || p.MaxCVSS <= 0 || p.MaxCVSS > 10 || len(p.DeniedLicenses) > 64 || len(p.ScannerActors) == 0 || len(p.ScannerActors) > 8 || p.MinAgeSeconds < 0 || p.MinAgeSeconds > 31536000 ||
		(p.MaturityClock != "" && p.MaturityClock != "stored" && p.MaturityClock != "published") ||
		(p.DenyReachableOnly && !p.AnalyzeReachability) || (p.DenyCodeSeverity != "" && (!p.AnalyzeCode || codeRanks[p.DenyCodeSeverity] == 0)) ||
		(len(p.CodeLanguages) > 0 && !p.AnalyzeCode) || len(p.CodeLanguages) > len(codeLanguages) {
		return false
	}
	for n, language := range p.CodeLanguages {
		if !slices.Contains(codeLanguages, language) || slices.Contains(p.CodeLanguages[:n], language) {
			return false
		}
	}
	for _, actor := range p.ScannerActors {
		if !Name.MatchString(actor) {
			return false
		}
	}
	for _, l := range p.DeniedLicenses {
		if l == "" || !printable(l, 128) || strings.ContainsAny(l, " ()") {
			return false
		}
	}
	return true
}

// Finding is one vulnerability reported for one package.
type Finding struct {
	// Kind is "vulnerability" (the default) or "secret". A secret finding
	// names the detecting rule, the file within the artifact and the line,
	// never the secret.
	Kind      string   `json:"kind,omitempty"`
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`
	PURL      string   `json:"purl,omitempty"`
	CVSS      float64  `json:"cvss"`
	Summary   string   `json:"summary,omitempty"`
	// Reachability is the scan agent's call-graph evidence for this
	// vulnerability in the artifact (ADR 0140): "called" when a vulnerable
	// function is reachable, "imported" when only the vulnerable package is
	// linked, "required" when only its module is. Empty means no analysis,
	// which never counts as unreachable.
	Reachability string `json:"reachability,omitempty"`
	// ReachabilityTrace names the analyzer's evidence, such as the
	// vulnerable symbol found.
	ReachabilityTrace string `json:"reachability_trace,omitempty"`
	// Severity and Confidence are a code-analysis finding's ratings
	// ("low", "medium" or "high"; ADR 0142).
	Severity   string `json:"severity,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

var codeRanks = map[string]int{"low": 1, "medium": 2, "high": 3}

// codeLanguages are the languages a scan agent can analyze (ADR 0188).
var codeLanguages = []string{"python", "javascript", "jvm", "go"}

func (f Finding) unreachable() bool {
	return f.Reachability == "imported" || f.Reachability == "required"
}

func (f Finding) names() []string { return append([]string{f.ID}, f.Aliases...) }

func (f Finding) malicious() bool {
	return slices.ContainsFunc(f.names(), func(n string) bool { return strings.HasPrefix(n, "MAL-") })
}

// Scan is an artifact's latest scan and its evaluation.
type Scan struct {
	Repository      string    `json:"repository"`
	Path            string    `json:"path"`
	Feed            string    `json:"feed"`
	ArtifactDigest  string    `json:"artifact_digest"`
	SnapshotVersion int64     `json:"snapshot_version"`
	Scanner         string    `json:"scanner"`
	Status          string    `json:"status"`
	Findings        []Finding `json:"findings"`
	Error           string    `json:"error,omitempty"`
	Isolation       string    `json:"isolation"`
	Decision        string    `json:"decision"`
	PolicySHA256    string    `json:"policy_sha256"`
	Reasons         []string  `json:"reasons"`
	ScannedAt       time.Time `json:"scanned_at"`
	EvaluatedAt     time.Time `json:"evaluated_at"`
}

// SetIntelligenceFeed creates or replaces a feed; administrators only.
func (s *Store) SetIntelligenceFeed(ctx context.Context, i Identity, f IntelligenceFeed) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if !Name.MatchString(f.Name) || !Name.MatchString(f.Repository) || len(f.PublicKeys) == 0 || len(f.PublicKeys) > 16 || f.MaxAgeSeconds < 3600 || f.MaxAgeSeconds > 31536000 {
		return ErrConflict
	}
	for _, key := range f.PublicKeys {
		if _, err := crypt.ParseTrustedKey(key); err != nil {
			return ErrConflict
		}
	}
	keys, _ := json.Marshal(f.PublicKeys)
	_, err := s.Mutate(ctx, i, "", "", "intelligence.feed.changed", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryRecordInTx(ctx, tx, i, f.Repository, "read")
		if err != nil {
			return nil, 0, err
		}
		if r.Mode != "hosted" || r.Format != "generic" {
			return nil, 0, ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.intelligence_feeds(tenant,name,public_keys,repository,max_age_seconds) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant,name) DO UPDATE SET public_keys=excluded.public_keys,repository=excluded.repository,max_age_seconds=excluded.max_age_seconds`, i.Tenant, f.Name, keys, f.Repository, f.MaxAgeSeconds); err != nil {
			return nil, 0, err
		}
		return answered{f, map[string]any{"name": f.Name, "repository": f.Repository, "max_age_seconds": f.MaxAgeSeconds}}, 200, nil
	})
	return err
}

func feedInTx(ctx context.Context, tx pgx.Tx, name string) (IntelligenceFeed, error) {
	f := IntelligenceFeed{Name: name}
	var keys []byte
	err := tx.QueryRow(ctx, `SELECT public_keys,repository,max_age_seconds FROM cratectl.intelligence_feeds WHERE name=$1`, name).Scan(&keys, &f.Repository, &f.MaxAgeSeconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrNotFound
	}
	if err != nil {
		return f, err
	}
	if json.Unmarshal(keys, &f.PublicKeys) != nil {
		return f, errors.New("invalid durable intelligence feed")
	}
	return f, nil
}

// ImportSnapshot verifies a signed snapshot manifest (a DSSE envelope) under
// the feed's keys and activates it. Its version must exceed the current one
// and its publication time must not precede it, so an old snapshot cannot be
// replayed; every archive must already be stored in the feed's repository
// with the manifest's digest. Administrators only.
func (s *Store) ImportSnapshot(ctx context.Context, i Identity, feed string, envelope crypt.DSSEEnvelope, now time.Time) (IntelligenceSnapshot, error) {
	var out IntelligenceSnapshot
	if i.Role != "admin" {
		return out, ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "intelligence.snapshot.imported", func(tx pgx.Tx) (any, int, error) {
		f, err := feedInTx(ctx, tx, feed)
		if err != nil {
			return nil, 0, err
		}
		payloadType, payload, _, err := crypt.VerifyDSSE(envelope, f.PublicKeys)
		if err != nil || payloadType != IntelligenceManifestType {
			return nil, 0, fmt.Errorf("%w: the manifest is not signed by a key trusted for this feed", ErrConflict)
		}
		var manifest struct {
			Feed        string                     `json:"feed"`
			Version     int64                      `json:"version"`
			PublishedAt time.Time                  `json:"published_at"`
			Archives    map[string]SnapshotArchive `json:"archives"`
		}
		if json.Unmarshal(payload, &manifest) != nil || manifest.Feed != feed || manifest.Version < 1 || len(manifest.Archives) == 0 || len(manifest.Archives) > 64 || manifest.PublishedAt.After(now.Add(5*time.Minute)) {
			return nil, 0, fmt.Errorf("%w: the manifest names another feed, no archives or a future time", ErrConflict)
		}
		var currentVersion int64
		var currentPublished *time.Time
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0),max(published_at) FROM cratectl.intelligence_snapshots WHERE feed=$1`, feed).Scan(&currentVersion, &currentPublished); err != nil {
			return nil, 0, err
		}
		if manifest.Version <= currentVersion || currentPublished != nil && manifest.PublishedAt.Before(*currentPublished) {
			return nil, 0, ErrIntelligenceRollback
		}
		for ecosystem, archive := range manifest.Archives {
			if !ecosystemName.MatchString(ecosystem) || !sha256Hex.MatchString(archive.SHA256) {
				return nil, 0, ErrConflict
			}
			var digest string
			err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, f.Repository, archive.Path).Scan(&digest)
			if err != nil || digest != archive.SHA256 {
				return nil, 0, fmt.Errorf("%w: archive %s is not stored in %s with the manifest digest", ErrConflict, ecosystem, f.Repository)
			}
		}
		archives, _ := json.Marshal(manifest.Archives)
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.intelligence_snapshots(tenant,feed,version,published_at,archives,manifest_sha256,imported_by) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			i.Tenant, feed, manifest.Version, manifest.PublishedAt, archives, crypt.Digest(payload), i.Actor); err != nil {
			return nil, 0, err
		}
		out = IntelligenceSnapshot{Feed: feed, Version: manifest.Version, PublishedAt: manifest.PublishedAt, Archives: manifest.Archives, Repository: f.Repository}
		return out, 201, nil
	})
	return out, err
}

func currentSnapshotInTx(ctx context.Context, tx pgx.Tx, feed string, now time.Time) (IntelligenceSnapshot, error) {
	out := IntelligenceSnapshot{Feed: feed}
	f, err := feedInTx(ctx, tx, feed)
	if err != nil {
		return out, err
	}
	var archives []byte
	err = tx.QueryRow(ctx, `SELECT version,published_at,archives FROM cratectl.intelligence_snapshots WHERE feed=$1 ORDER BY version DESC LIMIT 1`, feed).Scan(&out.Version, &out.PublishedAt, &archives)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal(archives, &out.Archives) != nil {
		return out, errors.New("invalid durable intelligence snapshot")
	}
	out.Repository = f.Repository
	out.AgeSeconds = int64(now.Sub(out.PublishedAt).Seconds())
	out.Stale = out.AgeSeconds > int64(f.MaxAgeSeconds)
	return out, nil
}

// CurrentSnapshot reports a feed's current snapshot and its age.
func (s *Store) CurrentSnapshot(ctx context.Context, i Identity, feed string, now time.Time) (IntelligenceSnapshot, error) {
	var out IntelligenceSnapshot
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		out, err = currentSnapshotInTx(ctx, tx, feed, now)
		return err
	})
	return out, err
}

// SetVulnerabilityPolicy sets or removes a repository's policy and
// re-evaluates its scanned artifacts; administrators only.
func (s *Store) SetVulnerabilityPolicy(ctx context.Context, i Identity, repo string, policy *VulnerabilityPolicy, now time.Time) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if policy != nil && !policy.valid() {
		return ErrConflict
	}
	_, err := s.Mutate(ctx, i, "", "", "repository.vulnerability_policy.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryRecordInTx(ctx, tx, i, repo, "read"); err != nil {
			return nil, 0, err
		}
		value := []byte("null")
		if policy != nil {
			value, _ = json.Marshal(policy)
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=CASE WHEN $2::jsonb='null'::jsonb THEN settings-'vulnerability_policy' ELSE jsonb_set(settings,'{vulnerability_policy}',$2::jsonb,true) END WHERE name=$1`, repo, value); err != nil {
			return nil, 0, err
		}
		evaluated, err := evaluateRepositoryInTx(ctx, tx, i, repo, now)
		// The journal keeps the policy itself, under the digest that the scans
		// name it by.
		event := map[string]any{"repository": repo, "enforced": policy != nil, "evaluated": evaluated}
		if policy != nil {
			event["policy"], event["policy_sha256"] = policy, crypt.Digest(value)
		}
		return answered{event, map[string]any{"repository": repo, "enforced": policy != nil}}, 200, err
	})
	return err
}

// ScanItem is one pending scan for a scanner agent.
type ScanItem struct {
	Path           string `json:"path"`
	ArtifactDigest string `json:"artifact_digest"`
	SBOMFormat     string `json:"sbom_format"`
}

// ScanQueue is the work a scanner agent takes: the feed's current snapshot
// and the pending scans.
type ScanQueue struct {
	Repository string               `json:"repository"`
	Snapshot   IntelligenceSnapshot `json:"snapshot"`
	// ScanSecrets asks the agent to scan the package bytes for secrets.
	ScanSecrets bool `json:"scan_secrets"`
	// AnalyzeReachability asks the agent for call-graph evidence.
	AnalyzeReachability bool `json:"analyze_reachability,omitempty"`
	// AnalyzeCode asks the agent for static analysis of package source.
	AnalyzeCode bool `json:"analyze_code,omitempty"`
	// CodeLanguages names the languages to analyze when AnalyzeCode is set.
	CodeLanguages []string `json:"code_languages,omitempty"`
	// GenerateSBOMs asks the agent to generate and attach an SBOM for each
	// item that has none.
	GenerateSBOMs bool       `json:"generate_sboms,omitempty"`
	Items         []ScanItem `json:"items"`
}

func scannerPolicyInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, action string) (*VulnerabilityPolicy, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, action)
	if err != nil {
		return nil, err
	}
	if r.Settings.VulnerabilityPolicy == nil {
		return nil, fmt.Errorf("%w: the repository has no vulnerability policy", ErrConflict)
	}
	return r.Settings.VulnerabilityPolicy, nil
}

// RequestScan queues a scan of an artifact's current bytes; writers only.
// Until a scanner reports, the content is unassessed.
func (s *Store) RequestScan(ctx context.Context, i Identity, repo, path string, now time.Time) (Scan, error) {
	var out Scan
	if !i.CanWrite() {
		return out, ErrDenied
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "artifact.scan.requested", true, writableRepository(ctx, i, repo), func(tx pgx.Tx) (any, int, error) {
		policy, err := scannerPolicyInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		var event map[string]any
		event, out, err = requestScanInTx(ctx, tx, i, repo, path, policy.Feed, now)
		return answered{event, out}, 202, err
	})
	return out, err
}

// RequestRescan queues a scan of every artifact with an SBOM, in one change;
// writers only. It returns their paths.
func (s *Store) RequestRescan(ctx context.Context, i Identity, repo string, now time.Time) ([]string, error) {
	paths := []string{}
	if !i.CanWrite() {
		return paths, ErrDenied
	}
	_, err := s.mutateIntentChecked(ctx, i, "", "", "repository.rescan.requested", true, writableRepository(ctx, i, repo), func(tx pgx.Tx) (any, int, error) {
		rows, err := tx.Query(ctx, `SELECT DISTINCT b.path FROM cratectl.artifact_sboms b JOIN cratectl.artifacts a USING (tenant,repository,path) WHERE repository=$1 ORDER BY b.path LIMIT $2`, repo, MaxEvaluationArtifacts)
		if err != nil {
			return nil, 0, err
		}
		if paths, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, 0, err
		}
		if len(paths) > 0 {
			policy, err := scannerPolicyInTx(ctx, tx, i, repo, "write")
			if err != nil {
				return nil, 0, err
			}
			for _, path := range paths {
				event, _, err := requestScanInTx(ctx, tx, i, repo, path, policy.Feed, now)
				if err == nil {
					err = appendEvent(ctx, tx, i, "artifact.scan.requested", event)
				}
				if err != nil {
					return nil, 0, err
				}
			}
		}
		return answered{map[string]any{"repository": repo, "requested": len(paths)}, map[string]any{"repository": repo, "requested": paths}}, 202, nil
	})
	return paths, err
}

func requestScanInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, path, feed string, now time.Time) (map[string]any, Scan, error) {
	var digest string
	err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, Scan{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_scans(tenant,repository,path,feed,artifact_digest,snapshot_version,scanner,status,findings,error,isolation,decision,policy_sha256,reasons,scanned_by)
 VALUES($1,$2,$3,$4,$5,0,'','pending','[]','','','unassessed','','[]',$6) ON CONFLICT(tenant,repository,path,feed) DO UPDATE SET artifact_digest=excluded.artifact_digest,snapshot_version=0,
 scanner='',status='pending',findings='[]',error='',isolation='',scanned_by=excluded.scanned_by,scanned_at=clock_timestamp()`, i.Tenant, repo, path, feed, digest, i.Actor); err != nil {
		return nil, Scan{}, err
	}
	scan, err := evaluateInTx(ctx, tx, i, repo, path, feed, now)
	return map[string]any{"repository": repo, "path": path, "artifact_digest": digest, "status": "pending"}, scan, err
}

// writableRepository lets only a writer of a repository act on it.
func writableRepository(ctx context.Context, i Identity, repo string) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		_, err := repositoryInTx(ctx, tx, i, repo, "write")
		return err
	}
}

// PendingScans returns the scanner agent's queue; scanner actors only.
func (s *Store) PendingScans(ctx context.Context, i Identity, repo string, limit int, now time.Time) (ScanQueue, error) {
	out := ScanQueue{Repository: repo, Items: []ScanItem{}}
	if limit < 1 || limit > 1000 {
		return out, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		policy, err := scannerPolicyInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if !slices.Contains(policy.ScannerActors, i.Actor) {
			return ErrDenied
		}
		if out.Snapshot, err = currentSnapshotInTx(ctx, tx, policy.Feed, now); err != nil {
			return err
		}
		out.ScanSecrets, out.AnalyzeReachability, out.AnalyzeCode, out.GenerateSBOMs = policy.DenySecrets, policy.AnalyzeReachability, policy.AnalyzeCode, policy.GenerateSBOMs
		if policy.AnalyzeCode {
			out.CodeLanguages = slices.Clone(policy.CodeLanguages)
			if len(out.CodeLanguages) == 0 {
				out.CodeLanguages = []string{"python"}
			}
		}
		// Requested scans come first. Completed scans made against an older
		// snapshot follow, so a new snapshot rescans what was assessed
		// without anyone asking; their decisions stand until the new result.
		for _, selection := range []string{`s.status='pending' AND $4::bigint>=0`, `s.status='complete' AND s.snapshot_version<$4`} {
			if len(out.Items) >= limit {
				break
			}
			rows, err := tx.Query(ctx, `SELECT s.path,s.artifact_digest,COALESCE((SELECT b.format FROM cratectl.artifact_sboms b WHERE (b.tenant,b.repository,b.path)=(s.tenant,s.repository,s.path) AND b.artifact_digest=s.artifact_digest ORDER BY b.format='cyclonedx' DESC LIMIT 1),'')
 FROM cratectl.artifact_scans s WHERE s.repository=$1 AND s.feed=$2 AND `+selection+` ORDER BY s.path LIMIT $3`, repo, policy.Feed, limit-len(out.Items), out.Snapshot.Version)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item ScanItem
				if err := rows.Scan(&item.Path, &item.ArtifactDigest, &item.SBOMFormat); err != nil {
					rows.Close()
					return err
				}
				out.Items = append(out.Items, item)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// ScanResult is what a scanner agent reports for one pending scan.
type ScanResult struct {
	Path            string    `json:"path"`
	ArtifactDigest  string    `json:"artifact_digest"`
	SnapshotVersion int64     `json:"snapshot_version"`
	Scanner         string    `json:"scanner"`
	Status          string    `json:"status"`
	Error           string    `json:"error"`
	Isolation       string    `json:"isolation"`
	Findings        []Finding `json:"findings"`
}

// RecordScanResult stores a scanner actor's result and evaluates it. The
// result must be for the artifact's current bytes and the feed's current
// snapshot; anything else is refused and the scan stays pending.
func (s *Store) RecordScanResult(ctx context.Context, i Identity, repo string, result ScanResult, now time.Time) (Scan, error) {
	var out Scan
	if result.Status != "complete" && result.Status != "failed" || len(result.Findings) > MaxScanFindings || !sha256Hex.MatchString(result.ArtifactDigest) {
		return out, ErrConflict
	}
	if result.Findings == nil {
		result.Findings = []Finding{}
	}
	for _, f := range result.Findings {
		if (f.Reachability != "" && f.Reachability != "called" && f.Reachability != "imported" && f.Reachability != "required") || len(f.ReachabilityTrace) > 512 ||
			(f.Severity != "" && codeRanks[f.Severity] == 0) || (f.Confidence != "" && codeRanks[f.Confidence] == 0) || (f.Kind != "" && f.Kind != "vulnerability" && f.Kind != "secret" && f.Kind != "code") {
			return out, ErrConflict
		}
	}
	encoded, err := json.Marshal(result.Findings)
	if err != nil {
		return out, err
	}
	var policy *VulnerabilityPolicy
	authorize := func(tx pgx.Tx) error {
		var err error
		policy, err = scannerPolicyInTx(ctx, tx, i, repo, "read")
		if err == nil && !slices.Contains(policy.ScannerActors, i.Actor) {
			err = ErrDenied
		}
		return err
	}
	_, err = s.mutateIntentChecked(ctx, i, "", "", "artifact.scanned", true, authorize, func(tx pgx.Tx) (any, int, error) {
		var digest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, result.Path).Scan(&digest); err != nil || digest != result.ArtifactDigest {
			return nil, 0, fmt.Errorf("%w: the artifact's bytes changed; scan them again", ErrConflict)
		}
		snapshot, err := currentSnapshotInTx(ctx, tx, policy.Feed, now)
		if err != nil || snapshot.Version != result.SnapshotVersion {
			return nil, 0, fmt.Errorf("%w: results must use the feed's current snapshot", ErrConflict)
		}
		tag, err := tx.Exec(ctx, `UPDATE cratectl.artifact_scans SET artifact_digest=$4,snapshot_version=$5,scanner=$6,status=$7,findings=$8,error=$9,isolation=$10,scanned_by=$11,scanned_at=clock_timestamp()
 WHERE repository=$1 AND path=$2 AND feed=$3`, repo, result.Path, policy.Feed, result.ArtifactDigest, result.SnapshotVersion, boundedText(result.Scanner, 128), result.Status, encoded,
			boundedText(result.Error, 1024), boundedText(result.Isolation, 512), i.Actor)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, fmt.Errorf("%w: no scan was requested for this artifact", ErrNotFound)
		}
		out, err = evaluateInTx(ctx, tx, i, repo, result.Path, policy.Feed, now)
		return answered{map[string]any{"repository": repo, "path": result.Path, "artifact_digest": result.ArtifactDigest, "feed": policy.Feed, "snapshot_version": result.SnapshotVersion,
			"status": result.Status, "findings": len(result.Findings), "decision": out.Decision, "policy_sha256": out.PolicySHA256, "scanner": result.Scanner, "isolation": boundedText(result.Isolation, 512), "error": boundedText(result.Error, 1024)}, out}, 201, err
	})
	return out, err
}

func scanInTx(ctx context.Context, tx pgx.Tx, repo, path, feed string) (Scan, error) {
	out := Scan{Repository: repo, Path: path, Feed: feed}
	var findings, reasons []byte
	err := tx.QueryRow(ctx, `SELECT artifact_digest,snapshot_version,scanner,status,findings,error,isolation,decision,policy_sha256,reasons,scanned_at,evaluated_at FROM cratectl.artifact_scans WHERE repository=$1 AND path=$2 AND feed=$3`, repo, path, feed).
		Scan(&out.ArtifactDigest, &out.SnapshotVersion, &out.Scanner, &out.Status, &findings, &out.Error, &out.Isolation, &out.Decision, &out.PolicySHA256, &reasons, &out.ScannedAt, &out.EvaluatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal(findings, &out.Findings) != nil || json.Unmarshal(reasons, &out.Reasons) != nil {
		return out, errors.New("invalid durable scan")
	}
	return out, nil
}

// VEXStatement is one normalized OpenVEX statement.
type VEXStatement struct {
	Vulnerability string   `json:"vulnerability"`
	Aliases       []string `json:"aliases,omitempty"`
	Products      []string `json:"products"`
	Status        string   `json:"status"`
	Justification string   `json:"justification,omitempty"`
}

func purlMatches(product, purl string) bool {
	if product == "" || purl == "" {
		return false
	}
	base := func(p string) string {
		if n := strings.IndexAny(p, "?#"); n >= 0 {
			return p[:n]
		}
		return p
	}
	return base(product) == base(purl) || !strings.Contains(base(product), "@") && strings.HasPrefix(base(purl), base(product)+"@")
}

// evaluateInTx applies the repository's policy to a stored scan and binds
// the decision to the artifact digest. Manual decisions are never replaced.
func evaluateInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, path, feed string, now time.Time) (Scan, error) {
	scan, err := scanInTx(ctx, tx, repo, path, feed)
	if err != nil {
		return scan, err
	}
	r, err := repositoryRecordInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return scan, err
	}
	evaluated, err := evaluateScanInTx(ctx, tx, i.Tenant, r, scan, path, feed, now)
	if err != nil {
		return evaluated, err
	}
	policy := r.Settings.VulnerabilityPolicy
	if evaluated.Decision == "denied" && scan.Decision != "denied" && policy != nil && policy.Feed == feed {
		err = quarantinedInTx(ctx, tx, i, evaluated)
	}
	return evaluated, err
}

// quarantinedInTx journals that an evaluation newly denied content under
// its repository's policy, and tells the tenant's notification endpoints
// that receive artifact.quarantined in the same transaction (ADR 0174).
// The reasons name findings, never secret values: the scan agent redacts
// them before reporting.
func quarantinedInTx(ctx context.Context, tx pgx.Tx, i Identity, scan Scan) error {
	reasons := scan.Reasons
	if len(reasons) > 16 {
		reasons = reasons[:16]
	}
	kinds := []string{}
	for _, f := range scan.Findings {
		kind := f.Kind
		if kind == "" {
			kind = "vulnerability"
		}
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	// The repository's owners and owner teams let a receiver route the
	// notification to them (REPO.OWNERSHIP).
	owners, teams := []string{}, []string{}
	for _, q := range []struct {
		sql string
		out *[]string
	}{{`SELECT actor FROM cratectl.repository_owners WHERE repository=$1 ORDER BY actor LIMIT $2`, &owners},
		{`SELECT team_key FROM cratectl.repository_owner_teams WHERE repository=$1 ORDER BY team_key LIMIT $2`, &teams}} {
		rows, err := tx.Query(ctx, q.sql, scan.Repository, MaxOwners)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			*q.out = append(*q.out, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	event := map[string]any{"repository": scan.Repository, "path": scan.Path, "artifact_digest": scan.ArtifactDigest, "feed": scan.Feed,
		"decision": scan.Decision, "reasons": reasons, "finding_kinds": kinds, "findings": len(scan.Findings), "owners": owners, "owner_teams": teams}
	return appendEventIntent(ctx, tx, i, "artifact.quarantined", event, false)
}

// evaluateScanInTx applies repository r's policy to one scan; the caller
// has authorized reading r.
func evaluateScanInTx(ctx context.Context, tx pgx.Tx, tenant string, r Repository, scan Scan, path, feed string, now time.Time) (Scan, error) {
	repo := r.Name
	policy := r.Settings.VulnerabilityPolicy
	reasons := []string{}
	decision := "allowed"
	policyRaw, _ := json.Marshal(policy)
	policySHA := crypt.Digest(policyRaw)
	var current string
	if err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&current); err != nil {
		return scan, err
	}
	switch {
	case policy == nil || policy.Feed != feed:
		decision = "unassessed"
		reasons = append(reasons, "no vulnerability policy applies to this feed")
	case current != scan.ArtifactDigest:
		decision = "unassessed"
		reasons = append(reasons, "the artifact's bytes changed since the scan")
	case scan.Status == "pending":
		decision = "unassessed"
		reasons = append(reasons, "a scan is pending")
	case scan.Status != "complete":
		decision = "unassessed"
		reasons = append(reasons, "the scan did not complete: "+scan.Error)
	}
	if decision == "allowed" {
		snapshot, err := currentSnapshotInTx(ctx, tx, feed, now)
		switch {
		case errors.Is(err, ErrNotFound):
			decision = "unassessed"
			reasons = append(reasons, "no intelligence snapshot is imported")
		case err != nil:
			return scan, err
		case snapshot.Version != scan.SnapshotVersion:
			decision = "unassessed"
			reasons = append(reasons, fmt.Sprintf("scanned against snapshot %d; snapshot %d is current, rescan", scan.SnapshotVersion, snapshot.Version))
		case snapshot.Stale:
			decision = "unassessed"
			reasons = append(reasons, fmt.Sprintf("intelligence snapshot %d is %d seconds old, beyond the feed's limit", snapshot.Version, snapshot.AgeSeconds))
		}
	}
	if decision == "allowed" {
		var vexRaw []byte
		statements := []VEXStatement{}
		err := tx.QueryRow(ctx, `SELECT statements FROM cratectl.artifact_vex WHERE repository=$1 AND path=$2 AND artifact_digest=$3`, repo, path, current).Scan(&vexRaw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return scan, err
		}
		if len(vexRaw) > 0 && json.Unmarshal(vexRaw, &statements) != nil {
			return scan, errors.New("invalid durable VEX statements")
		}
		type waiver struct{ id, vulnerability, prefix string }
		waivers := []waiver{}
		rows, err := tx.Query(ctx, `SELECT id,vulnerability,purl_prefix FROM cratectl.vulnerability_waivers WHERE repository=$1 AND expires_at>$2 ORDER BY id LIMIT $3`, repo, now, MaxWaivers)
		if err != nil {
			return scan, err
		}
		for rows.Next() {
			var w waiver
			if err := rows.Scan(&w.id, &w.vulnerability, &w.prefix); err != nil {
				rows.Close()
				return scan, err
			}
			waivers = append(waivers, w)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return scan, err
		}
		for _, f := range scan.Findings {
			names := f.names()
			if n := slices.IndexFunc(statements, func(v VEXStatement) bool {
				return (v.Status == "not_affected" || v.Status == "fixed") && (slices.Contains(names, v.Vulnerability) || slices.ContainsFunc(v.Aliases, func(a string) bool { return slices.Contains(names, a) })) &&
					(len(v.Products) == 0 || slices.ContainsFunc(v.Products, func(p string) bool { return purlMatches(p, f.PURL) }))
			}); n >= 0 {
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s suppressed by VEX (%s)", f.ID, f.Package, f.Version, statements[n].Status))
				continue
			}
			if n := slices.IndexFunc(waivers, func(w waiver) bool {
				return slices.Contains(names, w.vulnerability) && strings.HasPrefix(f.PURL, w.prefix)
			}); n >= 0 {
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s waived by %s", f.ID, f.Package, f.Version, waivers[n].id))
				continue
			}
			if f.Kind == "code" {
				where := strings.TrimPrefix(f.ID, "CODE:") + " in " + f.Package
				if f.Version != "" {
					where += " at line " + f.Version
				}
				where += fmt.Sprintf(" (%s severity, %s confidence)", f.Severity, f.Confidence)
				if policy.DenyCodeSeverity != "" && codeRanks[f.Severity] >= codeRanks[policy.DenyCodeSeverity] && codeRanks[f.Confidence] >= codeRanks["medium"] {
					decision = "denied"
					reasons = append(reasons, "code analysis found "+where)
				} else {
					reasons = append(reasons, "code analysis found "+where+"; below the policy's code-analysis threshold")
				}
				continue
			}
			if f.Kind == "secret" {
				if policy.DenySecrets {
					decision = "denied"
					reasons = append(reasons, fmt.Sprintf("%s found a secret in %s at line %s", strings.TrimPrefix(f.ID, "SECRET:"), f.Package, f.Version))
				} else {
					reasons = append(reasons, fmt.Sprintf("%s found a secret in %s; secrets are not denied by this policy", strings.TrimPrefix(f.ID, "SECRET:"), f.Package))
				}
				continue
			}
			if f.malicious() && policy.DenyMalicious {
				decision = "denied"
				reasons = append(reasons, fmt.Sprintf("%s marks %s@%s as a malicious package", f.ID, f.Package, f.Version))
				continue
			}
			switch {
			case policy.DenyReachableOnly && f.unreachable() && (f.CVSS >= policy.MaxCVSS || (f.CVSS < 0 && policy.DenyUnscored)):
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s is not reachable: only its %s is linked (%s)", f.ID, f.Package, f.Version, map[string]string{"imported": "package", "required": "module"}[f.Reachability], f.ReachabilityTrace))
			case f.CVSS >= policy.MaxCVSS:
				decision = "denied"
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s scores %.1f, at or above %.1f", f.ID, f.Package, f.Version, f.CVSS, policy.MaxCVSS))
			case f.CVSS < 0 && policy.DenyUnscored:
				decision = "denied"
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s has no score and unscored findings are denied", f.ID, f.Package, f.Version))
			default:
				reasons = append(reasons, fmt.Sprintf("%s in %s@%s is below the threshold", f.ID, f.Package, f.Version))
			}
		}
		if len(policy.DeniedLicenses) > 0 {
			rows, err := tx.Query(ctx, `SELECT components FROM cratectl.artifact_sboms WHERE repository=$1 AND path=$2 AND artifact_digest=$3`, repo, path, current)
			if err != nil {
				return scan, err
			}
			lists := [][]byte{}
			for rows.Next() {
				var raw []byte
				if err := rows.Scan(&raw); err != nil {
					rows.Close()
					return scan, err
				}
				lists = append(lists, raw)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return scan, err
			}
			seen := map[string]bool{}
			for _, raw := range lists {
				var components []Component
				if json.Unmarshal(raw, &components) != nil {
					return scan, errors.New("invalid durable SBOM components")
				}
				for _, c := range components {
					for _, expression := range c.Licenses {
						tokens := strings.FieldsFunc(expression, func(r rune) bool { return r == ' ' || r == '(' || r == ')' })
						for _, denied := range policy.DeniedLicenses {
							key := c.Name + "@" + c.Version + "/" + denied
							if slices.Contains(tokens, denied) && !seen[key] {
								seen[key] = true
								decision = "denied"
								reasons = append(reasons, fmt.Sprintf("%s@%s is licensed %s, which the policy denies", c.Name, c.Version, expression))
							}
						}
					}
				}
			}
		}
	}
	if decision == "allowed" && policy.MinAgeSeconds > 0 {
		var stored time.Time
		var published *time.Time
		if err := tx.QueryRow(ctx, `SELECT created_at,published_at FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&stored, &published); err != nil {
			return scan, err
		}
		since, verb := stored, "stored"
		if policy.MaturityClock == "published" && published != nil && published.Before(stored) {
			since, verb = *published, "published upstream"
		}
		if age := now.Sub(since); age < time.Duration(policy.MinAgeSeconds)*time.Second {
			decision = "unassessed"
			reasons = append(reasons, fmt.Sprintf("%s %d seconds ago, within the %d%s", verb, int64(age.Seconds()), policy.MinAgeSeconds, maturityHoldSuffix))
		}
	}
	encodedReasons, _ := json.Marshal(reasons)
	if _, err := tx.Exec(ctx, `UPDATE cratectl.artifact_scans SET decision=$4,policy_sha256=$5,reasons=$6,evaluated_at=clock_timestamp() WHERE repository=$1 AND path=$2 AND feed=$3`, repo, path, feed, decision, policySHA, encodedReasons); err != nil {
		return scan, err
	}
	if policy != nil && policy.Feed == feed {
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.content_decisions(tenant,repository,digest,decision,evidence_kind) VALUES($1,$2,$3,$4,'scan')
 ON CONFLICT(tenant,repository,digest) DO UPDATE SET decision=excluded.decision,version=cratectl.content_decisions.version+1,updated_at=now() WHERE cratectl.content_decisions.evidence_kind='scan'`,
			tenant, repo, scan.ArtifactDigest, decision); err != nil {
			return scan, err
		}
	}
	return scanInTx(ctx, tx, repo, path, feed)
}

func evaluateRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string, now time.Time) (int, error) {
	rows, err := tx.Query(ctx, `SELECT path,feed FROM cratectl.artifact_scans WHERE repository=$1 ORDER BY path LIMIT $2`, repo, MaxEvaluationArtifacts)
	if err != nil {
		return 0, err
	}
	pairs := [][2]string{}
	for rows.Next() {
		var path, feed string
		if err := rows.Scan(&path, &feed); err != nil {
			rows.Close()
			return 0, err
		}
		pairs = append(pairs, [2]string{path, feed})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, pair := range pairs {
		if _, err := evaluateInTx(ctx, tx, i, repo, pair[0], pair[1], now); err != nil {
			return 0, err
		}
	}
	return len(pairs), nil
}

// EvaluateRepository re-applies policy, waivers, VEX and intelligence age to
// every stored scan in a repository without rescanning.
func (s *Store) EvaluateRepository(ctx context.Context, i Identity, repo string, now time.Time) (int, error) {
	if !i.CanWrite() {
		return 0, ErrDenied
	}
	count := 0
	_, err := s.mutateIntentChecked(ctx, i, "", "", "repository.scans.evaluated", true, writableRepository(ctx, i, repo), func(tx pgx.Tx) (any, int, error) {
		var err error
		count, err = evaluateRepositoryInTx(ctx, tx, i, repo, now)
		return map[string]any{"repository": repo, "evaluated": count}, 200, err
	})
	return count, err
}

// ArtifactScan reads an artifact's latest scan for a reader of the
// repository.
func (s *Store) ArtifactScan(ctx context.Context, i Identity, repo, path string) (Scan, error) {
	var out Scan
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Settings.VulnerabilityPolicy == nil {
			return ErrNotFound
		}
		out, err = scanInTx(ctx, tx, repo, path, r.Settings.VulnerabilityPolicy.Feed)
		return err
	})
	return out, err
}

// Waiver is a scoped, time-limited exception for one vulnerability.
type Waiver struct {
	ID            string    `json:"id"`
	Vulnerability string    `json:"vulnerability"`
	PURLPrefix    string    `json:"purl_prefix"`
	Reason        string    `json:"reason"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// MaxWaivers bounds a repository's waivers that have not expired.
const MaxWaivers = 1000

// SetWaiver creates or replaces a waiver and re-evaluates the repository;
// administrators only. A waiver expires within a year. Its ID is unique in the
// tenant.
func (s *Store) SetWaiver(ctx context.Context, i Identity, repo string, w Waiver, now time.Time) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if !Name.MatchString(w.ID) || w.Vulnerability == "" || !printable(w.Vulnerability, 256) || !printable(w.PURLPrefix, 1024) || !strings.HasPrefix(w.PURLPrefix, "pkg:") ||
		w.Reason == "" || !printable(w.Reason, 1024) || !w.ExpiresAt.After(now) || w.ExpiresAt.After(now.Add(366*24*time.Hour)) {
		return ErrConflict
	}
	_, err := s.Mutate(ctx, i, "", "", "vulnerability.waiver.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryRecordInTx(ctx, tx, i, repo, "read"); err != nil {
			return nil, 0, err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.vulnerability_waivers(tenant,id,repository,vulnerability,purl_prefix,reason,expires_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT(tenant,id) DO UPDATE SET vulnerability=excluded.vulnerability,purl_prefix=excluded.purl_prefix,reason=excluded.reason,expires_at=excluded.expires_at,created_by=excluded.created_by,created_at=clock_timestamp(),expiry_applied=false WHERE vulnerability_waivers.repository=excluded.repository`,
			i.Tenant, w.ID, repo, w.Vulnerability, w.PURLPrefix, w.Reason, w.ExpiresAt, i.Actor)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, fmt.Errorf("%w: another repository has a waiver with this ID", ErrConflict)
		}
		// An evaluation reads this many. One more could be ignored without a word.
		var active int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.vulnerability_waivers WHERE repository=$1 AND expires_at>$2`, repo, now).Scan(&active); err != nil {
			return nil, 0, err
		}
		if active > MaxWaivers {
			return nil, 0, fmt.Errorf("%w: a repository can have %d waivers that have not expired", ErrConflict, MaxWaivers)
		}
		evaluated, err := evaluateRepositoryInTx(ctx, tx, i, repo, now)
		return answered{map[string]any{"repository": repo, "waiver": w, "evaluated": evaluated}, w}, 200, err
	})
	return err
}

// DeleteWaiver removes a waiver and re-evaluates; administrators only.
func (s *Store) DeleteWaiver(ctx context.Context, i Identity, repo, id string, now time.Time) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "vulnerability.waiver.deleted", func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `DELETE FROM cratectl.vulnerability_waivers WHERE repository=$1 AND id=$2`, repo, id)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() == 0 {
			return nil, 0, ErrNotFound
		}
		evaluated, err := evaluateRepositoryInTx(ctx, tx, i, repo, now)
		return answered{map[string]any{"repository": repo, "waiver": id, "deleted": true, "evaluated": evaluated}, map[string]any{"repository": repo, "deleted": id}}, 200, err
	})
	return err
}

// ParseOpenVEX normalizes an OpenVEX document's statements.
func ParseOpenVEX(raw []byte) ([]VEXStatement, error) {
	var doc struct {
		Context    string `json:"@context"`
		Statements []struct {
			Vulnerability json.RawMessage   `json:"vulnerability"`
			Products      []json.RawMessage `json:"products"`
			Status        string            `json:"status"`
			Justification string            `json:"justification"`
		} `json:"statements"`
	}
	if len(raw) > 4<<20 || json.Unmarshal(raw, &doc) != nil || !strings.HasPrefix(doc.Context, "https://openvex.dev/ns") || len(doc.Statements) == 0 || len(doc.Statements) > 10000 {
		return nil, ErrConflict
	}
	out := []VEXStatement{}
	for _, st := range doc.Statements {
		v := VEXStatement{Status: st.Status, Justification: boundedText(st.Justification, 256), Products: []string{}}
		if !slices.Contains([]string{"not_affected", "affected", "fixed", "under_investigation"}, st.Status) {
			return nil, ErrConflict
		}
		var name string
		var object struct {
			Name    string   `json:"name"`
			ID      string   `json:"@id"`
			Aliases []string `json:"aliases"`
		}
		switch {
		case json.Unmarshal(st.Vulnerability, &name) == nil:
			v.Vulnerability = name
		case json.Unmarshal(st.Vulnerability, &object) == nil:
			v.Vulnerability, v.Aliases = object.Name, object.Aliases
			if v.Vulnerability == "" {
				v.Vulnerability = object.ID
			}
		}
		if v.Vulnerability == "" || !printable(v.Vulnerability, 256) {
			return nil, ErrConflict
		}
		for _, p := range st.Products {
			var id string
			var product struct {
				ID string `json:"@id"`
			}
			if json.Unmarshal(p, &id) == nil {
				v.Products = append(v.Products, boundedText(id, 1024))
			} else if json.Unmarshal(p, &product) == nil && product.ID != "" {
				v.Products = append(v.Products, boundedText(product.ID, 1024))
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// AttachVEX records OpenVEX statements for an artifact's current bytes and
// re-evaluates the repository; administrators only.
func (s *Store) AttachVEX(ctx context.Context, i Identity, repo, path string, raw []byte, now time.Time) (int, error) {
	if i.Role != "admin" {
		return 0, ErrDenied
	}
	statements, err := ParseOpenVEX(raw)
	if err != nil {
		return 0, err
	}
	encoded, _ := json.Marshal(statements)
	_, err = s.Mutate(ctx, i, "", "", "artifact.vex.attached", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryRecordInTx(ctx, tx, i, repo, "read"); err != nil {
			return nil, 0, err
		}
		var digest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&digest); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, 0, ErrNotFound
			}
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_vex(tenant,repository,path,artifact_digest,document,statements,recorded_by) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(tenant,repository,path) DO UPDATE SET artifact_digest=excluded.artifact_digest,document=excluded.document,statements=excluded.statements,recorded_by=excluded.recorded_by,recorded_at=clock_timestamp()`,
			i.Tenant, repo, path, digest, raw, encoded, i.Actor); err != nil {
			return nil, 0, err
		}
		evaluated, err := evaluateRepositoryInTx(ctx, tx, i, repo, now)
		return answered{map[string]any{"repository": repo, "path": path, "artifact_digest": digest, "document_sha256": crypt.Digest(raw), "statements": len(statements), "evaluated": evaluated},
			map[string]any{"repository": repo, "path": path, "statements": len(statements)}}, 200, err
	})
	return len(statements), err
}

// ImpactedArtifact is one assessed artifact carrying a vulnerability, with
// the evidence of whether it is exploitable there (ADR 0192).
type ImpactedArtifact struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	Decision   string `json:"decision"`
	// Exploitability summarizes the evidence, most authoritative first: a
	// VEX statement's status ("not_affected", "affected", "fixed" or
	// "under_investigation"), "waived" by an active waiver, the scan's
	// reachability ("called", "imported" or "required"), or "unanalyzed".
	Exploitability    string     `json:"exploitability"`
	Reachability      string     `json:"reachability,omitempty"`
	ReachabilityTrace string     `json:"reachability_trace,omitempty"`
	VEX               *ImpactVEX `json:"vex,omitempty"`
	Waiver            string     `json:"waiver,omitempty"`
	names             []string
	purl              string
}

// ImpactVEX is the VEX statement that covers an impacted artifact.
type ImpactVEX struct {
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

// VulnerabilityImpact answers which artifacts the caller can read were found
// to carry a vulnerability (by ID or alias) in their latest scans, which
// recorded builds consumed those bytes, directly or transitively, and which
// releases carry the impacted bytes and where they are deployed.
type VulnerabilityImpact struct {
	Vulnerability string             `json:"vulnerability"`
	Artifacts     []ImpactedArtifact `json:"artifacts"`
	Builds        []GraphNode        `json:"builds"`
	Releases      []ImpactedRelease  `json:"releases"`
	Truncated     bool               `json:"truncated"`
}

// ImpactedRelease is a release whose manifest carries impacted bytes: an
// impacted artifact or the output of an impacted build. Stages are where
// this version is current, that is, where it is deployed.
type ImpactedRelease struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Digests []string `json:"digests"`
	Stages  []string `json:"stages"`
}

// exploitabilityInTx records each impacted artifact's VEX statement and
// active waiver for the vulnerability, and summarizes its exploitability.
func exploitabilityInTx(ctx context.Context, tx pgx.Tx, artifacts []ImpactedArtifact) error {
	type waiver struct{ id, vulnerability, prefix string }
	waivers := map[string][]waiver{}
	now := time.Now()
	for n := range artifacts {
		a := &artifacts[n]
		var raw []byte
		statements := []VEXStatement{}
		err := tx.QueryRow(ctx, `SELECT statements FROM cratectl.artifact_vex WHERE repository=$1 AND path=$2 AND artifact_digest=$3`, a.Repository, a.Path, a.Digest).Scan(&raw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if len(raw) > 0 && json.Unmarshal(raw, &statements) != nil {
			return errors.New("invalid durable VEX statements")
		}
		for _, v := range statements {
			if (slices.Contains(a.names, v.Vulnerability) || slices.ContainsFunc(v.Aliases, func(x string) bool { return slices.Contains(a.names, x) })) &&
				(len(v.Products) == 0 || slices.ContainsFunc(v.Products, func(p string) bool { return purlMatches(p, a.purl) })) {
				a.VEX = &ImpactVEX{Status: v.Status, Justification: v.Justification}
				break
			}
		}
		if _, seen := waivers[a.Repository]; !seen {
			rows, err := tx.Query(ctx, `SELECT id,vulnerability,purl_prefix FROM cratectl.vulnerability_waivers WHERE repository=$1 AND expires_at>$2 ORDER BY id LIMIT $3`, a.Repository, now, MaxWaivers)
			if err != nil {
				return err
			}
			list := []waiver{}
			for rows.Next() {
				var w waiver
				if err := rows.Scan(&w.id, &w.vulnerability, &w.prefix); err != nil {
					rows.Close()
					return err
				}
				list = append(list, w)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			waivers[a.Repository] = list
		}
		for _, w := range waivers[a.Repository] {
			if slices.Contains(a.names, w.vulnerability) && strings.HasPrefix(a.purl, w.prefix) {
				a.Waiver = w.id
				break
			}
		}
		switch {
		case a.VEX != nil:
			a.Exploitability = a.VEX.Status
		case a.Waiver != "":
			a.Exploitability = "waived"
		case a.Reachability != "":
			a.Exploitability = a.Reachability
		default:
			a.Exploitability = "unanalyzed"
		}
	}
	return nil
}

// ImpactOf runs the reverse-impact query for one vulnerability.
func (s *Store) ImpactOf(ctx context.Context, i Identity, vulnerability string, depth int) (VulnerabilityImpact, error) {
	out := VulnerabilityImpact{Vulnerability: vulnerability, Artifacts: []ImpactedArtifact{}, Builds: []GraphNode{}, Releases: []ImpactedRelease{}}
	if vulnerability == "" || !printable(vulnerability, 256) || depth < 1 || depth > MaxGraphDepth {
		return out, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.repository,s.path,s.artifact_digest,s.decision,COALESCE(f->>'package',''),COALESCE(f->>'version',''),
 COALESCE(f->>'reachability',''),COALESCE(f->>'reachability_trace',''),COALESCE(f->>'purl',''),COALESCE(f->>'id',''),COALESCE(f->'aliases','[]'::jsonb)
 FROM cratectl.artifact_scans s JOIN cratectl.repositories r ON (r.tenant,r.name)=(s.tenant,s.repository) CROSS JOIN LATERAL jsonb_array_elements(s.findings) f
 WHERE (`+searchAccess+`) AND s.status='complete' AND (f->>'id'=$3 OR COALESCE(f->'aliases','[]'::jsonb) ? $3)
 ORDER BY s.repository COLLATE "C",s.path COLLATE "C" LIMIT $4`, i.Role == "admin", i.Actor, vulnerability, MaxGraphNodes+1)
		if err != nil {
			return err
		}
		found := []ImpactedArtifact{}
		for rows.Next() {
			var a ImpactedArtifact
			var id string
			var aliases []string
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Decision, &a.Package, &a.Version, &a.Reachability, &a.ReachabilityTrace, &a.purl, &id, &aliases); err != nil {
				rows.Close()
				return err
			}
			a.names = append([]string{id}, aliases...)
			found = append(found, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(found) > MaxGraphNodes {
			found, out.Truncated = found[:MaxGraphNodes], true
		}
		out.Artifacts = append(out.Artifacts, found...)
		return exploitabilityInTx(ctx, tx, out.Artifacts)
	})
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, a := range out.Artifacts {
		if seen[a.Digest] {
			continue
		}
		seen[a.Digest] = true
		graph, err := s.DependencyGraph(ctx, i, a.Digest, depth)
		if err != nil {
			return out, err
		}
		for _, node := range graph.Impacted {
			key := node.Name + "\x00" + node.Number
			if !seen["build\x00"+key] {
				seen["build\x00"+key] = true
				out.Builds = append(out.Builds, node)
			}
		}
		out.Truncated = out.Truncated || graph.Truncated
	}
	err = s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		releases, truncated, err := impactedReleasesInTx(ctx, tx, i, out.Artifacts, out.Builds)
		out.Releases, out.Truncated = releases, out.Truncated || truncated
		return err
	})
	return out, err
}

// impactedReleasesInTx finds the releases the caller can see whose manifests
// carry an impacted artifact's bytes or an impacted build's output, with the
// stages where each is current, at most MaxGraphNodes releases.
func impactedReleasesInTx(ctx context.Context, tx pgx.Tx, i Identity, artifacts []ImpactedArtifact, builds []GraphNode) ([]ImpactedRelease, bool, error) {
	impacted := map[string]bool{}
	for _, a := range artifacts {
		impacted[a.Digest] = true
	}
	for _, b := range builds {
		rows, err := tx.Query(ctx, `SELECT digest FROM cratectl.build_artifacts WHERE name=$1 AND number=$2 AND role='output' LIMIT $3`, b.Name, b.Number, MaxBuildArtifacts)
		if err != nil {
			return nil, false, err
		}
		digests, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, false, err
		}
		for _, digest := range digests {
			impacted[digest] = true
		}
	}
	releases := []ImpactedRelease{}
	if len(impacted) == 0 {
		return releases, false, nil
	}
	digests := slices.Sorted(maps.Keys(impacted))
	rows, err := tx.Query(ctx, `SELECT r.name,r.version,array_agg(DISTINCT m->>'digest' ORDER BY m->>'digest')
 FROM cratectl.releases r CROSS JOIN LATERAL jsonb_array_elements(r.manifest) m
 WHERE m->>'digest'=ANY($1) GROUP BY r.name,r.version ORDER BY r.name COLLATE "C",r.version COLLATE "C" LIMIT $2`, digests, MaxGraphNodes+1)
	if err != nil {
		return nil, false, err
	}
	var found []ImpactedRelease
	for rows.Next() {
		var r ImpactedRelease
		if err := rows.Scan(&r.Name, &r.Version, &r.Digests); err != nil {
			rows.Close()
			return nil, false, err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(found) > MaxGraphNodes
	if truncated {
		found = found[:MaxGraphNodes]
	}
	for _, r := range found {
		release, err := releaseInTx(ctx, tx, r.Name, r.Version)
		if err != nil {
			return nil, false, err
		}
		// A release is shown only to a caller who can read its manifest.
		if err := releaseVisibleInTx(ctx, tx, i, release); errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return nil, false, err
		}
		rows, err := tx.Query(ctx, `SELECT stage FROM cratectl.release_stage_current WHERE name=$1 AND version=$2 ORDER BY stage COLLATE "C"`, r.Name, r.Version)
		if err != nil {
			return nil, false, err
		}
		if r.Stages, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, false, err
		}
		if r.Stages == nil {
			r.Stages = []string{}
		}
		releases = append(releases, r)
	}
	return releases, truncated, nil
}

// ScannerContent returns an artifact's current stored bytes reference to
// one of the repository's scanner actors, when the policy scans for
// secrets, analyzes reachability or code, or generates SBOMs, whatever
// review or decisions withhold from readers; deleted content stays hidden.
func (s *Store) ScannerContent(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		policy, err := scannerPolicyInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if !slices.Contains(policy.ScannerActors, i.Actor) || !(policy.DenySecrets || policy.AnalyzeReachability || policy.AnalyzeCode || policy.GenerateSBOMs) {
			return ErrDenied
		}
		if err := notDeletedInTx(ctx, tx, repo, path); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT digest,size FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&a.Digest, &a.Size)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	a.Repository, a.Path = repo, path
	return a, err
}
