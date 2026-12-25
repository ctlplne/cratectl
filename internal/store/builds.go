// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Build records name the exact outputs a build published and the exact
// dependencies it consumed, with its source revision and non-secret
// environment. They accept the common build-info JSON shape (name, number,
// started, vcs, agent, properties, modules with artifacts and dependencies);
// unknown fields are ignored.

const (
	MaxBuildModules   = 256
	MaxBuildArtifacts = 4096
	MaxGraphNodes     = 500
	// maxGraphCoordinates bounds the places of one digest that a graph names.
	maxGraphCoordinates = 64
	MaxGraphDepth       = 8
)

var (
	buildName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,127}$`)
	buildNumber = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	sha256Hex   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	// Property names that usually carry credentials are never recorded.
	secretProperty = regexp.MustCompile(`(?i)(secret|token|passw|pwd|credential|auth|cookie|session|private|api[_.-]?key|access[_.-]?key|signing)`)
)

// BuildInfo is the accepted build-info document.
type BuildInfo struct {
	Name    string            `json:"name"`
	Number  string            `json:"number"`
	Started string            `json:"started,omitempty"`
	VCS     []BuildVCS        `json:"vcs,omitempty"`
	Agent   *BuildAgent       `json:"agent,omitempty"`
	Props   map[string]string `json:"properties,omitempty"`
	Modules []BuildModule     `json:"modules"`
}

type BuildVCS struct {
	Revision string `json:"revision"`
	URL      string `json:"url,omitempty"`
	Branch   string `json:"branch,omitempty"`
}

type BuildAgent struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type BuildModule struct {
	ID           string            `json:"id"`
	Artifacts    []BuildArtifact   `json:"artifacts,omitempty"`
	Dependencies []BuildDependency `json:"dependencies,omitempty"`
}

type BuildArtifact struct {
	Name       string `json:"name"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	SHA256     string `json:"sha256"`
}

type BuildDependency struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// BuildEntry is one recorded output or dependency.
type BuildEntry struct {
	Role       string `json:"role"`
	Module     string `json:"module"`
	Identifier string `json:"identifier"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	Digest     string `json:"digest"`
}

// Build is a recorded build.
type Build struct {
	Name              string          `json:"name"`
	Number            string          `json:"number"`
	Started           *time.Time      `json:"started,omitempty"`
	Info              json.RawMessage `json:"info"`
	DroppedProperties int             `json:"dropped_properties"`
	RecordedBy        string          `json:"recorded_by"`
	// Workload is the CI or workload identity whose exchanged credential
	// recorded the build, when one did (ADR 0168).
	Workload *WorkloadAttribution `json:"workload,omitempty"`
	Entries  []BuildEntry         `json:"entries"`
}

func printable(s string, limit int) bool {
	return len(s) <= limit && strings.IndexFunc(s, unicode.IsControl) < 0
}

// sanitizeBuild validates the document and removes credentials: properties
// with secret-like names and user information in source URLs.
func sanitizeBuild(b *BuildInfo) (int, error) {
	if !buildName.MatchString(b.Name) || !buildNumber.MatchString(b.Number) || len(b.Modules) == 0 || len(b.Modules) > MaxBuildModules || len(b.VCS) > 16 || len(b.Props) > 256 {
		return 0, ErrConflict
	}
	for n := range b.VCS {
		v := &b.VCS[n]
		if !printable(v.Revision, 128) || !printable(v.Branch, 256) || !printable(v.URL, 2048) {
			return 0, ErrConflict
		}
		if v.URL != "" {
			u, err := url.Parse(v.URL)
			if err != nil {
				return 0, ErrConflict
			}
			u.User = nil
			v.URL = u.String()
		}
	}
	if b.Agent != nil && (!printable(b.Agent.Name, 128) || !printable(b.Agent.Version, 128)) {
		return 0, ErrConflict
	}
	dropped := 0
	for key, value := range b.Props {
		if !printable(key, 256) || !printable(value, 1024) {
			return 0, ErrConflict
		}
		if secretProperty.MatchString(key) {
			delete(b.Props, key)
			dropped++
		}
	}
	count := 0
	for _, m := range b.Modules {
		if !printable(m.ID, 512) || m.ID == "" {
			return 0, ErrConflict
		}
		count += len(m.Artifacts) + len(m.Dependencies)
		for _, a := range m.Artifacts {
			if !sha256Hex.MatchString(a.SHA256) || !printable(a.Name, 1024) || a.Repository != "" && !Name.MatchString(a.Repository) || !printable(a.Path, 2048) {
				return 0, ErrConflict
			}
		}
		for _, d := range m.Dependencies {
			if !sha256Hex.MatchString(d.SHA256) || !printable(d.ID, 1024) {
				return 0, ErrConflict
			}
		}
	}
	if count > MaxBuildArtifacts {
		return 0, ErrConflict
	}
	return dropped, nil
}

// findReadableInTx locates a readable artifact with the digest: at the named
// coordinate when one is given, otherwise the first by repository and path.
func findReadableInTx(ctx context.Context, tx pgx.Tx, i Identity, digest, repo, path string) (string, string, error) {
	rows, err := tx.Query(ctx, `SELECT a.repository,a.path FROM cratectl.artifacts a JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
 WHERE a.digest=$3 AND ($4='' OR a.repository=$4) AND ($5='' OR a.path=$5) AND (`+searchAccess+`) ORDER BY a.repository COLLATE "C",a.path COLLATE "C" LIMIT 64`, i.Role == "admin", i.Actor, digest, repo, path)
	if err != nil {
		return "", "", err
	}
	candidates := [][2]string{}
	for rows.Next() {
		var r, p string
		if err := rows.Scan(&r, &p); err != nil {
			rows.Close()
			return "", "", err
		}
		candidates = append(candidates, [2]string{r, p})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	for _, c := range candidates {
		r, err := repositoryInTx(ctx, tx, i, c[0], "read")
		if err != nil {
			continue
		}
		if _, err := readArtifact(ctx, tx, c[0], c[1], r.RequireReview, repositoryReadBudget(r)); err == nil {
			return c[0], c[1], nil
		}
	}
	return "", "", ErrNotFound
}

// MaxNamedArtifacts bounds how many files ArtifactsNamed returns.
const MaxNamedArtifacts = 256

// ArtifactsNamed lists the files of generic and Maven repositories that the
// caller can read and whose last path element is one of the names. JFrog's client
// describes a file that a build downloaded by its name and SHA-1 only.
func (s *Store) ArtifactsNamed(ctx context.Context, i Identity, names []string) ([]Artifact, error) {
	found := []Artifact{}
	if len(names) == 0 {
		return found, nil
	}
	if len(names) > MaxBuildArtifacts {
		return nil, ErrConflict
	}
	return found, s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.repository,a.path,a.digest,a.size,a.metadata FROM cratectl.artifacts a JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
 WHERE r.format IN ('generic','maven') AND split_part(a.path,'/',-1)=ANY($3) AND (`+searchAccess+`) ORDER BY a.repository COLLATE "C",a.path COLLATE "C" LIMIT $4`, i.Role == "admin", i.Actor, names, MaxNamedArtifacts+1)
		if err != nil {
			return err
		}
		candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Artifact, error) {
			var a Artifact
			return a, row.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.Metadata)
		})
		if err != nil {
			return err
		}
		if len(candidates) > MaxNamedArtifacts {
			return ErrMetadataLimit
		}
		for _, a := range candidates {
			r, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
			if err != nil {
				continue
			}
			if _, err := readArtifact(ctx, tx, a.Repository, a.Path, r.RequireReview, repositoryReadBudget(r)); err == nil {
				found = append(found, a)
			}
		}
		return nil
	})
}

// RecordBuild stores a build. Every output must already be stored and
// readable by the caller; dependencies are recorded by digest and resolved
// when they are stored. A build number is never redefined.
func (s *Store) RecordBuild(ctx context.Context, i Identity, b BuildInfo) (Build, error) {
	out := Build{Name: b.Name, Number: b.Number, RecordedBy: i.Actor, Entries: []BuildEntry{}}
	if !i.CanWrite() {
		return out, ErrDenied
	}
	dropped, err := sanitizeBuild(&b)
	if err != nil {
		return out, err
	}
	out.DroppedProperties = dropped
	if b.Started != "" {
		started, err := time.Parse(time.RFC3339Nano, b.Started)
		if err != nil {
			if started, err = time.Parse("2006-01-02T15:04:05.000-0700", b.Started); err != nil {
				return out, ErrConflict
			}
		}
		out.Started = &started
	}
	info, err := json.Marshal(map[string]any{"vcs": b.VCS, "agent": b.Agent, "properties": b.Props})
	if err != nil {
		return out, err
	}
	out.Info = info
	_, err = s.Mutate(ctx, i, "", "", "build.recorded", func(tx pgx.Tx) (any, int, error) {
		for _, m := range b.Modules {
			for _, a := range m.Artifacts {
				repo, path, err := findReadableInTx(ctx, tx, i, a.SHA256, a.Repository, a.Path)
				if err != nil {
					return nil, 0, fmt.Errorf("%w: output %s (%s) is not stored where you can read it; publish outputs before recording the build", ErrConflict, a.Name, a.SHA256)
				}
				out.Entries = append(out.Entries, BuildEntry{Role: "output", Module: m.ID, Identifier: a.Name, Repository: repo, Path: path, Digest: a.SHA256})
			}
			for _, d := range m.Dependencies {
				repo, path, err := findReadableInTx(ctx, tx, i, d.SHA256, "", "")
				if err != nil && !errors.Is(err, ErrNotFound) {
					return nil, 0, err
				}
				out.Entries = append(out.Entries, BuildEntry{Role: "dependency", Module: m.ID, Identifier: d.ID, Repository: repo, Path: path, Digest: d.SHA256})
			}
		}
		if out.Workload, err = workloadAttributionInTx(ctx, tx, i); err != nil {
			return nil, 0, err
		}
		var workload []byte
		if out.Workload != nil {
			if workload, err = json.Marshal(out.Workload); err != nil {
				return nil, 0, err
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.builds(tenant,name,number,started,info,dropped_properties,recorded_by,workload) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, i.Tenant, b.Name, b.Number, out.Started, info, dropped, i.Actor, workload)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() == 0 {
			return nil, 0, fmt.Errorf("%w: build %s %s is already recorded", ErrConflict, b.Name, b.Number)
		}
		for n, e := range out.Entries {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.build_artifacts(tenant,name,number,role,ordinal,module,identifier,repository,path,digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, i.Tenant, b.Name, b.Number, e.Role, n, e.Module, e.Identifier, e.Repository, e.Path, e.Digest); err != nil {
				return nil, 0, err
			}
		}
		return out, 201, nil
	})
	return out, err
}

func buildInTx(ctx context.Context, tx pgx.Tx, i Identity, name, number string) (Build, error) {
	out := Build{Name: name, Number: number, Entries: []BuildEntry{}}
	var workload []byte
	err := tx.QueryRow(ctx, `SELECT started,info,dropped_properties,recorded_by,workload FROM cratectl.builds WHERE name=$1 AND number=$2`, name, number).Scan(&out.Started, &out.Info, &out.DroppedProperties, &out.RecordedBy, &workload)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if workload != nil {
		out.Workload = &WorkloadAttribution{}
		if json.Unmarshal(workload, out.Workload) != nil {
			return out, errors.New("invalid durable build workload")
		}
	}
	rows, err := tx.Query(ctx, `SELECT role,module,identifier,repository,path,digest FROM cratectl.build_artifacts WHERE name=$1 AND number=$2 ORDER BY role DESC,ordinal LIMIT $3`, name, number, MaxBuildArtifacts)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var e BuildEntry
		if err := rows.Scan(&e.Role, &e.Module, &e.Identifier, &e.Repository, &e.Path, &e.Digest); err != nil {
			return out, err
		}
		out.Entries = append(out.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	// A build is visible to callers who can read every output repository;
	// dependency coordinates in repositories they cannot read are withheld.
	for n, e := range out.Entries {
		if e.Repository == "" {
			continue
		}
		if _, err := repositoryRecordInTx(ctx, tx, i, e.Repository, "read"); err != nil {
			if e.Role == "output" {
				return Build{}, ErrNotFound
			}
			out.Entries[n].Repository, out.Entries[n].Path = "", ""
		}
	}
	return out, nil
}

// BuildByNumber reads one build.
func (s *Store) BuildByNumber(ctx context.Context, i Identity, name, number string) (Build, error) {
	var out Build
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		out, err = buildInTx(ctx, tx, i, name, number)
		return err
	})
	return out, err
}

// GraphNode is one build in a dependency graph answer.
type GraphNode struct {
	Name   string `json:"name"`
	Number string `json:"number"`
	Depth  int    `json:"depth"`
	Via    string `json:"via"`
}

// Graph answers, for one digest, where it is stored, which builds produced
// it and which builds are impacted: those that consumed it and, transitively,
// those that consumed their outputs, up to a bounded depth and node count.
type Graph struct {
	Digest     string      `json:"digest"`
	StoredAt   []string    `json:"stored_at"`
	ProducedBy []GraphNode `json:"produced_by"`
	Impacted   []GraphNode `json:"impacted"`
	Truncated  bool        `json:"truncated"`
}

// DependencyGraph walks the recorded builds visible to the caller.
func (s *Store) DependencyGraph(ctx context.Context, i Identity, digest string, depth int) (Graph, error) {
	out := Graph{Digest: digest, StoredAt: []string{}, ProducedBy: []GraphNode{}, Impacted: []GraphNode{}}
	if !sha256Hex.MatchString(digest) || depth < 1 || depth > MaxGraphDepth {
		return out, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.repository,a.path FROM cratectl.artifacts a JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
 WHERE a.digest=$3 AND (`+searchAccess+`) ORDER BY a.repository COLLATE "C",a.path COLLATE "C" LIMIT $4`, i.Role == "admin", i.Actor, digest, maxGraphCoordinates+1)
		if err != nil {
			return err
		}
		stored := [][2]string{}
		for rows.Next() {
			var r, p string
			if err := rows.Scan(&r, &p); err != nil {
				rows.Close()
				return err
			}
			stored = append(stored, [2]string{r, p})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(stored) > maxGraphCoordinates {
			stored, out.Truncated = stored[:maxGraphCoordinates], true
		}
		for _, c := range stored {
			out.StoredAt = append(out.StoredAt, c[0]+"/"+c[1])
		}
		visible := map[string]*Build{}
		build := func(name, number string) *Build {
			key := name + "\x00" + number
			if b, ok := visible[key]; ok {
				return b
			}
			b, err := buildInTx(ctx, tx, i, name, number)
			if err != nil {
				visible[key] = nil
				return nil
			}
			visible[key] = &b
			return &b
		}
		builds := func(d, role string) ([][2]string, error) {
			rows, err := tx.Query(ctx, `SELECT DISTINCT name,number FROM cratectl.build_artifacts WHERE digest=$1 AND role=$2 ORDER BY 1,2 LIMIT $3`, d, role, MaxGraphNodes+1)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			found := [][2]string{}
			for rows.Next() {
				var n, num string
				if err := rows.Scan(&n, &num); err != nil {
					return nil, err
				}
				found = append(found, [2]string{n, num})
			}
			return found, rows.Err()
		}
		producers, err := builds(digest, "output")
		if err != nil {
			return err
		}
		if len(producers) > MaxGraphNodes {
			producers, out.Truncated = producers[:MaxGraphNodes], true
		}
		for _, p := range producers {
			if build(p[0], p[1]) != nil {
				out.ProducedBy = append(out.ProducedBy, GraphNode{Name: p[0], Number: p[1], Via: digest})
			}
		}
		seen := map[string]bool{}
		frontier := []string{digest}
		seenDigest := map[string]bool{digest: true}
		for level := 1; level <= depth && len(frontier) > 0; level++ {
			next := []string{}
			for _, d := range frontier {
				consumers, err := builds(d, "dependency")
				if err != nil {
					return err
				}
				// The caller may not see some of these builds, and could see
				// others that the bound cuts off.
				out.Truncated = out.Truncated || len(consumers) > MaxGraphNodes
				for _, c := range consumers {
					key := c[0] + "\x00" + c[1]
					if seen[key] {
						continue
					}
					b := build(c[0], c[1])
					if b == nil {
						continue
					}
					if len(out.Impacted) >= MaxGraphNodes {
						out.Truncated = true
						return nil
					}
					seen[key] = true
					out.Impacted = append(out.Impacted, GraphNode{Name: c[0], Number: c[1], Depth: level, Via: d})
					for _, e := range b.Entries {
						if e.Role == "output" && !seenDigest[e.Digest] {
							seenDigest[e.Digest] = true
							next = append(next, e.Digest)
						}
					}
				}
			}
			sort.Strings(next)
			frontier = next
		}
		return nil
	})
	return out, err
}
