// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// SBOMs in SPDX 2.x JSON or CycloneDX 1.x JSON attach to one artifact's
// exact bytes. cratectl keeps the original document and a normalized
// component list that scanning and policy evaluate.

const (
	MaxSBOMBytes      = 16 << 20
	MaxSBOMComponents = 20000
)

// ErrSBOM reports a document that is not a supported, bounded SBOM.
var ErrSBOM = errors.New("not a supported SPDX 2.x or CycloneDX 1.x JSON SBOM within limits")

// Component is one normalized SBOM component.
type Component struct {
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	PURL     string   `json:"purl,omitempty"`
	Licenses []string `json:"licenses,omitempty"`
}

// SBOM is a stored SBOM's normalized view.
type SBOM struct {
	Repository     string      `json:"repository"`
	Path           string      `json:"path"`
	ArtifactDigest string      `json:"artifact_digest"`
	Format         string      `json:"format"`
	SpecVersion    string      `json:"spec_version"`
	DocumentSHA256 string      `json:"document_sha256"`
	Components     []Component `json:"components"`
	RecordedBy     string      `json:"recorded_by"`
}

func boundedText(s string, limit int) string {
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

// ParseSBOM detects and normalizes an SPDX 2.x or CycloneDX 1.x JSON
// document.
func ParseSBOM(raw []byte) (format, spec string, components []Component, err error) {
	if len(raw) == 0 || len(raw) > MaxSBOMBytes || !json.Valid(raw) {
		return "", "", nil, ErrSBOM
	}
	var probe struct {
		SPDXVersion string `json:"spdxVersion"`
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return "", "", nil, ErrSBOM
	}
	switch {
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-2."):
		components, err = parseSPDX(raw)
		format, spec = "spdx", probe.SPDXVersion
	case probe.BOMFormat == "CycloneDX" && strings.HasPrefix(probe.SpecVersion, "1."):
		components, err = parseCycloneDX(raw)
		format, spec = "cyclonedx", probe.SpecVersion
	default:
		return "", "", nil, ErrSBOM
	}
	if err != nil {
		return "", "", nil, err
	}
	sort.Slice(components, func(a, b int) bool {
		if components[a].PURL != components[b].PURL {
			return components[a].PURL < components[b].PURL
		}
		return components[a].Name+"@"+components[a].Version < components[b].Name+"@"+components[b].Version
	})
	return format, boundedText(spec, 32), components, nil
}

func parseSPDX(raw []byte) ([]Component, error) {
	var doc struct {
		Packages []struct {
			SPDXID           string `json:"SPDXID"`
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			ExternalRefs     []struct {
				Category string `json:"referenceCategory"`
				Type     string `json:"referenceType"`
				Locator  string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Packages) > MaxSBOMComponents {
		return nil, ErrSBOM
	}
	out := []Component{}
	for _, p := range doc.Packages {
		c := Component{Name: boundedText(p.Name, 512), Version: boundedText(p.VersionInfo, 256)}
		for _, ref := range p.ExternalRefs {
			if ref.Type == "purl" && strings.HasPrefix(ref.Locator, "pkg:") {
				c.PURL = boundedText(ref.Locator, 1024)
				break
			}
		}
		for _, license := range []string{p.LicenseConcluded, p.LicenseDeclared} {
			if license != "" && license != "NOASSERTION" && license != "NONE" {
				c.Licenses = append(c.Licenses, boundedText(license, 256))
				break
			}
		}
		// The document's own root package describes the scanned source and
		// carries no package URL; it is not a component.
		if c.Name == "" || c.PURL == "" && p.SPDXID == "SPDXRef-DOCUMENT" {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

type cycloneDXComponent struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Licenses []struct {
		License *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
		Expression string `json:"expression"`
	} `json:"licenses"`
	Components []cycloneDXComponent `json:"components"`
}

func parseCycloneDX(raw []byte) ([]Component, error) {
	var doc struct {
		Components []cycloneDXComponent `json:"components"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil, ErrSBOM
	}
	out := []Component{}
	var walk func([]cycloneDXComponent, int) error
	walk = func(list []cycloneDXComponent, depth int) error {
		if depth > 16 {
			return ErrSBOM
		}
		for _, c := range list {
			if len(out) >= MaxSBOMComponents {
				return ErrSBOM
			}
			n := Component{Name: boundedText(c.Name, 512), Version: boundedText(c.Version, 256)}
			if strings.HasPrefix(c.PURL, "pkg:") {
				n.PURL = boundedText(c.PURL, 1024)
			}
			for _, l := range c.Licenses {
				switch {
				case l.Expression != "":
					n.Licenses = append(n.Licenses, boundedText(l.Expression, 256))
				case l.License != nil && l.License.ID != "":
					n.Licenses = append(n.Licenses, boundedText(l.License.ID, 256))
				case l.License != nil && l.License.Name != "":
					n.Licenses = append(n.Licenses, boundedText(l.License.Name, 256))
				}
			}
			if n.Name != "" {
				out = append(out, n)
			}
			if err := walk(c.Components, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return out, walk(doc.Components, 0)
}

// AttachSBOM records an SBOM for a stored artifact; writers of the
// repository only. A later SBOM in the same format replaces the earlier one.
func (s *Store) AttachSBOM(ctx context.Context, i Identity, repo, path string, raw []byte) (SBOM, error) {
	out := SBOM{Repository: repo, Path: path, RecordedBy: i.Actor}
	if !i.CanWrite() {
		return out, ErrDenied
	}
	format, spec, components, err := ParseSBOM(raw)
	if err != nil {
		return out, err
	}
	out.Format, out.SpecVersion, out.Components, out.DocumentSHA256 = format, spec, components, crypt.Digest(raw)
	encoded, err := json.Marshal(components)
	if err != nil {
		return out, err
	}
	_, err = s.Mutate(ctx, i, "", "", "artifact.sbom.attached", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryInTx(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		// Assessment evidence attaches to stored bytes whatever their
		// current decision, so content under review can be assessed.
		err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&out.ArtifactDigest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		if err != nil {
			return nil, 0, err
		}
		if err := notDeletedInTx(ctx, tx, repo, path); err != nil {
			return nil, 0, err
		}
		a := Artifact{Digest: out.ArtifactDigest}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_sboms(tenant,repository,path,artifact_digest,format,spec_version,document,document_sha256,components,component_count,recorded_by)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(tenant,repository,path,format) DO UPDATE SET artifact_digest=excluded.artifact_digest,spec_version=excluded.spec_version,
 document=excluded.document,document_sha256=excluded.document_sha256,components=excluded.components,component_count=excluded.component_count,recorded_by=excluded.recorded_by,recorded_at=clock_timestamp()`,
			i.Tenant, repo, path, a.Digest, format, spec, raw, out.DocumentSHA256, encoded, len(components), i.Actor); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": path, "artifact_digest": a.Digest, "format": format, "spec_version": spec, "document_sha256": out.DocumentSHA256, "components": len(components)}, 201, nil
	})
	return out, err
}

// ArtifactSBOM returns an artifact's SBOM in one format, and optionally its
// original document, to a reader who can see the artifact under current
// policy. An SBOM recorded for other bytes is not returned.
func (s *Store) ArtifactSBOM(ctx context.Context, i Identity, repo, path, format string, document bool) (SBOM, []byte, error) {
	out := SBOM{Repository: repo, Path: path, Format: format}
	var raw []byte
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		a, err := readArtifact(ctx, tx, repo, path, r.RequireReview, repositoryReadBudget(r))
		// The repository's scanner actors assess content that review or a
		// decision withholds from readers; deleted content stays hidden.
		if errors.Is(err, ErrDenied) && r.Settings.VulnerabilityPolicy != nil && slices.Contains(r.Settings.VulnerabilityPolicy.ScannerActors, i.Actor) {
			if err = notDeletedInTx(ctx, tx, repo, path); err == nil {
				err = tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&a.Digest)
			}
		}
		if err != nil {
			return err
		}
		var components []byte
		query := `SELECT artifact_digest,spec_version,document_sha256,components,recorded_by,CASE WHEN $4 THEN document ELSE NULL END FROM cratectl.artifact_sboms WHERE repository=$1 AND path=$2 AND format=$3`
		err = tx.QueryRow(ctx, query, repo, path, format, document).Scan(&out.ArtifactDigest, &out.SpecVersion, &out.DocumentSHA256, &components, &out.RecordedBy, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if out.ArtifactDigest != a.Digest {
			return ErrNotFound
		}
		if document && crypt.Digest(raw) != out.DocumentSHA256 {
			return errors.New("stored SBOM document does not match its digest")
		}
		return json.NewDecoder(bytes.NewReader(components)).Decode(&out.Components)
	})
	return out, raw, err
}
