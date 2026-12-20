// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// SBOMs in SPDX 2.x JSON, SPDX 3.0 JSON-LD or CycloneDX 1.x JSON attach to
// one artifact's exact bytes. cratectl keeps the original document and a
// normalized component list that scanning and policy evaluate.

const (
	MaxSBOMBytes      = 16 << 20
	MaxSBOMComponents = 20000
)

// ErrSBOM reports a document that is not a supported, bounded SBOM.
var ErrSBOM = errors.New("not a supported SPDX 2.x, SPDX 3.0 or CycloneDX 1.x JSON SBOM within limits")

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

// ParseSBOM detects and normalizes an SPDX 2.x JSON, SPDX 3.0 JSON-LD or
// CycloneDX 1.x JSON document.
func ParseSBOM(raw []byte) (format, spec string, components []Component, err error) {
	if len(raw) == 0 || len(raw) > MaxSBOMBytes || !json.Valid(raw) {
		return "", "", nil, ErrSBOM
	}
	var probe struct {
		SPDXVersion string          `json:"spdxVersion"`
		BOMFormat   string          `json:"bomFormat"`
		SpecVersion string          `json:"specVersion"`
		Context     json.RawMessage `json:"@context"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return "", "", nil, ErrSBOM
	}
	switch {
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-2."):
		components, err = parseSPDX(raw)
		format, spec = "spdx", probe.SPDXVersion
	case probe.SPDXVersion == "" && probe.BOMFormat == "" && spdx3Context(probe.Context):
		components, spec, err = parseSPDX3(raw)
		format = "spdx"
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

var spdx3ContextURL = regexp.MustCompile(`^https://spdx\.org/rdf/3\.0\.[0-9]{1,3}/spdx-context\.jsonld$`)

// spdx3Context reports whether a JSON-LD @context, a string or a list, names
// the SPDX 3.0 context.
func spdx3Context(raw json.RawMessage) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return spdx3ContextURL.MatchString(one)
	}
	var many []json.RawMessage
	if json.Unmarshal(raw, &many) != nil || len(many) > 16 {
		return false
	}
	for _, item := range many {
		if json.Unmarshal(item, &one) == nil && spdx3ContextURL.MatchString(one) {
			return true
		}
	}
	return false
}

// spdx3Element is the part of an SPDX 3.0 element that normalization reads.
type spdx3Element struct {
	Type        string   `json:"type"`
	ID          string   `json:"spdxId"`
	NodeID      string   `json:"@id"`
	Name        string   `json:"name"`
	Version     string   `json:"software_packageVersion"`
	PURL        string   `json:"software_packageUrl"`
	SpecVersion string   `json:"specVersion"`
	Expression  string   `json:"simplelicensing_licenseExpression"`
	Relation    string   `json:"relationshipType"`
	From        string   `json:"from"`
	To          []string `json:"to"`
	Roots       []string `json:"rootElement"`
	External    []struct {
		Type       string `json:"externalIdentifierType"`
		Identifier string `json:"identifier"`
	} `json:"externalIdentifier"`
}

// maxSPDX3Elements bounds an SPDX 3.0 graph: each package brings a few
// relationships and licenses.
const maxSPDX3Elements = 8 * MaxSBOMComponents

// parseSPDX3 normalizes an SPDX 3.0 JSON-LD document: each software package
// with its version, package URL (software_packageUrl, or a packageUrl
// external identifier) and its concluded, else declared, license, read
// through its license relationships. A root element of the SBOM without a
// package URL describes the scanned source and is not a component.
func parseSPDX3(raw []byte) ([]Component, string, error) {
	var doc struct {
		Graph []spdx3Element `json:"@graph"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Graph) == 0 || len(doc.Graph) > maxSPDX3Elements {
		return nil, "", ErrSBOM
	}
	byID := map[string]*spdx3Element{}
	roots := map[string]bool{}
	spec := ""
	packages := 0
	for n := range doc.Graph {
		e := &doc.Graph[n]
		if len(e.To) > MaxSBOMComponents || len(e.Roots) > MaxSBOMComponents || len(e.External) > 64 {
			return nil, "", ErrSBOM
		}
		if e.ID != "" {
			byID[e.ID] = e
		}
		switch e.Type {
		case "CreationInfo":
			if spec == "" && strings.HasPrefix(e.SpecVersion, "3.") {
				spec = "SPDX-" + e.SpecVersion
			}
		case "software_Sbom":
			for _, root := range e.Roots {
				roots[root] = true
			}
		case "software_Package":
			if packages++; packages > MaxSBOMComponents {
				return nil, "", ErrSBOM
			}
		}
	}
	if spec == "" {
		return nil, "", ErrSBOM
	}
	license := func(id string) string {
		e := byID[id]
		if e == nil || strings.HasSuffix(id, "/NoAssertionLicense") || strings.HasSuffix(id, "/NoneLicense") {
			return ""
		}
		switch e.Type {
		case "simplelicensing_LicenseExpression":
			return e.Expression
		case "expandedlicensing_ListedLicense":
			if listed, ok := strings.CutPrefix(id, "https://spdx.org/licenses/"); ok {
				return listed
			}
			return e.Name
		case "expandedlicensing_CustomLicense":
			return e.Name
		}
		return ""
	}
	concluded, declared := map[string]string{}, map[string]string{}
	for n := range doc.Graph {
		e := &doc.Graph[n]
		if e.Type != "Relationship" || e.Relation != "hasConcludedLicense" && e.Relation != "hasDeclaredLicense" {
			continue
		}
		into := concluded
		if e.Relation == "hasDeclaredLicense" {
			into = declared
		}
		for _, to := range e.To {
			if text := license(to); text != "" && into[e.From] == "" {
				into[e.From] = text
			}
		}
	}
	out := []Component{}
	for n := range doc.Graph {
		e := &doc.Graph[n]
		if e.Type != "software_Package" {
			continue
		}
		c := Component{Name: boundedText(e.Name, 512), Version: boundedText(e.Version, 256)}
		if strings.HasPrefix(e.PURL, "pkg:") {
			c.PURL = boundedText(e.PURL, 1024)
		}
		for _, ref := range e.External {
			if c.PURL == "" && ref.Type == "packageUrl" && strings.HasPrefix(ref.Identifier, "pkg:") {
				c.PURL = boundedText(ref.Identifier, 1024)
			}
		}
		for _, text := range []string{concluded[e.ID], declared[e.ID]} {
			if text != "" {
				c.Licenses = append(c.Licenses, boundedText(text, 256))
				break
			}
		}
		if c.Name == "" || c.PURL == "" && roots[e.ID] {
			continue
		}
		out = append(out, c)
	}
	return out, boundedText(spec, 32), nil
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
