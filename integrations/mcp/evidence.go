// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/management"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxManifestLine bounds one request, which can hold a manifest of a tenant.
const maxManifestLine = 8 << 20

var (
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	buildPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,127}$`)
	flawPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$`)
)

type searchInput struct {
	Query  string `json:"query" jsonschema:"Part of a repository name, artifact path or SHA-256, in any case."`
	Limit  *int   `json:"limit,omitempty" jsonschema:"Page size from 1 through 50, default 20."`
	Cursor string `json:"cursor,omitempty" jsonschema:"An opaque cursor returned by this tool with the same query."`
}

type finding struct {
	Kind         string   `json:"kind,omitempty"`
	ID           string   `json:"id"`
	Aliases      []string `json:"aliases,omitempty"`
	Package      string   `json:"package"`
	Version      string   `json:"version"`
	CVSS         float64  `json:"cvss"`
	Reachability string   `json:"reachability,omitempty"`
}

// scan leaves out the free text of advisories, which others have written.
type scan struct {
	Repository      string    `json:"repository"`
	Path            string    `json:"path"`
	Digest          string    `json:"artifact_digest"`
	Status          string    `json:"status"`
	Decision        string    `json:"decision"`
	Reasons         []string  `json:"reasons"`
	Scanner         string    `json:"scanner"`
	Feed            string    `json:"feed"`
	SnapshotVersion int64     `json:"snapshot_version"`
	ScannedAt       time.Time `json:"scanned_at"`
	Findings        []finding `json:"findings"`
	// Omitted counts findings beyond the first hundred.
	Omitted int `json:"findings_omitted"`
}

type impactInput struct {
	Vulnerability string `json:"vulnerability" jsonschema:"An advisory ID or alias, such as a CVE or GHSA number."`
	Depth         *int   `json:"depth,omitempty" jsonschema:"How many builds to follow, 1 through 8, default 3."`
}

type impactedArtifact struct {
	Repository     string `json:"repository"`
	Path           string `json:"path"`
	Digest         string `json:"digest"`
	Package        string `json:"package"`
	Version        string `json:"version"`
	Decision       string `json:"decision"`
	Exploitability string `json:"exploitability"`
}

type impactedBuild struct {
	Name   string `json:"name"`
	Number string `json:"number"`
	Depth  int    `json:"depth"`
}

type impactedRelease struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Stages  []string `json:"stages" jsonschema:"Stages where this version is the current one."`
}

type impact struct {
	Vulnerability string             `json:"vulnerability"`
	Artifacts     []impactedArtifact `json:"artifacts"`
	Builds        []impactedBuild    `json:"builds"`
	Releases      []impactedRelease  `json:"releases"`
	Truncated     bool               `json:"truncated"`
}

type releaseInput struct {
	Name    string `json:"name" jsonschema:"Release name."`
	Version string `json:"version" jsonschema:"Release version."`
}

type releaseFile struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
}

type release struct {
	Name           string        `json:"name"`
	Version        string        `json:"version"`
	ManifestDigest string        `json:"manifest_digest"`
	Creator        string        `json:"creator"`
	Manifest       []releaseFile `json:"manifest"`
	Approvals      []struct {
		Stage    string `json:"stage"`
		Approver string `json:"approver"`
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"approvals"`
	Promotions []struct {
		Stage string `json:"stage"`
		State string `json:"state"`
		Actor string `json:"actor"`
	} `json:"promotions"`
}

type buildInput struct {
	Name   string `json:"name" jsonschema:"Build name."`
	Number string `json:"number" jsonschema:"Build number."`
}

type build struct {
	Name       string `json:"name"`
	Number     string `json:"number"`
	RecordedBy string `json:"recorded_by"`
	Entries    []struct {
		Role       string `json:"role"`
		Module     string `json:"module"`
		Identifier string `json:"identifier"`
		Repository string `json:"repository,omitempty"`
		Path       string `json:"path,omitempty"`
		Digest     string `json:"digest"`
	} `json:"entries"`
}

type manifestInput struct {
	Manifest string `json:"manifest" jsonschema:"The tenant's manifest as JSON text, version 2."`
}

type applyInput struct {
	manifestInput
	Approval string `json:"approval_sha256" jsonschema:"The approval_sha256 that a person got from cratectl configuration-plan and gave you."`
}

type plannedChange struct {
	Path   string `json:"path"`
	Before string `json:"before" jsonschema:"JSON of what is there now, or null."`
	After  string `json:"after" jsonschema:"JSON of what the manifest says, or null."`
}

// configurationPlan does not have the digest that approves it. The client would
// otherwise hold the approval of a person before anybody has looked.
type configurationPlan struct {
	Changes   []plannedChange `json:"changes"`
	Conflicts []string        `json:"conflicts"`
	Unlisted  []string        `json:"unlisted"`
	Applied   bool            `json:"applied"`
	Approval  string          `json:"approval" jsonschema:"How this plan gets approved, if it has changes."`
}

func (b *bridge) addEvidenceTools(server *mcp.Server, describe func(name, title, description string) *mcp.Tool) {
	mcp.AddTool(server, describe("cratectl_search", "Search artifacts", "Find artifacts by a part of their repository, path or digest in everything that the credential can read."), b.search)
	mcp.AddTool(server, describe("cratectl_get_scan", "Inspect scan result", "Read an artifact's latest scan: its findings, the decision and the reasons."), b.scan)
	mcp.AddTool(server, describe("cratectl_find_impact", "Find impact of a vulnerability", "Read which artifacts report a vulnerability, which builds used them and which releases carry them."), b.impact)
	mcp.AddTool(server, describe("cratectl_get_release", "Inspect release", "Read a release: its files with digests, its approvals and where it was promoted."), b.release)
	mcp.AddTool(server, describe("cratectl_get_build", "Inspect build", "Read a recorded build: what it produced and what it used, by digest."), b.build)
	mcp.AddTool(server, describe("cratectl_plan_configuration", "Plan configuration", "Compare the tenant with a manifest. Shows each change and makes none. Tenant administrators only."), b.planConfiguration)
	if b.changes {
		tool := describe("cratectl_apply_configuration", "Apply approved configuration", "Make exactly the changes of a plan that a person has approved, or none if the tenant has changed. Tenant administrators only.")
		destructive := true
		tool.Annotations.ReadOnlyHint, tool.Annotations.DestructiveHint = false, &destructive
		mcp.AddTool(server, tool, b.applyConfiguration)
	}
}

func (b *bridge) search(ctx context.Context, _ *mcp.CallToolRequest, request searchInput) (*mcp.CallToolResult, evidencePage[artifact], error) {
	var out evidencePage[artifact]
	if request.Query == "" {
		return nil, out, errors.New("invalid_search: supply a part of a repository name, path or digest")
	}
	query, limit, err := pageRequest{Limit: request.Limit, Search: request.Query, Cursor: request.Cursor}.query()
	if err != nil {
		return nil, out, err
	}
	const route = "/api/v1/search"
	var found struct {
		Items []artifact `json:"items"`
		Next  string     `json:"next"`
	}
	if _, err = b.read(ctx, route, query, &found); err != nil {
		return nil, out, err
	}
	out.Page = page[artifact]{Items: found.Items, Limit: limit, Next: found.Next}
	if !out.Page.valid(limit) {
		return nil, out, errors.New("registry_response: invalid search page")
	}
	for _, item := range found.Items {
		if !management.ValidRepositoryName(item.Repository) || !item.valid(item.Repository) {
			return nil, out, errors.New("registry_response: invalid artifact identity")
		}
	}
	out.Source, out.Endpoint = b.scope, route+"?"+query.Encode()
	return nil, out, nil
}

func (b *bridge) scan(ctx context.Context, _ *mcp.CallToolRequest, request artifactInput) (*mcp.CallToolResult, evidence[scan], error) {
	var out evidence[scan]
	route, err := endpoint(request.Repository, "/scans")
	if err != nil {
		return nil, out, err
	}
	if !validArtifactPath(request.Path) {
		return nil, out, errors.New("invalid_artifact_path: use one exact retained artifact path")
	}
	query := url.Values{"path": {request.Path}}
	if _, err = b.read(ctx, route, query, &out.Record); err != nil {
		return nil, out, err
	}
	r := &out.Record
	if r.Repository != request.Repository || r.Path != request.Path || !digestPattern.MatchString(r.Digest) || r.Status == "" || r.Decision == "" {
		return nil, evidence[scan]{}, errors.New("registry_response: invalid scan identity")
	}
	const shown = 100
	if r.Omitted = max(0, len(r.Findings)-shown); r.Omitted > 0 {
		r.Findings = r.Findings[:shown]
	}
	out.Source, out.Endpoint = b.scope, route+"?"+query.Encode()
	return nil, out, nil
}

func (b *bridge) impact(ctx context.Context, _ *mcp.CallToolRequest, request impactInput) (*mcp.CallToolResult, evidence[impact], error) {
	var out evidence[impact]
	depth := 3
	if request.Depth != nil {
		depth = *request.Depth
	}
	if !flawPattern.MatchString(request.Vulnerability) || depth < 1 || depth > 8 {
		return nil, out, errors.New("invalid_vulnerability: supply an advisory ID and a depth from 1 through 8")
	}
	const route = "/api/v1/impact"
	query := url.Values{"vulnerability": {request.Vulnerability}, "depth": {strconv.Itoa(depth)}}
	if _, err := b.read(ctx, route, query, &out.Record); err != nil {
		return nil, out, err
	}
	if out.Record.Vulnerability != request.Vulnerability {
		return nil, evidence[impact]{}, errors.New("registry_response: the answer is about another vulnerability")
	}
	out.Source, out.Endpoint = b.scope, route+"?"+query.Encode()
	return nil, out, nil
}

func (b *bridge) release(ctx context.Context, _ *mcp.CallToolRequest, request releaseInput) (*mcp.CallToolResult, evidence[release], error) {
	var out evidence[release]
	if !management.ValidRepositoryName(request.Name) || !versionPattern.MatchString(request.Version) {
		return nil, out, errors.New("invalid_release: supply the name and version of a release")
	}
	route := "/api/v1/releases/" + request.Name + "/" + url.PathEscape(request.Version)
	if _, err := b.read(ctx, route, nil, &out.Record); err != nil {
		return nil, out, err
	}
	if out.Record.Name != request.Name || out.Record.Version != request.Version || !digestPattern.MatchString(out.Record.ManifestDigest) {
		return nil, evidence[release]{}, errors.New("registry_response: invalid release identity")
	}
	out.Source, out.Endpoint = b.scope, route
	return nil, out, nil
}

func (b *bridge) build(ctx context.Context, _ *mcp.CallToolRequest, request buildInput) (*mcp.CallToolResult, evidence[build], error) {
	var out evidence[build]
	if !buildPattern.MatchString(request.Name) || !versionPattern.MatchString(request.Number) {
		return nil, out, errors.New("invalid_build: supply the name and number of a build")
	}
	const route = "/api/v1/builds"
	query := url.Values{"name": {request.Name}, "number": {request.Number}}
	if _, err := b.read(ctx, route, query, &out.Record); err != nil {
		return nil, out, err
	}
	if out.Record.Name != request.Name || out.Record.Number != request.Number {
		return nil, evidence[build]{}, errors.New("registry_response: invalid build identity")
	}
	out.Source, out.Endpoint = b.scope, route+"?"+query.Encode()
	return nil, out, nil
}

// configure opens the tenant for a manifest, in the scope of this process.
func (b *bridge) configure(text string) (*management.Configuration, *management.Manifest, error) {
	manifest, err := management.ParseManifest([]byte(text))
	if err != nil {
		return nil, nil, errors.Join(errors.New("invalid_manifest"), err)
	}
	if manifest.Tenant != b.scope.Tenant {
		return nil, nil, errors.New("registry_scope: the manifest is that of another tenant")
	}
	c, err := management.OpenConfiguration(b.config)
	if err != nil {
		return nil, nil, errors.New("registry_configuration: check the private configuration and TLS trust")
	}
	if c.Authority() != b.scope.Registry {
		c.Close()
		return nil, nil, errors.New("registry_scope: configured authority changed")
	}
	return c, manifest, nil
}

func (b *bridge) describePlan(plan *management.Plan, applied bool) (evidence[configurationPlan], error) {
	out := evidence[configurationPlan]{Source: b.scope, Endpoint: "configuration", Record: configurationPlan{Changes: []plannedChange{}, Conflicts: plan.Conflicts, Unlisted: plan.Unlisted, Applied: applied}}
	if !applied && plan.ApprovalSHA256 != "" {
		out.Record.Approval = "A person reviews the same plan with cratectl configuration-plan and passes on its approval_sha256."
	}
	size := 0
	for _, change := range plan.Changes {
		before, e1 := json.Marshal(change.Before)
		after, e2 := json.Marshal(change.After)
		if err := errors.Join(e1, e2); err != nil {
			return out, err
		}
		if size += len(before) + len(after); size > maxResponse {
			return out, errors.New("registry_response_limit: the plan is too large to show here; review it with cratectl configuration-plan")
		}
		out.Record.Changes = append(out.Record.Changes, plannedChange{change.Path, string(before), string(after)})
	}
	return out, nil
}

func (b *bridge) planConfiguration(ctx context.Context, _ *mcp.CallToolRequest, request manifestInput) (*mcp.CallToolResult, evidence[configurationPlan], error) {
	c, manifest, err := b.configure(request.Manifest)
	if err != nil {
		return nil, evidence[configurationPlan]{}, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	plan, err := c.Plan(ctx, manifest)
	if err != nil {
		return nil, evidence[configurationPlan]{}, err
	}
	out, err := b.describePlan(plan, false)
	return nil, out, err
}

func (b *bridge) applyConfiguration(ctx context.Context, _ *mcp.CallToolRequest, request applyInput) (*mcp.CallToolResult, evidence[configurationPlan], error) {
	if !digestPattern.MatchString(request.Approval) {
		return nil, evidence[configurationPlan]{}, errors.New("invalid_approval: supply the approval_sha256 of a reviewed plan")
	}
	c, manifest, err := b.configure(request.Manifest)
	if err != nil {
		return nil, evidence[configurationPlan]{}, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	plan, err := c.Apply(ctx, manifest, request.Approval, "Applied through an MCP client")
	if err != nil {
		return nil, evidence[configurationPlan]{}, err
	}
	out, err := b.describePlan(plan, true)
	return nil, out, err
}
