// SPDX-License-Identifier: MPL-2.0

package cratectl

import (
	"context"
	"encoding/json"
	"net/http"
)

// ReleaseArtifact is one exact entry of a release manifest. EvidenceFor and
// Tag are set by the registry for signatures, attestations and provenance
// it carries with an artifact.
type ReleaseArtifact struct {
	Repository  string `json:"repository"`
	Path        string `json:"path"`
	Digest      string `json:"digest,omitempty"`
	Size        int64  `json:"size,omitempty"`
	EvidenceFor string `json:"evidence_for,omitempty"`
	Tag         string `json:"tag,omitempty"`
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

// Release is an immutable release manifest with its decisions and
// promotions.
type Release struct {
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	Manifest       []ReleaseArtifact  `json:"manifest"`
	ManifestDigest string             `json:"manifest_digest"`
	Creator        string             `json:"creator"`
	Approvals      []ReleaseApproval  `json:"approvals"`
	Promotions     []ReleasePromotion `json:"promotions"`
}

// ReleaseStatus is a stage's current release, checked again: verified, or
// at_risk with findings.
type ReleaseStatus struct {
	Stage    string   `json:"stage"`
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	State    string   `json:"state"`
	Findings []string `json:"findings"`
}

// CreateRelease records an immutable release of the named artifacts;
// writers only. A digest given in an entry must match the stored bytes.
func (c *Client) CreateRelease(ctx context.Context, name, version string, artifacts []ReleaseArtifact, idempotencyKey string) (Release, error) {
	var out Release
	err := c.call(ctx, http.MethodPost, "/api/v1/releases", nil, map[string]any{"name": name, "version": version, "artifacts": artifacts}, &out, idempotencyKey)
	return out, err
}

// Release reads one release.
func (c *Client) Release(ctx context.Context, name, version string) (Release, error) {
	var out Release
	err := c.call(ctx, http.MethodGet, "/api/v1/releases/"+segment(name)+"/"+segment(version), nil, nil, &out, "")
	return out, err
}

// DecideRelease approves or rejects a release for a stage. The release's
// creator cannot approve it.
func (c *Client) DecideRelease(ctx context.Context, name, version, stage, decision, reason, idempotencyKey string) (Release, error) {
	var out Release
	err := c.call(ctx, http.MethodPost, "/api/v1/releases/"+segment(name)+"/"+segment(version)+"/approvals", nil,
		map[string]string{"stage": stage, "decision": decision, "reason": reason}, &out, idempotencyKey)
	return out, err
}

// PromoteRelease promotes a release into a stage, recording its exact bytes
// at the stage's repositories.
func (c *Client) PromoteRelease(ctx context.Context, name, version, stage, idempotencyKey string) (Release, error) {
	var out Release
	err := c.call(ctx, http.MethodPost, "/api/v1/releases/"+segment(name)+"/"+segment(version)+"/promote", nil, map[string]string{"stage": stage}, &out, idempotencyKey)
	return out, err
}

// CurrentRelease reports a stage's current release of a name.
func (c *Client) CurrentRelease(ctx context.Context, name, stage string) (ReleaseStatus, error) {
	var out ReleaseStatus
	err := c.call(ctx, http.MethodGet, "/api/v1/releases/"+segment(name)+"/stages/"+segment(stage), nil, nil, &out, "")
	return out, err
}

// RollbackRelease makes an earlier promoted version a stage's current
// release again.
func (c *Client) RollbackRelease(ctx context.Context, name, stage, version, idempotencyKey string) (ReleaseStatus, error) {
	var out ReleaseStatus
	err := c.call(ctx, http.MethodPost, "/api/v1/releases/"+segment(name)+"/stages/"+segment(stage)+"/rollback", nil, map[string]string{"version": version}, &out, idempotencyKey)
	return out, err
}

// ReleaseEvidence exports a release's evidence bundle, which cratectl
// release-verify checks offline.
func (c *Client) ReleaseEvidence(ctx context.Context, name, version string) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.call(ctx, http.MethodGet, "/api/v1/releases/"+segment(name)+"/"+segment(version)+"/evidence", nil, nil, &out, "")
	return out, err
}
