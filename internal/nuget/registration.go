// SPDX-License-Identifier: BUSL-1.1
package nuget

import (
	"encoding/json"
	"strings"
)

// RemoteCatalog is the part of a remote registration catalog entry a
// proxy passes on.
type RemoteCatalog struct {
	ID                       string          `json:"id"`
	Version                  string          `json:"version"`
	Listed                   *bool           `json:"listed"`
	Published                string          `json:"published"`
	RequireLicenseAcceptance bool            `json:"requireLicenseAcceptance"`
	Authors                  json.RawMessage `json:"authors"`
	Tags                     json.RawMessage `json:"tags"`
	Description              string          `json:"description"`
	Title                    string          `json:"title"`
	Summary                  string          `json:"summary"`
	Language                 string          `json:"language"`
	ProjectURL               string          `json:"projectUrl"`
	LicenseURL               string          `json:"licenseUrl"`
	IconURL                  string          `json:"iconUrl"`
	LicenseExpression        string          `json:"licenseExpression"`
	DependencyGroups         []struct {
		TargetFramework string `json:"targetFramework"`
		Dependencies    []struct {
			ID    string `json:"id"`
			Range string `json:"range"`
		} `json:"dependencies"`
	} `json:"dependencyGroups"`
}

// ValidFor binds every retained leaf to the requested package and normalized
// version, including leaves that local policy currently hides.
func (c RemoteCatalog) ValidFor(id, key string) bool {
	remoteID, err := IDKey(c.ID)
	if err != nil || remoteID != id || len(c.Version) > 128 || len(c.DependencyGroups) > 64 {
		return false
	}
	version, err := VersionKey(c.Version)
	if err != nil || version != key {
		return false
	}
	for _, g := range c.DependencyGroups {
		if len(g.TargetFramework) > 256 || len(g.Dependencies) > 512 {
			return false
		}
		for _, dep := range g.Dependencies {
			if _, err := IDKey(dep.ID); err != nil || len(dep.Range) > 256 || strings.ContainsAny(dep.Range, "\x00\n") {
				return false
			}
		}
	}
	return true
}
