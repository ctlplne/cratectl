// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/puppetmod"
)

// Puppet proxies (ADR 0117) cache an admitted release catalog per module and
// each archive under a SHA-256 pinned locator.
const (
	PuppetProxyCatalogMedia = "application/vnd.cratectl.puppet-proxy-catalog+json"
	puppetProxyCatalogs     = "puppet-proxy/releases/"
	puppetProxyFiles        = "v3/files/sha256/"
)

var puppetProxyFile = regexp.MustCompile(`^v3/files/sha256/([a-f0-9]{64})/(([a-z0-9]+)-([a-z][a-z0-9_]*)-([0-9A-Za-z.+-]+)\.tar\.gz)$`)

// PuppetProxyRelease is one admitted upstream release.
type PuppetProxyRelease struct {
	Version  string          `json:"version"`
	Metadata json.RawMessage `json:"metadata"`
	URL      string          `json:"url"`
	SHA256   string          `json:"sha256"`
	MD5      string          `json:"md5,omitempty"`
}

// PuppetProxyCatalogPath is where a module's admitted catalog is cached.
func PuppetProxyCatalogPath(owner, name string) string {
	return puppetProxyCatalogs + owner + "-" + name
}

// PuppetProxyFilePath is a release's pinned locator in the proxy.
func PuppetProxyFilePath(c puppetmod.Coordinate, digest string) string {
	return puppetProxyFiles + digest + "/" + c.Full() + "-" + c.Version + ".tar.gz"
}

// ParsePuppetProxyFilePath splits a pinned locator.
func ParsePuppetProxyFilePath(p string) (puppetmod.Coordinate, string, bool) {
	m := puppetProxyFile.FindStringSubmatch(p)
	if m == nil {
		return puppetmod.Coordinate{}, "", false
	}
	c, ok := puppetmod.ParseFilePath("v3/files/" + m[2])
	return c, m[1], ok
}

// ValidatePuppetProxyArtifact accepts a proxy's cached catalog or archive.
func ValidatePuppetProxyArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if module, ok := strings.CutPrefix(a.Path, puppetProxyCatalogs); ok {
		if _, _, valid := puppetmod.ParseFullName(module); !valid || a.MediaType != PuppetProxyCatalogMedia || a.Size > 16<<20 {
			return ErrConflict
		}
		return nil
	}
	if _, digest, ok := ParsePuppetProxyFilePath(a.Path); !ok || digest != a.Digest || a.MediaType != PuppetArchiveMedia || a.Size > puppetmod.MaxArchiveBytes {
		return ErrConflict
	}
	return nil
}
