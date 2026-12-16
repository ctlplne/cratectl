// SPDX-License-Identifier: BUSL-1.1
package store

import "ctlplne.dev/cratectl/internal/vagrant"

// VagrantCatalogMedia is a proxy's cached upstream catalog.
const VagrantCatalogMedia = "application/json"

// ValidateVagrantProxyArtifact accepts a proxy's cached catalog or box.
func ValidateVagrantProxyArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if _, _, ok := vagrant.ParseCatalogPath(a.Path); ok {
		if a.MediaType != VagrantCatalogMedia || a.Size > vagrant.MaxCatalogBytes {
			return ErrConflict
		}
		return nil
	}
	if _, ok := vagrant.ParsePath(a.Path); !ok || a.MediaType != VagrantMedia || a.Size > vagrant.MaxBoxBytes {
		return ErrConflict
	}
	return nil
}
