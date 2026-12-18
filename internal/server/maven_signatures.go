// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"path"
	"strings"
	"sync"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A Maven repository with pinned signature keys serves a consumer an
// artifact file only when the file's detached .asc signature, from the same
// repository, verifies under one of the keys (ADR 0171). Signatures,
// checksums and maven-metadata.xml are served as they are. A writer of the
// repository is served unsigned files, so a deploy can complete before its
// signatures follow. Verified files are remembered by their exact digests,
// so each is hashed for verification once.

// mavenSignedPath reports whether a Maven path is an artifact file the
// signature policy covers.
func mavenSignedPath(p string) bool {
	base := path.Base(p)
	if strings.HasPrefix(base, "maven-metadata.xml") {
		return false
	}
	for _, suffix := range []string{".asc", ".md5", ".sha1", ".sha256", ".sha512"} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}
	return true
}

type mavenSignatureCache struct {
	mu       sync.Mutex
	verified map[string]string
}

// errMavenSignature refuses an artifact whose signature is missing or does
// not verify under the repository's keys.
var errMavenSignature = errors.New("maven signature required")

// checkMavenSignature applies the serving repository's signature policy to
// a resolved Maven artifact read with GET. It returns the verifying key ID.
func (s *Server) checkMavenSignature(ctx context.Context, i store.Identity, resolved resolvedArtifact) (string, error) {
	source := resolved.source
	if source.Format != "maven" || len(source.Settings.MavenSignatureKeys) == 0 || !mavenSignedPath(resolved.artifact.Path) {
		return "", nil
	}
	if s.DB.AuthorizeWrite(ctx, i, source.Name) == nil {
		return "", nil
	}
	signature, err := s.resolve(ctx, i, source, resolved.artifact.Path+".asc", false)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrDeleted) {
		return "", errMavenSignature
	}
	if err != nil {
		return "", err
	}
	if signature.artifact.Size > crypt.MaxOpenPGPSignatureBytes {
		return "", errMavenSignature
	}
	keys := make([][]byte, 0, len(source.Settings.MavenSignatureKeys))
	for _, key := range source.Settings.MavenSignatureKeys {
		keys = append(keys, []byte(key))
	}
	cacheKey := strings.Join([]string{i.Tenant, source.Name, resolved.artifact.Path, resolved.artifact.Digest, signature.artifact.Digest,
		crypt.Digest([]byte(strings.Join(source.Settings.MavenSignatureKeys, "\x00")))}, "\x00")
	c := &s.mavenSignatures
	c.mu.Lock()
	id, cached := c.verified[cacheKey]
	c.mu.Unlock()
	if cached {
		return id, nil
	}
	raw, err := s.readSmallArtifact(ctx, i.Tenant, signature.artifact, crypt.MaxOpenPGPSignatureBytes)
	if err != nil {
		return "", err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if id, err = crypt.VerifyOpenPGPDetachedReader(keys, raw, file); err != nil {
		return "", errMavenSignature
	}
	c.mu.Lock()
	if c.verified == nil || len(c.verified) >= 4096 {
		c.verified = map[string]string{}
	}
	c.verified[cacheKey] = id
	c.mu.Unlock()
	return id, nil
}
