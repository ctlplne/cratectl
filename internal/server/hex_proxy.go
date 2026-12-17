// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hex"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type hexProxyContextKey struct{}

// hexProxy serves a read-only Hex proxy (ADR 0145): the upstream's signed
// names, versions and packages/NAME reach mix unchanged, admitted only when
// they verify with the configured hex_public_key, and with the upstream's
// signed freshness for them; a tarball is admitted only with the outer
// checksum the verified package resource lists for it. public_key is the
// configured upstream key; keys/intermediate and keys/signing are the
// upstream's key lists, which clients verify with their root keys.
func (s *Server) hexProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p, kind string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Hex proxy is read-only; publish to a hosted repository.")
		return
	}
	if kind == "public_key" {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, "public_key", time.Time{}, strings.NewReader(repo.Settings.HexPublicKey))
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if kind == "tarball" {
		_, name, version, _ := hex.Kind(p)
		pkg, err := s.resolveProxy(ctx, i, repo, "packages/"+name, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		raw, err := s.readArtifactBytes(ctx, i, pkg.artifact, hex.MaxRegistryBytes)
		if err != nil {
			respondErr(w, err)
			return
		}
		signed, err := hex.DecodeSigned(raw)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		parsed, err := hex.ParsePackage(signed.Payload)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		expected := ""
		for _, release := range parsed.Releases {
			if release.Version == version {
				expected = release.OuterChecksum
			}
		}
		if expected == "" {
			respondErr(w, store.ErrNotFound)
			return
		}
		ctx = context.WithValue(ctx, hexProxyContextKey{}, expected)
	}
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	if hex.Registry(kind) {
		// Hex 2.8 clients verify a registry resource only with the
		// freshness signed for its payload, on 200 and 304 alike.
		var m hexProxyMetadata
		if json.Unmarshal(resolved.artifact.Metadata, &m) == nil && m.Freshness != "" {
			w.Header().Set(hex.FreshnessHeader, m.Freshness)
		}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// hexProxyMetadata is a cached registry resource's upstream freshness.
type hexProxyMetadata struct {
	Freshness string `json:"hex_freshness,omitempty"`
}

func (s *Server) readArtifactBytes(ctx context.Context, i store.Identity, a store.Artifact, limit int64) ([]byte, error) {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, store.ErrConflict
	}
	return raw, nil
}

func (s *Server) fillHexProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchHexProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchHexProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, name, version, ok := hex.ProxyKind(lease.Path)
	if !ok || kind == "public_key" {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	expected, _ := ctx.Value(hexProxyContextKey{}).(string)
	if kind == "tarball" && expected == "" {
		return store.RetrievalResult{Failure: "upstream_index_binding_changed"}
	}
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	response, err := endpoint.Get(ctx, lease.Path, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if result.FreshSeconds, _, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit := int64(hex.MaxRegistryBytes)
	switch kind {
	case "tarball":
		limit = hex.MaxTarballBytes
	case "keys":
		limit = hex.MaxKeyListBytes
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), expected, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size > limit {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	raw, err := s.readArtifactBytes(ctx, i, store.Artifact{Digest: object.Digest, Size: object.Size}, limit)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if kind == "tarball" {
		if n, v, err := hex.InspectTarball(raw); err != nil || n != name || v != version {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	} else if kind == "keys" {
		// Clients verify key lists against their own root keys.
		if len(raw) == 0 {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	} else {
		signed, err := hex.DecodeSigned(raw)
		if err != nil || crypt.VerifyHexSignature([]byte(repo.Settings.HexPublicKey), signed.Payload, signed.Signature) != nil {
			result.Failure = "upstream_signature_invalid"
			return result
		}
		if kind == "package" {
			if pkg, err := hex.ParsePackage(signed.Payload); err != nil || pkg.Name != name {
				result.Failure = "upstream_metadata_invalid"
				return result
			}
		}
		// The upstream's signed freshness is kept with the payload, which is
		// fresh no longer than it: five minutes before it expires the
		// resource is fetched again.
		if header := response.Header.Get(hex.FreshnessHeader); header != "" {
			if expires, ok := hex.Freshness(header); ok {
				result.Metadata, _ = json.Marshal(hexProxyMetadata{Freshness: header})
				result.FreshSeconds = max(0, min(result.FreshSeconds, int(expires-time.Now().Unix())-300))
			}
		}
	}
	result.Object, result.MediaType = &object, store.HexMedia
	return result
}
