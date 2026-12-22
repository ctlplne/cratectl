// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net/http"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
)

// POSTs are deliberately generated locally and never conditionally cached
// as GETs. Respect the shortest cache lifetime among the source pages. An
// expired catalog cannot authorize a cached asset, even during an outage.
func (s *Server) fetchVSIXCatalog(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint, base string) store.RetrievalResult {
	limit := min(s.NativeMetadataBytes, int64(vsix.MaxCatalogBytes))
	remaining := limit
	var catalog vsix.Catalog
	result := store.RetrievalResult{FreshSeconds: repo.Settings.Cache.FreshSeconds}
	for {
		response, err := endpoint.PostJSON(ctx, vsix.QueryPath, catalog.Query(), "application/json")
		if err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
		result.Status = response.StatusCode
		if result.Status != http.StatusOK {
			response.Body.Close()
			switch {
			case result.Status == 404 && remaining == limit:
				repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
				result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, result.Status)
			case result.Status >= 500:
				result.Failure = "transient_upstream_failure"
			default:
				result.Failure = "upstream_rejected_request"
			}
			return result
		}
		fresh, _, err := cachePolicy(response.Header, repo, lease, result.Status)
		if err != nil || !cargoIdentityEncoding(response) {
			response.Body.Close()
			result.Failure = "upstream_cache_policy_failure"
			return result
		}
		result.FreshSeconds = min(fresh, result.FreshSeconds)
		raw, err := io.ReadAll(io.LimitReader(response.Body, remaining+1))
		response.Body.Close()
		remaining -= int64(len(raw))
		if err != nil || remaining < 0 {
			result.Failure = "upstream_metadata_budget"
			return result
		}
		done, err := catalog.Add(ctx, base, raw, s.NativeVersionLimit)
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		if done {
			break
		}
	}
	metadata, err := json.Marshal(catalog.Entries, json.Deterministic(true))
	if err != nil || int64(len(metadata)) > limit {
		result.Failure = "upstream_metadata_budget"
		return result
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	result.Object, result.MediaType, result.Metadata = &obj, store.VSIXCatalogMedia, metadata
	return result
}
