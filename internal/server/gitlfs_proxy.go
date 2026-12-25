// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// gitLFSFillSize carries the object size a download grant was issued for to
// the proxy fill, which must name it in the remote batch request.
type gitLFSFillSize struct{}

// gitLFSProxyDownloadActions answers one object of a proxy's download batch
// (ADR 0107). A cached object is resolved as a hosted one is, so review,
// denial and lifecycle apply. An object the remote recently reported missing
// is a per-object 404. Any other object gets a download grant; redeeming it
// fills the object from the remote and verifies it before serving.
func (s *Server) gitLFSProxyDownloadActions(ctx context.Context, i store.Identity, repo store.Repository, object gitLFSObject) (map[string]gitLFSAction, *gitLFSObjectError, error) {
	p := store.GitLFSObjectPath(object.OID)
	_, err := s.DB.GitLFSProxyCached(ctx, i, repo.Name, p)
	switch {
	case err == nil:
		return s.gitLFSDownloadActions(ctx, i, repo, object)
	case !errors.Is(err, store.ErrNotFound):
		return nil, nil, err
	}
	lease, err := s.DB.Retrieval(ctx, i, repo.Name, p, repo.SourceRevision)
	switch {
	case err == nil && lease.State == "negative" && lease.Fresh():
		if lease.LastStatus == http.StatusGone {
			return nil, &gitLFSObjectError{Code: 410, Message: "The remote deleted this object."}, nil
		}
		return nil, &gitLFSObjectError{Code: 404, Message: "Object does not exist on the remote."}, nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return nil, nil, err
	}
	href, err := s.gitLFSGrant(i, repo, object, "download")
	if err != nil {
		return nil, nil, err
	}
	return map[string]gitLFSAction{"download": {Href: href, ExpiresIn: int(gitLFSGrantLifetime / time.Second)}}, nil, nil
}

func (s *Server) fillGitLFSProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, gitLFSUploadTimeout)
	defer cancel()
	result := s.fetchGitLFSProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchGitLFSProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	oid := lease.Path[strings.LastIndexByte(lease.Path, '/')+1:]
	if !store.ValidGitLFSOID(oid) || store.GitLFSObjectPath(oid) != lease.Path {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	// A cached object is verified bytes: a refresh keeps it without asking
	// the remote, so an outage or a changed remote never withdraws it.
	if cached, err := s.DB.GitLFSProxyCached(ctx, i, repo.Name, lease.Path); err == nil {
		return store.RetrievalResult{Status: http.StatusOK, Object: &blob.Object{Digest: cached.Digest, Size: cached.Size}, MediaType: cached.MediaType,
			FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.RetrievalResult{Failure: "upstream_git_lfs_binding_changed"}
	}
	size, _ := ctx.Value(gitLFSFillSize{}).(int64)
	if size < 1 {
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	t, failure := s.gitLFSRemote(i, repo)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer t.close()
	return t.object(ctx, oid, size)
}

// gitLFSRemote is one fill's view of the remote LFS server: its batch
// endpoint and the approved authorities its transfer actions may name.
type gitLFSRemote struct {
	s        *Server
	i        store.Identity
	repo     store.Repository
	origin   *upstream.Endpoint
	delivery []*upstream.Endpoint
}

func (s *Server) gitLFSRemote(i store.Identity, repo store.Repository) (gitLFSRemote, string) {
	t := gitLFSRemote{s: s, i: i, repo: repo}
	for n, config := range append([]upstream.Config{*repo.Settings.Upstream}, repo.Settings.DownloadSources...) {
		credential, err := s.credential(i.Tenant, config)
		if err != nil {
			t.close()
			return gitLFSRemote{}, "upstream_credential_authority"
		}
		endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if err != nil {
			t.close()
			return gitLFSRemote{}, "upstream_authority_failure"
		}
		if n == 0 {
			t.origin = endpoint
		}
		t.delivery = append(t.delivery, endpoint)
	}
	return t, ""
}

func (t gitLFSRemote) close() {
	for _, endpoint := range t.delivery {
		endpoint.Close()
	}
}

// destination selects the approved authority with the most specific path
// that permits an action URL, as OCI deliveries are selected. Its own
// credential, and no other, goes with the request.
func (t gitLFSRemote) destination(raw string) *upstream.Endpoint {
	var selected *upstream.Endpoint
	priority := 0
	for _, endpoint := range t.delivery {
		if n := endpoint.RegistryDeliveryPriority(raw); n > priority {
			selected, priority = endpoint, n
		}
	}
	return selected
}

// object asks the remote's batch API for one object's download action, then
// fills the bytes it names. They commit only when they hash to the object ID
// and have the requested size.
func (t gitLFSRemote) object(ctx context.Context, oid string, size int64) store.RetrievalResult {
	request, err := json.Marshal(map[string]any{"operation": "download", "transfers": []string{"basic"},
		"objects": []gitLFSObject{{OID: oid, Size: size}}, "hash_algo": "sha256"}, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	response, err := t.origin.PostJSON(ctx, "objects/batch", request, gitLFSMedia)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, gitLFSBatchBytes+1))
	response.Body.Close()
	switch {
	case response.StatusCode >= 500:
		return store.RetrievalResult{Failure: "transient_upstream_failure"}
	case response.StatusCode != http.StatusOK:
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	case err != nil || len(body) > gitLFSBatchBytes:
		return store.RetrievalResult{Failure: "upstream_metadata_budget"}
	}
	var batch struct {
		Transfer string `json:"transfer"`
		HashAlgo string `json:"hash_algo"`
		Objects  []struct {
			OID     string `json:"oid"`
			Size    int64  `json:"size"`
			Actions map[string]struct {
				Href   string            `json:"href"`
				Header map[string]string `json:"header"`
			} `json:"actions"`
			Error *gitLFSObjectError `json:"error"`
		} `json:"objects"`
	}
	if json.Unmarshal(body, &batch) != nil || batch.Transfer != "" && batch.Transfer != "basic" || batch.HashAlgo != "" && batch.HashAlgo != "sha256" ||
		len(batch.Objects) != 1 || batch.Objects[0].OID != oid {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	described := batch.Objects[0]
	if described.Error != nil {
		if described.Error.Code == http.StatusNotFound || described.Error.Code == http.StatusGone {
			// The remote does not offer the object: remembered for the
			// negative cache lifetime.
			return store.RetrievalResult{Status: described.Error.Code, FreshSeconds: t.repo.Settings.Cache.NegativeSeconds}
		}
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	action, ok := described.Actions["download"]
	if described.Size != size || !ok || action.Href == "" {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	destination := t.destination(action.Href)
	if destination == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	header := http.Header{}
	for name, value := range action.Header {
		header[name] = []string{value}
	}
	transfer, err := destination.GetAction(ctx, action.Href, header)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer transfer.Body.Close()
	switch {
	case transfer.StatusCode >= 500:
		return store.RetrievalResult{Failure: "transient_upstream_failure"}
	case transfer.StatusCode != http.StatusOK:
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	case !cargoIdentityEncoding(transfer):
		return store.RetrievalResult{Failure: "unexpected_upstream_encoding"}
	case transfer.ContentLength >= 0 && transfer.ContentLength != size:
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, io.LimitReader(transfer.Body, size+1), oid, size)
	switch {
	case errors.Is(err, blob.ErrDigest), errors.Is(err, blob.ErrIntegrity), errors.Is(err, blob.ErrLength):
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	case errors.Is(err, blob.ErrLimit):
		return store.RetrievalResult{Failure: "upstream_object_budget"}
	case err != nil:
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	// An object ID names its bytes, so they never change: the repository's
	// own cache lifetimes apply, whatever the transfer's cache headers say.
	return store.RetrievalResult{Status: http.StatusOK, Object: &object, MediaType: store.GitLFSMedia,
		FreshSeconds: t.repo.Settings.Cache.FreshSeconds, StaleSeconds: t.repo.Settings.Cache.StaleSeconds}
}
