// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// getDelivery fetches an archive URL that a proxy's admitted metadata names,
// following at most s.OCIDeliveryRedirects redirects. The URL and every hop
// must lie inside the repository's configured upstream or one of its download
// sources; the most specific by path is used, and it carries that source's own
// credential and no other. A hop with a query, such as a signed download
// URL, is admitted only by a source that allows signed queries. The returned
// release closes every source's connections.
func (s *Server) getDelivery(ctx context.Context, i store.Identity, repo store.Repository, raw string, validators http.Header) (*http.Response, func(), error) {
	endpoints, release, err := s.deliverySources(i, repo)
	if err != nil {
		return nil, func() {}, err
	}
	response, err := deliveryFetch(ctx, endpoints, raw, validators)
	if err == nil {
		response, err = s.followDelivery(ctx, endpoints, response, validators)
	}
	if err != nil {
		release()
		return nil, func() {}, err
	}
	return response, release, nil
}

// deliverySources opens the repository's configured upstream and download
// sources, each with its own credential.
func (s *Server) deliverySources(i store.Identity, repo store.Repository) ([]*upstream.Endpoint, func(), error) {
	if repo.Settings.Upstream == nil {
		return nil, func() {}, upstream.ErrDestination
	}
	var endpoints []*upstream.Endpoint
	release := func() {
		for _, endpoint := range endpoints {
			endpoint.Close()
		}
	}
	for _, config := range append([]upstream.Config{*repo.Settings.Upstream}, repo.Settings.DownloadSources...) {
		credential, err := s.credential(i.Tenant, config)
		if err != nil {
			release()
			return nil, func() {}, upstream.ErrDestination
		}
		endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if err != nil {
			release()
			return nil, func() {}, err
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, release, nil
}

// deliveryFetch reads raw from the most specific source admitting it.
func deliveryFetch(ctx context.Context, endpoints []*upstream.Endpoint, raw string, validators http.Header) (*http.Response, error) {
	var selected *upstream.Endpoint
	priority := 0
	for _, endpoint := range endpoints {
		if n := endpoint.RegistryDeliveryPriority(raw); n > priority {
			selected, priority = endpoint, n
		}
	}
	if selected == nil {
		return nil, upstream.ErrDestination
	}
	return selected.GetRegistryDelivery(ctx, raw, validators)
}

// followDelivery follows a redirect response through the configured sources,
// at most s.OCIDeliveryRedirects hops, closing each redirect's body.
func (s *Server) followDelivery(ctx context.Context, endpoints []*upstream.Endpoint, response *http.Response, validators http.Header) (*http.Response, error) {
	var err error
	for redirects := 0; ociDeliveryRedirect(response.StatusCode); redirects++ {
		next, locationErr := ociDeliveryLocation(response, redirects, s.OCIDeliveryRedirects, s.OCIDeliveryLimits.URLBytes)
		response.Body.Close()
		if locationErr != nil {
			return nil, locationErr
		}
		if response, err = deliveryFetch(ctx, endpoints, next, validators); err != nil {
			return nil, err
		}
	}
	return response, nil
}
