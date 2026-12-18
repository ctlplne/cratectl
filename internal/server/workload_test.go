// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Key discovery for a policy without networks reaches public addresses only,
// as a public issuer needs, even when the server allows private networks; a
// policy's own networks stay within the server's private networks.
func TestWorkloadDiscoveryReachesPublicIssuersWithoutNetworks(t *testing.T) {
	s := &Server{PrivateUpstreamNetworks: []string{"127.0.0.0/8"}}
	networks, private := s.workloadDiscoveryNetworks(store.WorkloadPolicy{Issuer: "https://token.actions.githubusercontent.com", DiscoverKeys: true})
	if !slices.Equal(networks, []string{"0.0.0.0/0", "::/0"}) || len(private) != 0 {
		t.Fatal("a policy without networks", networks, private)
	}
	networks, private = s.workloadDiscoveryNetworks(store.WorkloadPolicy{Issuer: "https://issuer.example.test", DiscoverKeys: true, Networks: []string{"127.0.0.1/32"}})
	if !slices.Equal(networks, []string{"127.0.0.1/32"}) || !slices.Equal(private, s.PrivateUpstreamNetworks) {
		t.Fatal("a policy with networks", networks, private)
	}
	// Without networks a loopback issuer is refused before any connection,
	// although the server allows loopback for named networks.
	_, err := s.discoverWorkloadKeys(context.Background(), store.WorkloadPolicy{Issuer: "https://127.0.0.1:38443", DiscoverKeys: true}, false)
	if !errors.Is(err, upstream.ErrDestination) {
		t.Fatal("discovery reached a loopback issuer without networks", err)
	}
}
