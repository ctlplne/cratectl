// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strconv"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func TestGoSourcesShareConnectionsOnlyWithinTheSameTrust(t *testing.T) {
	config := upstream.Config{URL: "https://modules.example.test/", Networks: []string{"192.0.2.0/24"}, CredentialRef: "origin"}
	s := New(nil, nil, "")
	s.UpstreamCredentials = map[string]UpstreamCredential{"one/origin": {AllowedURL: config.URL, Value: "first"}, "two/origin": {AllowedURL: config.URL, Value: "first"}}
	open := func(tenant string, c upstream.Config) *upstream.Endpoint {
		t.Helper()
		endpoint, err := s.goSource(store.Identity{Tenant: tenant}, c)
		if err != nil {
			t.Fatal(err)
		}
		return endpoint
	}
	first := open("one", config)
	if open("one", config) != first {
		t.Fatal("the same source was opened twice")
	}
	if open("two", config) == first {
		t.Fatal("two tenants share a connection")
	}
	narrower := config
	narrower.Networks = []string{"192.0.2.1/32"}
	if open("one", narrower) == first {
		t.Fatal("changed networks met an old connection")
	}
	s.UpstreamCredentials["one/origin"] = UpstreamCredential{AllowedURL: config.URL, Value: "second"}
	if open("one", config) == first {
		t.Fatal("a changed credential met an old connection")
	}
	delete(s.UpstreamCredentials, "one/origin")
	if _, err := s.goSource(store.Identity{Tenant: "one"}, config); err == nil {
		t.Fatal("a withdrawn credential still opens the source")
	}

	var pool goSources
	now := time.Now()
	for n := range 3 * goSourceLimit {
		if _, err := pool.get(strconv.Itoa(n), now, func() (*upstream.Endpoint, error) { return upstream.New(config, "") }); err != nil {
			t.Fatal(err)
		}
		if len(pool.open) > goSourceLimit {
			t.Fatal("the pool grew to", len(pool.open))
		}
	}
	if _, err := pool.get("later", now.Add(goSourceIdle+time.Second), func() (*upstream.Endpoint, error) { return upstream.New(config, "") }); err != nil || len(pool.open) != 1 {
		t.Fatal("idle sources stayed", len(pool.open), err)
	}
}

func TestGoTileCacheIsBounded(t *testing.T) {
	var c goTileCache
	for n := range 3 * goTileLimit {
		c.add(map[string][]byte{strconv.Itoa(n): {1}})
		if len(c.tiles) > goTileLimit {
			t.Fatal("the cache grew to", len(c.tiles))
		}
	}
	if c.get(strconv.Itoa(3*goTileLimit-1)) == nil || c.get("0") != nil {
		t.Fatal("the cache kept the wrong tiles")
	}
}
