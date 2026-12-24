// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// goSources keeps the connections to module proxies and checksum databases
// between requests. Resolving one module graph takes hundreds of small reads,
// and a new connection took longer than most of them. A connection is shared
// only by requests of one tenant with the same address, networks and
// credential, so a changed setting or credential never meets an old one.
type goSources struct {
	sync.Mutex
	open map[string]*goSource
}

type goSource struct {
	endpoint *upstream.Endpoint
	used     time.Time
}

const (
	goSourceLimit = 64
	goSourceIdle  = 2 * time.Minute
	// goSourceConnections is per source. One fetch alone used to have two.
	goSourceConnections = 8
)

func (s *Server) goSource(i store.Identity, config upstream.Config) (*upstream.Endpoint, error) {
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return nil, err
	}
	key, err := json.Marshal([]any{i.Tenant, config, credential, s.PrivateUpstreamNetworks})
	if err != nil {
		return nil, err
	}
	return s.goSources.get(string(key), time.Now(), func() (*upstream.Endpoint, error) {
		endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if err == nil {
			endpoint.KeepConnections(goSourceConnections)
		}
		return endpoint, err
	})
}

func (p *goSources) get(key string, now time.Time, open func() (*upstream.Endpoint, error)) (*upstream.Endpoint, error) {
	p.Lock()
	defer p.Unlock()
	if source := p.open[key]; source != nil {
		source.used = now
		return source.endpoint, nil
	}
	endpoint, err := open()
	if err != nil {
		return nil, err
	}
	for name, source := range p.open {
		// Closing ends idle connections only. A read in progress finishes.
		if now.Sub(source.used) > goSourceIdle || len(p.open) >= goSourceLimit {
			source.endpoint.Close()
			delete(p.open, name)
		}
	}
	if p.open == nil {
		p.open = map[string]*goSource{}
	}
	p.open[key] = &goSource{endpoint: endpoint, used: now}
	return endpoint, nil
}
