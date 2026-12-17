//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// A noarch application and the linux-64 package it depends on are published
// to a source tenant's Conda channel; a replica in another tenant pulls them,
// and the pinned stock micromamba searches the replica channel and downloads
// the application's exact dependency graph from it. The replica refuses
// publication, and a source denial removes the dependency from the replica's
// channel index.
func TestReplicationPullsCondaPackagesWithStockMicromamba(t *testing.T) {
	replicationCondaJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsCondaPackagesWithStockMicromamba(t *testing.T) {
	replicationCondaJourney(t, true)
}

func replicationCondaJourney(t *testing.T, installations bool) {
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if client == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	p, done := newReplicationPairOn(t, "conda-replica", false, installations)
	defer done()
	const repo = "channel"
	p.repositories(repo, "conda")
	const app = "noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2"
	const dependency = "linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2"
	archives := map[string][]byte{app: mustRead(t, "../conda/testdata/cratectl-conda-valid.tar.bz2"),
		dependency: mustRead(t, "../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")}
	for path, raw := range archives {
		if w := nugetHTTP(t, p.s, p.sourceOwner, http.MethodPut, "/conda/"+repo+"/"+path, raw, ""); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	appCoordinate, ok1 := conda.ParsePath(app)
	coordinate, ok2 := conda.ParsePath(dependency)
	if !ok1 || !ok2 {
		t.Fatal("fixture coordinates")
	}
	channel := p.rbase + "/conda/" + repo + "/"
	requests := make(chan string, 1)
	stockCondaProxySearch(t, client, p.replicaReader, channel, coordinate, crypt.Digest(archives[dependency]), appCoordinate,
		map[string]string{coordinate.FileName(): crypt.Digest(archives[dependency]), appCoordinate.FileName(): crypt.Digest(archives[app])}, requests)
	if w := nugetHTTP(t, p.rs, p.replicaAdmin, http.MethodPut, "/conda/"+repo+"/linux-64/extra-1.0.0-h0_0.tar.bz2", archives[dependency], ""); w.Code != 405 {
		t.Fatal("publish to a replica", w.Code, w.Body.String())
	}

	// A source denial removes the dependency from the replica's index.
	p.deny(repo, dependency, crypt.Digest(archives[dependency]))
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if w := nugetHTTP(t, p.rs, p.replicaReader, http.MethodGet, "/conda/"+repo+"/linux-64/repodata.json", nil, ""); w.Code != 200 ||
		strings.Contains(w.Body.String(), coordinate.FileName()) {
		t.Fatal("replica index still lists a dependency withdrawn at the source", w.Code)
	}
}
