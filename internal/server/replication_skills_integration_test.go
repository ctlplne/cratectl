//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/skills"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock clawhub publishes two versions of a skill to a source tenant; a
// replica in another tenant pulls them, recomputing each version's files and
// fingerprint from its ZIP, and stock clawhub installs, updates, inspects and
// searches against the replica. The replica refuses publication, and a
// source denial of the newest version withdraws it, so latest falls back.
func TestReplicationPullsSkillsWithStockClawHub(t *testing.T) {
	replicationSkillsJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsSkillsWithStockClawHub(t *testing.T) {
	replicationSkillsJourney(t, false, true)
}

// The same journey with push replication.
func TestReplicationPushesSkillsWithStockClawHub(t *testing.T) {
	replicationSkillsJourney(t, true, false)
}

func replicationSkillsJourney(t *testing.T, push, installations bool) {
	p, done := newReplicationPairOn(t, "skills-replica", true, installations)
	defer done()
	p.pushMode = push
	const repo = "agent-skills"
	p.replicaRepositories(repo, store.SkillsFormat)
	source := newClawHub(t, p.base, p.caFile).user(p.sourceOwner, repo)
	// Published in order: latest names the most recent publication.
	for _, v := range [][2]string{{"1.0.0", "sunny"}, {"1.1.0", "rain"}} {
		if out, err := source.run("skill", "publish", skillFolder(t, "weather", v[0], v[1]), "--slug", "weather", "--name", "Weather", "--version", v[0]); err != nil {
			t.Fatal("publish", v[0], err, out)
		}
	}
	if got := p.sync(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	replica := newClawHub(t, p.rbase, p.caFile)
	reader := replica.user(p.replicaReader, repo)
	reader.must("install", "weather", "--version", "1.0.0")
	updated := reader.must("update", "weather")
	if got := reader.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
		detail := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/skills/"+repo+"/api/v1/skills/weather", "")
		t.Fatal("update from the replica", got, updated, detail.Code, detail.Body.String())
	}
	if out := reader.must("inspect", "weather", "--versions"); !strings.Contains(out, "1.0.0") || !strings.Contains(out, "1.1.0") {
		t.Fatal("inspect the replica", out)
	}
	if out := reader.must("search", "weather"); !strings.Contains(out, "weather") {
		t.Fatal("search the replica", out)
	}
	admin := replica.user(p.replicaAdmin, repo)
	if out, err := admin.run("skill", "publish", skillFolder(t, "weather", "2.0.0", "replica"), "--slug", "weather", "--name", "Weather", "--version", "2.0.0"); err == nil {
		t.Fatal("published to a replica", out)
	}

	// A source denial of 1.1.0 withdraws it from the replica.
	path := skills.PackagePath("weather", "1.1.0")
	digest := p.artifacts(repo)[path]
	if digest == "" {
		t.Fatal("source holds no 1.1.0", p.artifacts(repo))
	}
	p.deny(repo, path, digest)
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	fresh := replica.user(p.replicaReader, repo)
	if out, err := fresh.run("install", "weather", "--version", "1.1.0"); err == nil {
		t.Fatal("installed a version withdrawn at the source", out)
	}
	fresh.must("install", "weather")
	if got := fresh.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("latest did not fall back at the replica", got)
	}
}
