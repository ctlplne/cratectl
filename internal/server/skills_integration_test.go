//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/skills"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// clawHub runs the pinned stock ClawHub CLI against cratectl Skills
// repositories, each user with a private home and configuration.
type clawHub struct {
	t         *testing.T
	node, cli string
	base, ca  string
}

func newClawHub(t *testing.T, base, ca string) clawHub {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run clawhub; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	cli := filepath.Join(root, ".cache/cratectl-clawhub-0.28.0/node_modules/clawhub/bin/clawdhub.js")
	if _, err := os.Stat(cli); err != nil {
		t.Fatal("stock clawhub 0.28.0 is required at", cli, err)
	}
	return clawHub{t: t, node: node, cli: cli, base: base, ca: ca}
}

// user signs one actor in to one repository with a cratectl token.
type clawUser struct {
	c              clawHub
	home, registry string
}

func (c clawHub) user(token, repo string) clawUser {
	c.t.Helper()
	u := clawUser{c: c, home: c.t.TempDir(), registry: c.base + "/skills/" + repo}
	if err := os.MkdirAll(filepath.Join(u.home, "work"), 0o700); err != nil {
		c.t.Fatal(err)
	}
	if out, err := u.run("login", "--token", token, "--no-browser"); err != nil {
		c.t.Fatal("clawhub login", err, out)
	}
	return u
}

func (u clawUser) run(args ...string) (string, error) {
	cmd := exec.Command(u.c.node, append([]string{u.c.cli, "--no-input", "--registry", u.registry, "--workdir", filepath.Join(u.home, "work")}, args...)...)
	cmd.Env = []string{"PATH=" + filepath.Dir(u.c.node) + ":/usr/bin:/bin", "HOME=" + u.home, "XDG_CONFIG_HOME=" + filepath.Join(u.home, ".config"),
		"CLAWHUB_CONFIG_PATH=" + filepath.Join(u.home, "clawhub.json"), "CLAWHUB_DISABLE_TELEMETRY=1", "NO_COLOR=1", "NO_PROXY=*", "no_proxy=*"}
	if u.c.ca != "" {
		cmd.Env = append(cmd.Env, "NODE_EXTRA_CA_CERTS="+u.c.ca)
	}
	cmd.Dir = u.home
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (u clawUser) must(args ...string) string {
	u.c.t.Helper()
	out, err := u.run(args...)
	if err != nil {
		u.c.t.Fatal("clawhub", args, err, out)
	}
	return out
}

func (u clawUser) installed(slug, file string) string {
	u.c.t.Helper()
	data, err := os.ReadFile(filepath.Join(u.home, "work", "skills", slug, file))
	if err != nil {
		u.c.t.Fatal(err)
	}
	return string(data)
}

// skillFolder writes a skill whose script prints body; cratectl stores the
// script and never runs it.
func skillFolder(t *testing.T, name, version, body string) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), name)
	for path, content := range map[string]string{
		"SKILL.md":             "---\nname: " + name + "\ndescription: Forecasts for " + name + ".\nversion: " + version + "\n---\n# " + name + "\n\nRun scripts/forecast.sh CITY.\n",
		"scripts/forecast.sh":  "#!/bin/sh\necho '" + body + "'\n",
		"references/Units.md":  "Celsius\n",
		"references/api-v2.md": "GET /forecast\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, path)), 0o755); err != nil || os.WriteFile(filepath.Join(folder, path), []byte(content), 0o644) != nil {
			t.Fatal("skill fixture", err)
		}
	}
	return folder
}

// A release of a skill: stock ClawHub publishes two versions of a skill to a
// hosted build repository over TLS. Before promotion a consumer cannot
// install it from the stage. A release of the first version, approved and
// promoted, records it there with its owner, and ClawHub installs exactly
// it; another writer then cannot publish the slug at the stage. A skill
// whose slug the stage already gives to another owner is refused at
// promotion.
func TestReleasesPromoteSkillsWithStockClawHub(t *testing.T) {
	const builds, prod = "skills-builds", "skills-prod"
	f, done := newReleaseFixtureWith(t, "skills-releases", store.SkillsFormat, builds, prod, true)
	defer done()
	hub := newClawHub(t, f.p.base, f.p.caFile)
	publisher := hub.user(f.builder, builds)
	for _, v := range [][2]string{{"1.0.0", "sunny"}, {"1.1.0", "rain"}} {
		if out, err := publisher.run("skill", "publish", skillFolder(t, "weather", v[0], v[1]), "--slug", "weather", "--name", "Weather", "--version", v[0]); err != nil {
			t.Fatal("publish to the build repository", v[0], err, out)
		}
	}
	if out, err := hub.user(f.reader, prod).run("install", "weather"); err == nil {
		t.Fatal("clawhub installed the skill from the stage before promotion", out)
	}
	if created := f.release("weather", "1.0.0", skills.PackagePath("weather", "1.0.0")); len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("weather", "1.0.0")
	consumer := hub.user(f.reader, prod)
	consumer.must("install", "weather")
	if got := consumer.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("clawhub install from the stage after promotion", got)
	}
	// The slug's owner at the stage is the builder, its owner at the source.
	if out, err := hub.user(f.qa, prod).run("skill", "publish", skillFolder(t, "weather", "9.0.0", "hijack"), "--slug", "weather", "--name", "Weather", "--version", "9.0.0"); err == nil {
		t.Fatal("another writer published the promoted slug at the stage", out)
	}
	// A slug the stage already gives to another owner keeps its owner.
	if out, err := hub.user(f.qa, prod).run("skill", "publish", skillFolder(t, "news", "0.9.0", "local"), "--slug", "news", "--name", "News", "--version", "0.9.0"); err != nil {
		t.Fatal("publish at the stage", err, out)
	}
	if out, err := publisher.run("skill", "publish", skillFolder(t, "news", "1.0.0", "built"), "--slug", "news", "--name", "News", "--version", "1.0.0"); err != nil {
		t.Fatal("publish to the build repository", err, out)
	}
	f.release("news", "1.0.0", skills.PackagePath("news", "1.0.0"))
	if code, out := f.call(f.qa, "POST", "/api/v1/releases/news/1.0.0/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
		t.Fatal("approve", code, out)
	}
	if code, out := f.call(f.builder, "POST", "/api/v1/releases/news/1.0.0/promote", `{"stage": "prod"}`); code != 409 || !strings.Contains(out, "release_conflict") || !strings.Contains(out, "another owner") {
		t.Fatal("promotion over another owner's slug", code, out)
	}
}

// Hosted Skills repositories with the stock ClawHub CLI 0.28.0 over TLS: a
// publisher's skill is assembled from its uploaded files into one
// deterministic ZIP; a consumer installs it and updates it to a new version,
// which ClawHub accepts only because cratectl's fingerprint of the
// installed files matches the client's; search and inspect find it; another
// writer cannot publish the owner's slug and a version cannot be replaced;
// an ungranted reader of a restricted repository is refused until granted;
// delete and undelete of one version and of the whole skill change what
// installs; a denied version is refused; and a group serves each slug from
// the member that owns it.
func TestSkillsRepositoriesWithStockClawHub(t *testing.T) {
	p, done := newReplicationPairWith(t, "skills-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "skills-a", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "skills-b", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "skills-private", Format: store.SkillsFormat, Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "skills-all", Format: store.SkillsFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"skills-a", "skills-b"}}})
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	claw := newClawHub(t, p.base, p.caFile)
	publisherToken, intruderToken, consumerToken := provision("skill-publisher", "writer"), provision("skill-intruder", "writer"), provision("skill-consumer", "reader")
	publisher, consumer := claw.user(publisherToken, "skills-a"), claw.user(consumerToken, "skills-a")
	if out := publisher.must("whoami"); !strings.Contains(out, "skill-publisher") {
		t.Fatal("whoami", out)
	}

	// Publish, install, then update to a new version.
	publish := func(u clawUser, folder, version string, extra ...string) (string, error) {
		return u.run(append([]string{"skill", "publish", folder, "--slug", "weather", "--name", "Weather", "--version", version, "--changelog", "Forecast " + version}, extra...)...)
	}
	if out, err := publish(publisher, skillFolder(t, "weather", "1.0.0", "sunny"), "1.0.0"); err != nil {
		t.Fatal("publish 1.0.0", err, out)
	}
	consumer.must("install", "weather")
	if got := consumer.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("installed 1.0.0", got)
	}
	if out, err := publish(publisher, skillFolder(t, "weather", "1.1.0", "rain"), "1.1.0"); err != nil {
		t.Fatal("publish 1.1.0", err, out)
	}
	consumer.must("update", "weather")
	if got := consumer.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
		t.Fatal("updated to 1.1.0", got)
	}
	var lock struct {
		Skills map[string]struct{ Version string } `json:"skills"`
	}
	raw, _ := os.ReadFile(filepath.Join(consumer.home, "work", ".clawhub", "lock.json"))
	if json.Unmarshal(raw, &lock) != nil || lock.Skills["weather"].Version != "1.1.0" {
		t.Fatal("lockfile", string(raw))
	}

	// The stored version is one deterministic ZIP of exactly the published files.
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	w := mavenHTTP(t, p.s, consumerToken, "GET", "/skills/skills-a/api/v1/download?slug=weather&version=1.0.0", "")
	files, front, err := skills.Inspect(context.Background(), strings.NewReader(w.Body.String()), int64(w.Body.Len()))
	if w.Code != 200 || err != nil || len(files) != 4 || front.Name != "weather" || front.Version != "1.0.0" {
		t.Fatal("stored archive", w.Code, err, files, front)
	}
	if again := mavenHTTP(t, p.s, consumerToken, "GET", "/skills/skills-a/api/v1/download?slug=weather&version=1.0.0", ""); again.Body.String() != w.Body.String() {
		t.Fatal("download bytes changed")
	}

	// Search and inspect.
	if out := consumer.must("search", "weath"); !strings.Contains(out, "weather") {
		t.Fatal("search", out)
	}
	if out := consumer.must("inspect", "weather", "--versions"); !strings.Contains(out, "1.1.0") || !strings.Contains(out, "1.0.0") {
		t.Fatal("inspect", out)
	}

	// Ownership and immutability.
	intruder := claw.user(intruderToken, "skills-a")
	if out, err := publish(intruder, skillFolder(t, "weather", "1.2.0", "hail"), "1.2.0"); err == nil || !strings.Contains(out, "owner") {
		t.Fatal("another writer published the owner's slug", err, out)
	}
	if out, err := publish(publisher, skillFolder(t, "weather", "1.1.0", "fog"), "1.1.0"); err == nil {
		t.Fatal("a published version was replaced", out)
	}

	// A restricted repository refuses an ungranted reader until granted.
	admin := claw.user(p.sourceOwner, "skills-private")
	if out, err := admin.run("skill", "publish", skillFolder(t, "tides", "1.0.0", "high tide"), "--slug", "tides", "--name", "Tides", "--version", "1.0.0"); err != nil {
		t.Fatal("publish to the restricted repository", err, out)
	}
	private := clawUser{c: claw, home: t.TempDir(), registry: claw.base + "/skills/skills-private"}
	os.MkdirAll(filepath.Join(private.home, "work"), 0o700)
	if out, err := private.run("login", "--token", consumerToken, "--no-browser"); err == nil {
		t.Fatal("an ungranted reader signed in to a restricted repository", out)
	}
	if w := mavenHTTP(t, p.s, consumerToken, "GET", "/skills/skills-private/api/v1/download?slug=tides&version=1.0.0", ""); w.Code == 200 {
		t.Fatal("an ungranted reader downloaded from a restricted repository")
	}
	if w := api("PUT", "/api/v1/repositories/skills-private/grants", map[string]any{"actor": "skill-consumer", "read": true, "write": false}, "skills-grant"); w.Code != 200 {
		t.Fatal("grant", w.Code, w.Body.String())
	}
	private.must("login", "--token", consumerToken, "--no-browser")
	private.must("install", "tides")
	if got := private.installed("tides", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'high tide'\n" {
		t.Fatal("granted install", got)
	}

	// Delete and undelete one version, then the whole skill.
	fresh := func() clawUser {
		u := claw.user(consumerToken, "skills-a")
		return u
	}
	publisher.must("delete", "weather", "--version", "1.0.0", "--yes")
	if out, err := fresh().run("install", "weather", "--version", "1.0.0"); err == nil {
		t.Fatal("installed a deleted version", out)
	}
	publisher.must("undelete", "weather", "--version", "1.0.0", "--yes")
	if u := fresh(); u.must("install", "weather", "--version", "1.0.0") == "" || u.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("restored version")
	}
	publisher.must("delete", "weather", "--yes")
	if out, err := fresh().run("install", "weather"); err == nil {
		t.Fatal("installed a deleted skill", out)
	}
	publisher.must("undelete", "weather", "--yes")
	fresh().must("install", "weather")

	// A denied version is refused while the others still install.
	digest := ""
	for _, entry := range []string{skills.PackagePath("weather", "1.1.0")} {
		state := api("GET", "/api/v1/repositories/skills-a/artifacts/lifecycle?path="+url.QueryEscape(entry), nil, "")
		var current struct {
			Digest string `json:"digest"`
		}
		if json.Unmarshal(state.Body.Bytes(), &current) != nil || current.Digest == "" {
			t.Fatal("state", state.Code, state.Body.String())
		}
		digest = current.Digest
	}
	if w := api("PUT", "/api/v1/repositories/skills-a/decisions", map[string]any{"path": skills.PackagePath("weather", "1.1.0"), "digest": digest, "decision": "denied"}, "skills-deny"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	if out, err := fresh().run("install", "weather", "--version", "1.1.0"); err == nil {
		t.Fatal("installed a denied version", out)
	}
	if u := fresh(); u.must("install", "weather") == "" || u.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("latest did not fall back past the denied version")
	}

	// Retention keeps each skill's newest version; a retired version can be
	// restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "skills-retained", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	keeper := claw.user(p.sourceOwner, "skills-retained")
	for _, v := range [][2]string{{"1.0.0", "one"}, {"1.1.0", "two"}, {"2.0.0", "three"}} {
		if out, err := keeper.run("skill", "publish", skillFolder(t, "almanac", v[0], v[1]), "--slug", "almanac", "--name", "Almanac", "--version", v[0]); err != nil {
			t.Fatal("publish almanac", v[0], err, out)
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "skills-retained", 1)
	if progress["retired"] != int64(2) || items[skills.PackagePath("almanac", "2.0.0")].Status != "newest" {
		t.Fatal("skill retention", progress, items)
	}
	retained := func() clawUser { return claw.user(consumerToken, "skills-retained") }
	if u := retained(); u.must("install", "almanac") == "" || u.installed("almanac", "scripts/forecast.sh") != "#!/bin/sh\necho 'three'\n" {
		t.Fatal("the newest version after retention")
	}
	if out, err := retained().run("install", "almanac", "--version", "1.1.0"); err == nil {
		t.Fatal("installed a retired version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "skills-retained", items[skills.PackagePath("almanac", "1.1.0")])
	if u := retained(); u.must("install", "almanac", "--version", "1.1.0") == "" || u.installed("almanac", "scripts/forecast.sh") != "#!/bin/sh\necho 'two'\n" {
		t.Fatal("a restored version")
	}

	// A revoked credential stops working at once.
	revocable, revoke := issuedReader(t, p.s, p.sourceOwner, "skills-revocable")
	holder := claw.user(revocable, "skills-a")
	holder.must("install", "weather")
	revoke()
	if out, err := holder.run("install", "weather", "--force"); err == nil {
		t.Fatal("a revoked credential installed a skill", out)
	}

	// The same repository and slug in another tenant are separate.
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "skills-a", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	neighbour := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaAdmin, "skills-a")
	if out, err := neighbour.run("skill", "publish", skillFolder(t, "weather", "1.0.0", "other tenant"), "--slug", "weather", "--name", "Weather", "--version", "1.0.0"); err != nil {
		t.Fatal("publish in the other tenant", err, out)
	}
	neighbour.must("install", "weather", "--version", "1.0.0")
	if u := fresh(); neighbour.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'other tenant'\n" ||
		u.must("install", "weather", "--version", "1.0.0") == "" || u.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'sunny'\n" {
		t.Fatal("tenants share a skill")
	}

	// A group serves each slug from the member that owns it.
	other := claw.user(publisherToken, "skills-b")
	if out, err := other.run("skill", "publish", skillFolder(t, "weather", "9.0.0", "from b"), "--slug", "weather", "--name", "Weather", "--version", "9.0.0"); err != nil {
		t.Fatal("publish to the second member", err, out)
	}
	if out, err := other.run("skill", "publish", skillFolder(t, "currents", "1.0.0", "currents"), "--slug", "currents", "--name", "Currents", "--version", "1.0.0"); err != nil {
		t.Fatal("publish currents", err, out)
	}
	grouped := claw.user(consumerToken, "skills-all")
	grouped.must("install", "weather")
	grouped.must("install", "currents")
	if grouped.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'sunny'\n" || grouped.installed("currents", "scripts/forecast.sh") != "#!/bin/sh\necho 'currents'\n" {
		t.Fatal("group resolution")
	}
	if out := grouped.must("search", "e"); !strings.Contains(out, "weather") || !strings.Contains(out, "currents") {
		t.Fatal("group search", out)
	}
	if out, err := grouped.run("skill", "publish", skillFolder(t, "gusts", "1.0.0", "gusts"), "--slug", "gusts", "--name", "Gusts", "--version", "1.0.0"); err == nil {
		t.Fatal("published through a group", out)
	}
}

// A Skills proxy in another tenant serves a hosted repository with stock
// clawhub 0.28.0: each version's ZIP is fetched once, inspected and checked
// against the fingerprint the remote states; latest follows the remote; a
// proxy that keeps nothing fresh revalidates and, with its source offline,
// serves its stale window; a local denial withdraws a cached version; and
// the proxy refuses publication.
func TestSkillsProxyWithStockClawHub(t *testing.T) {
	p, done := newReplicationPairWith(t, "skills-proxy-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "skills-up", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	feed := provisionReader(t, p, "skills-feed")
	p.rs.UpstreamCredentials[p.replica.Tenant+"/source-skills"] = UpstreamCredential{Value: feed, AllowedURL: p.base + "/skills/"}
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "skills-proxy", Format: store.SkillsFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + "/skills/skills-up/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-skills"},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	claw := newClawHub(t, p.base, p.caFile)
	source := claw.user(p.sourceOwner, "skills-up")
	publish := func(version, body string) {
		t.Helper()
		if out, err := source.run("skill", "publish", skillFolder(t, "weather", version, body), "--slug", "weather", "--name", "Weather", "--version", version); err != nil {
			t.Fatal("publish upstream", version, err, out)
		}
	}
	publish("1.0.0", "sunny")
	publish("1.1.0", "rain")
	proxied := func() clawUser {
		return clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaReader, "skills-proxy")
	}
	reader := proxied()
	reader.must("install", "weather", "--version", "1.0.0")
	reader.must("update", "weather")
	if got := reader.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
		t.Fatal("update through the proxy", got)
	}
	if out := reader.must("inspect", "weather", "--versions"); !strings.Contains(out, "1.0.0") || !strings.Contains(out, "1.1.0") {
		t.Fatal("inspect through the proxy", out)
	}
	if out := reader.must("search", "weath"); !strings.Contains(out, "weather") {
		t.Fatal("search the proxy's catalogs", out)
	}
	upstreamZip := mavenHTTP(t, p.s, feed, "GET", "/skills/skills-up/api/v1/download?slug=weather&version=1.1.0", "")
	proxyZip := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/skills/skills-proxy/api/v1/download?slug=weather&version=1.1.0", "")
	if upstreamZip.Code != 200 || proxyZip.Code != 200 || proxyZip.Body.String() != upstreamZip.Body.String() {
		t.Fatal("the proxy changed the archive", upstreamZip.Code, proxyZip.Code)
	}
	admin := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaAdmin, "skills-proxy")
	if out, err := admin.run("skill", "publish", skillFolder(t, "weather", "9.0.0", "local"), "--slug", "weather", "--name", "Weather", "--version", "9.0.0"); err == nil {
		t.Fatal("published to a proxy", out)
	}
	// A proxy that keeps nothing fresh installs from revalidated metadata,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "skills-proxy", func(name string) {
		u := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaReader, name)
		u.must("install", "weather", "--version", "1.1.0")
		if got := u.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
			t.Fatal("install through a never-fresh proxy", name, got)
		}
	})

	// latest follows the remote once the catalog refreshes.
	publish("1.2.0", "hail")
	time.Sleep(1500 * time.Millisecond)
	if u := proxied(); u.must("install", "weather") == "" || u.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'hail'\n" {
		t.Fatal("the proxy did not follow latest")
	}

	// A local denial withdraws the cached version; latest falls back.
	api := lifecycleHTTP(t, p.rs, p.replicaAdmin)
	digest := ""
	state := api("GET", "/api/v1/repositories/skills-proxy/artifacts/lifecycle?path="+url.QueryEscape(skills.PackagePath("weather", "1.2.0")), nil, "")
	var current struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(state.Body.Bytes(), &current) != nil || current.Digest == "" {
		t.Fatal("cached state", state.Code, state.Body.String())
	}
	digest = current.Digest
	if w := api("PUT", "/api/v1/repositories/skills-proxy/decisions", map[string]any{"path": skills.PackagePath("weather", "1.2.0"), "digest": digest, "decision": "denied"}, "skills-proxy-deny"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	if out, err := proxied().run("install", "weather", "--version", "1.2.0"); err == nil {
		t.Fatal("installed a denied cached version", out)
	}
	if u := proxied(); u.must("install", "weather") == "" || u.installed("weather", "scripts/forecast.sh") != "#!/bin/sh\necho 'rain'\n" {
		t.Fatal("latest did not fall back past the denied version")
	}

	// A remote whose download redirects to a signed storage URL, as hosted
	// registries backed by object storage do: the proxy follows the redirect
	// only to a configured download source that allows signed queries, and
	// sends that source no credential of the remote's.
	var stored, leaked atomic.Int64
	intercept := func(w http.ResponseWriter, r *http.Request) bool {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/redirect-skills/"); ok {
			if rest == "api/v1/download" {
				query := r.URL.Query()
				http.Redirect(w, r, p.base+"/signed-store/"+query.Get("slug")+"-"+query.Get("version")+".zip?token=cratectl-signed", http.StatusFound)
				return true
			}
			forwarded := r.Clone(r.Context())
			forwarded.URL.Path, forwarded.URL.RawPath, forwarded.RequestURI = "/skills/skills-up/"+rest, "", ""
			p.s.ServeHTTP(w, forwarded)
			return true
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, "/signed-store/"); ok {
			if r.Header.Get("Authorization") != "" {
				leaked.Add(1)
			}
			name, okName := strings.CutSuffix(rest, ".zip")
			slug, version, okVersion := strings.Cut(name, "-")
			if !okName || !okVersion || r.URL.RawQuery != "token=cratectl-signed" {
				w.WriteHeader(http.StatusForbidden)
				return true
			}
			stored.Add(1)
			archive := mavenHTTP(t, p.s, feed, "GET", "/skills/skills-up/api/v1/download?slug="+slug+"&version="+version, "")
			w.Header().Set("Content-Type", "application/zip")
			w.WriteHeader(archive.Code)
			_, _ = w.Write(archive.Body.Bytes())
			return true
		}
		return false
	}
	p.intercept.Store(&intercept)
	defer p.intercept.Store(nil)
	p.rs.UpstreamCredentials[p.replica.Tenant+"/redirect-skills"] = UpstreamCredential{Value: feed, AllowedURL: p.base + "/redirect-skills/"}
	for name, signed := range map[string]bool{"skills-redirect": true, "skills-redirect-unsigned": false} {
		mavenRepositories(t, p.rs, p.replica, store.Repository{Name: name, Format: store.SkillsFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream:        &upstream.Config{URL: p.base + "/redirect-skills/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "redirect-skills"},
			DownloadSources: []upstream.Config{{URL: p.base + "/signed-store/", Networks: p.rs.PrivateUpstreamNetworks, AllowSignedQuery: signed}},
			Cache:           store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	}
	redirected := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaReader, "skills-redirect")
	redirected.must("install", "weather", "--version", "1.1.0")
	if got := redirected.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'rain'\n" {
		t.Fatal("install through a redirecting remote", got)
	}
	if stored.Load() != 1 || leaked.Load() != 0 {
		t.Fatal("the signed store was read", stored.Load(), "times with", leaked.Load(), "credentials")
	}
	unsigned := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}.user(p.replicaReader, "skills-redirect-unsigned")
	if out, err := unsigned.run("install", "weather", "--version", "1.1.0"); err == nil {
		t.Fatal("installed through a redirect to a source that refuses signed queries", out)
	}
	if stored.Load() != 1 {
		t.Fatal("the unsigned proxy read the signed store", stored.Load())
	}
}

// Stock clawhub 0.28.0 installs a skill from the public ClawHub registry
// (https://clawhub.ai) through a cratectl Skills proxy that allows storing
// the registry's no-store downloads. The skill is chosen
// at run time from the public catalog (one whose slug is unambiguous), its
// archive is cached and served with the registry's exact bytes, and a local
// denial of the cached version stops the install until it is lifted.
// SKILL.md is data: nothing installed is run.
func TestSkillsProxyOfClawHubWithStockClawHub(t *testing.T) {
	p, done := newReplicationPairWith(t, "skills-public-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "clawhub", Format: store.SkillsFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: "https://clawhub.ai/", Networks: []string{"0.0.0.0/0", "::/0"}},
		// clawhub.ai marks version downloads private, no-store; an
		// operator proxying it allows storing them.
		Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60, AllowNoStore: true}}})
	// A public skill whose slug downloads without an owner handle.
	client := &http.Client{Timeout: 30 * time.Second}
	fetch := func(target string) (int, []byte) {
		t.Helper()
		response, err := client.Get("https://clawhub.ai/" + target)
		if err != nil {
			t.Fatal("the public registry is unreachable", err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 8<<20))
		return response.StatusCode, body
	}
	// The default listing puts the most recently updated skills first, which
	// may change during the run; the most downloaded skills that no one has
	// updated for a week are stable.
	code, raw := fetch("api/v1/skills?limit=25&sort=downloads")
	var catalog struct {
		Items []struct {
			Slug      string
			Tags      map[string]string
			UpdatedAt int64 `json:"updatedAt"`
		}
	}
	if code != 200 || json.Unmarshal(raw, &catalog) != nil || len(catalog.Items) == 0 {
		t.Fatal("public catalog", code, string(raw[:min(len(raw), 300)]))
	}
	slug, version := "", ""
	var upstreamZip []byte
	settled := time.Now().Add(-7 * 24 * time.Hour).UnixMilli()
	for _, item := range catalog.Items {
		latest := item.Tags["latest"]
		if !skills.ValidSlug(item.Slug) || !skills.ValidVersion(latest) || item.UpdatedAt == 0 || item.UpdatedAt > settled {
			continue
		}
		if code, body := fetch("api/v1/download?slug=" + url.QueryEscape(item.Slug) + "&version=" + url.QueryEscape(latest)); code == 200 && len(body) > 0 {
			slug, version, upstreamZip = item.Slug, latest, body
			break
		}
	}
	if slug == "" {
		t.Fatal("no settled public skill to install", catalog.Items)
	}
	t.Log("public skill", slug, version)
	reader := provisionReader(t, p, "skills-public-reader")
	claw := newClawHub(t, p.base, p.caFile)
	install := func() (string, error) {
		return claw.user(reader, "clawhub").run("install", slug, "--version", version)
	}
	if out, err := install(); err != nil {
		var states []string
		for _, path := range []string{store.SkillsProxyCatalogPath(slug), skills.PackagePath(slug, version)} {
			r, rerr := p.s.DB.Retrieval(context.Background(), p.source, "clawhub", path)
			states = append(states, path+": "+r.State+" "+r.LastError+" "+strconv.Itoa(r.LastStatus)+" "+fmt.Sprint(rerr))
		}
		t.Fatal("install through the proxy of clawhub.ai", err, out, states)
	}
	proxyZip := mavenHTTP(t, p.s, reader, "GET", "/skills/clawhub/api/v1/download?slug="+url.QueryEscape(slug)+"&version="+url.QueryEscape(version), "")
	if proxyZip.Code != 200 || !bytes.Equal(proxyZip.Body.Bytes(), upstreamZip) {
		t.Fatal("the proxy did not serve the registry's archive bytes", proxyZip.Code)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	path := skills.PackagePath(slug, version)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/clawhub/decisions", map[string]any{"path": path, "digest": crypt.Digest(upstreamZip), "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "skills-public-deny")
	if out, err := install(); err == nil {
		t.Fatal("installed a denied cached skill", out)
	}
	decide("allowed", "skills-public-allow")
	if out, err := install(); err != nil {
		t.Fatal("install after the denial was lifted", err, out)
	}
}

// A Skills group may list proxy members. Hosted members own the slugs they
// hold whatever the member order, so a remote never shadows a private
// skill, even while the hosted member withholds every version of it; a
// proxy member answers, in member order, only for slugs no hosted member
// holds, and its local denials apply through the group.
func TestSkillsGroupWithProxyMembersWithStockClawHub(t *testing.T) {
	p, done := newReplicationPairWith(t, "skills-mixed-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "skills-up", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	feed := provisionReader(t, p, "skills-feed")
	p.rs.UpstreamCredentials[p.replica.Tenant+"/source-skills"] = UpstreamCredential{Value: feed, AllowedURL: p.base + "/skills/"}
	mavenRepositories(t, p.rs, p.replica,
		store.Repository{Name: "skills-proxy", Format: store.SkillsFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: p.base + "/skills/skills-up/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-skills"},
			Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: "skills-local", Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "skills-mix", Format: store.SkillsFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"skills-proxy", "skills-local"}}})
	claw := newClawHub(t, p.base, p.caFile)
	upstreamUser := claw.user(p.sourceOwner, "skills-up")
	for _, s := range [][3]string{{"weather", "1.0.0", "remote weather"}, {"forecast", "2.0.0", "remote forecast"}} {
		if out, err := upstreamUser.run("skill", "publish", skillFolder(t, s[0], s[1], s[2]), "--slug", s[0], "--name", s[0], "--version", s[1]); err != nil {
			t.Fatal("publish upstream", s, err, out)
		}
	}
	replica := clawHub{t: t, node: claw.node, cli: claw.cli, base: p.rbase, ca: p.caFile}
	local := replica.user(p.replicaAdmin, "skills-local")
	if out, err := local.run("skill", "publish", skillFolder(t, "weather", "5.0.0", "local weather"), "--slug", "weather", "--name", "Weather", "--version", "5.0.0"); err != nil {
		t.Fatal("publish locally", err, out)
	}
	reader := replica.user(p.replicaReader, "skills-mix")
	// The hosted member owns weather although the proxy is listed first.
	reader.must("install", "weather")
	if got := reader.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'local weather'\n" {
		t.Fatal("the group did not serve the hosted member's weather", got)
	}
	if out, err := replica.user(p.replicaReader, "skills-mix").run("install", "weather", "--version", "1.0.0"); err == nil {
		t.Fatal("the group served the remote version of a slug a hosted member owns", out)
	}
	// Nor does a direct download of that version, which the hosted owner
	// lacks, reach the proxy's copy.
	if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/skills/skills-mix/api/v1/download?slug=weather&version=1.0.0", ""); w.Code != 404 {
		t.Fatal("a direct download took the proxy's version of a slug a hosted member owns", w.Code, w.Body.Len())
	}
	// forecast, which no hosted member holds, comes through the proxy.
	fresh := replica.user(p.replicaReader, "skills-mix")
	fresh.must("install", "forecast", "--version", "2.0.0")
	if got := fresh.installed("forecast", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'remote forecast'\n" {
		t.Fatal("the group did not serve the proxy member's forecast", got)
	}
	if out := fresh.must("inspect", "forecast"); !strings.Contains(out, "2.0.0") {
		t.Fatal("inspect through the group", out)
	}
	// A namespace owner pinning a slug to the hosted member confines it
	// there: the group never falls through to the proxy for it, nor lists
	// the proxy's copy.
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "skills-pinned", Format: store.SkillsFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"skills-proxy", "skills-local"}, NamespaceOwners: map[string]string{"forecast/": "skills-local"}}})
	pinned := replica.user(p.replicaReader, "skills-pinned")
	if out, err := pinned.run("install", "forecast", "--version", "2.0.0"); err == nil {
		t.Fatal("a slug pinned to the hosted member came through the proxy", out)
	}
	if out := pinned.must("search", "e"); !strings.Contains(out, "weather") || strings.Contains(out, "forecast") {
		t.Fatal("search through the pinned group", out)
	}
	if out := fresh.must("search", "e"); !strings.Contains(out, "weather") || !strings.Contains(out, "forecast") {
		t.Fatal("search through the group", out)
	}
	// The hosted member owns weather even while its only version is denied:
	// the group then offers no weather, neither the hosted version nor the
	// proxy's copy, and lists none, until the denial is lifted (ADR 0094).
	localAPI := lifecycleHTTP(t, p.rs, p.replicaAdmin)
	localWeather := skills.PackagePath("weather", "5.0.0")
	localState := localAPI("GET", "/api/v1/repositories/skills-local/artifacts/lifecycle?path="+url.QueryEscape(localWeather), nil, "")
	var localCurrent struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(localState.Body.Bytes(), &localCurrent) != nil || localCurrent.Digest == "" {
		t.Fatal("hosted state", localState.Code, localState.Body.String())
	}
	decideLocal := func(decision string) {
		t.Helper()
		if w := localAPI("PUT", "/api/v1/repositories/skills-local/decisions", map[string]any{"path": localWeather, "digest": localCurrent.Digest, "decision": decision}, "skills-local-"+decision); w.Code != 200 {
			t.Fatal("decide", decision, w.Code, w.Body.String())
		}
	}
	decideLocal("denied")
	if out, err := replica.user(p.replicaReader, "skills-mix").run("install", "weather"); err == nil {
		t.Fatal("the group fell through to the proxy's copy of a slug its hosted member owns", out)
	}
	if out := replica.user(p.replicaReader, "skills-mix").must("search", "e"); strings.Contains(out, "weather") || !strings.Contains(out, "forecast") {
		t.Fatal("the group listed the proxy's copy of a slug its hosted member owns", out)
	}
	decideLocal("allowed")
	again := replica.user(p.replicaReader, "skills-mix")
	again.must("install", "weather")
	if got := again.installed("weather", "scripts/forecast.sh"); got != "#!/bin/sh\necho 'local weather'\n" {
		t.Fatal("the group after the denial was lifted", got)
	}
	// A denial of the proxy's cached version applies through the group.
	api := lifecycleHTTP(t, p.rs, p.replicaAdmin)
	state := api("GET", "/api/v1/repositories/skills-proxy/artifacts/lifecycle?path="+url.QueryEscape(skills.PackagePath("forecast", "2.0.0")), nil, "")
	var current struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(state.Body.Bytes(), &current) != nil || current.Digest == "" {
		t.Fatal("cached state", state.Code, state.Body.String())
	}
	if w := api("PUT", "/api/v1/repositories/skills-proxy/decisions", map[string]any{"path": skills.PackagePath("forecast", "2.0.0"), "digest": current.Digest, "decision": "denied"}, "skills-mix-deny"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	if out, err := replica.user(p.replicaReader, "skills-mix").run("install", "forecast", "--version", "2.0.0"); err == nil {
		t.Fatal("the group served a version its proxy member denied", out)
	}
}

// The skills template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS with the operator's
// CA, a writer logs clawhub in to the registry the template exports and
// publishes a skill folder with the template's line, and a reader logs in
// with a reader's token, then searches for and installs the skill with the
// template's lines.
func TestClientConfigurationSkillsTemplateWorksWithStockClawHub(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run clawhub; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	bin := filepath.Join(root, ".cache/cratectl-clawhub-0.28.0/node_modules/.bin")
	if _, err := os.Stat(filepath.Join(bin, "clawhub")); err != nil {
		t.Fatal("stock clawhub 0.28.0 is required at", bin, err)
	}
	p, done := newReplicationPairWith(t, "skills-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "skills-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.SkillsFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	consume, publish, ok := strings.Cut(template, "\n# Publish a skill folder")
	if !ok {
		t.Fatal("the skills template lost its publication", template)
	}
	login, use, ok := strings.Cut(consume, "\nclawhub search ")
	if !ok || !strings.Contains(login, "clawhub login --token READER_TOKEN") {
		t.Fatal("the skills template changed shape", template)
	}
	use = "clawhub search " + use
	run := func(label, token, script string) string {
		t.Helper()
		home := filepath.Join(t.TempDir(), label)
		if err := os.MkdirAll(filepath.Join(home, "work"), 0o700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", strings.ReplaceAll(login, "READER_TOKEN", token)+"\n"+script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(home, "work"), &out, &out
		cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
			"CLAWHUB_DISABLE_TELEMETRY=1", "NO_COLOR=1", "NODE_EXTRA_CA_CERTS=" + p.caFile, "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			t.Fatal(label, "through the template", err, out.String())
		}
		return filepath.Join(home, "work")
	}
	folder := skillFolder(t, "weather", "1.0.0", "template sunshine")
	run("writer", p.sourceOwner, "cp -R "+folder+" ./weather\n"+strings.TrimSpace(strings.SplitN(publish, "\n", 2)[1]))
	work := run("reader", reader, use)
	if got, err := os.ReadFile(filepath.Join(work, "skills", "weather", "scripts", "forecast.sh")); err != nil || !strings.Contains(string(got), "template sunshine") {
		t.Fatal("the installed skill", err, string(got))
	}
}
