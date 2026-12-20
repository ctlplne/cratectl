//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// nixRetentionFixtures builds two versions of a library and of an
// application; both applications reference the older library, as a pinned
// dependency.
const nixRetentionFixtures = `set -e
nix key generate-secret --key-name cratectl-retainer > /root/retainer.sec
echo library one > /tmp/cratectl-lib-1.0
echo library two > /tmp/cratectl-lib-2.0
LIB1=$(nix-store --add /tmp/cratectl-lib-1.0)
LIB2=$(nix-store --add /tmp/cratectl-lib-2.0)
app() {
  nix-build --no-out-link -E "derivation { name = \"cratectl-app-$1\"; system = builtins.currentSystem; builder = \"/bin/sh\"; args = [\"-c\" \"echo application $1 > \$out; echo \${builtins.storePath \"$LIB1\"} >> \$out\"]; }" 2>/dev/null
}
echo "LIB1=$LIB1"
echo "LIB2=$LIB2"
echo "APP1=$(app 1.0)"
echo "APP2=$(app 2.0)"
echo "PUB=$(nix key convert-secret-to-public < /root/retainer.sec)"
`

// A keep-one retention policy over a hosted Nix cache (ADR 0214): store
// paths are versions of the package their names give. Stock nix copy
// publishes cratectl-app 1.0 and 2.0, which both reference cratectl-lib 1.0,
// and cratectl-lib 2.0. Retention retires cratectl-app 1.0, keeps the newest
// app and library, and keeps cratectl-lib 1.0 because the kept application
// references it. Stock nix-store then substitutes the kept application's
// closure, older library included, and cannot substitute the retired one;
// a second run still keeps the referenced library.
func TestNixRetentionKeepsClosuresWithStockNix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "nix-retention-other", true)
	defer done()
	const repo = "nix-kept"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.NixFormat, Mode: "hosted", Access: "tenant"})
	c := startNixClient(t, docker, p)
	out, err := c.exec(nixRetentionFixtures)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	paths := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if name, value, ok := strings.Cut(line, "="); ok && (strings.HasPrefix(name, "LIB") || strings.HasPrefix(name, "APP") || name == "PUB") {
			paths[name] = value
		}
	}
	if len(paths) != 5 {
		t.Fatal("fixtures", out)
	}
	// Published in order: the first application with the older library,
	// the newer library, then the second application.
	c.netrc(p.sourceOwner)
	for _, name := range []string{"APP1", "LIB2", "APP2"} {
		if out, err := c.exec(`nix copy --to '` + c.cache(repo) + `?secret-key=/root/retainer.sec&compression=xz' ` + paths[name] + ` 2>&1`); err != nil {
			t.Fatal("nix copy", name, err, out)
		}
	}
	reader := provisionReader(t, p, "nix-retention-reader")
	realise := func(name string) (string, error) {
		t.Helper()
		c.netrc(reader)
		all := paths["APP1"] + " " + paths["APP2"] + " " + paths["LIB1"] + " " + paths["LIB2"]
		return c.exec(`nix-store --delete ` + all + ` >/dev/null 2>&1; nix-collect-garbage >/dev/null 2>&1; rm -rf /root/.cache/nix; test ! -e ` + paths[name] + ` &&
nix-store -r ` + paths[name] + ` --option substituters '` + c.cache(repo) + `' --option trusted-public-keys '` + paths["PUB"] + `' 2>&1 && cat ` + paths[name])
	}
	for _, name := range []string{"APP1", "APP2"} {
		if out, err := realise(name); err != nil || !strings.Contains(out, paths["LIB1"]) {
			t.Fatal("nix-store -r before retention", name, err, out)
		}
	}
	items, progress := retainWith(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo,
		store.RetentionSettings{MinAgeSeconds: 60, KeepLast: 1, Enabled: true, Reason: "Keep the newest version of each package"})
	for name, status := range map[string]string{"APP1": "eligible", "APP2": "newest", "LIB1": "referenced", "LIB2": "newest"} {
		if items[narInfoPath(paths[name])].Status != status {
			t.Fatal("retention plan", name, status, items)
		}
	}
	if progress["retired"] != int64(1) {
		t.Fatal("retention retires the older application only", progress)
	}
	if out, err := realise("APP2"); err != nil || !strings.Contains(out, "application 2.0") || !strings.Contains(out, paths["LIB1"]) {
		t.Fatal("nix-store -r of the kept application's closure", err, out)
	}
	if out, err := realise("APP1"); err == nil {
		t.Fatal("nix-store substituted a retired path", out)
	}
	// While the kept application references it, the older library stays.
	preview := lifecycleHTTP(t, p.s, p.sourceOwner)("POST", "/api/v1/repositories/"+repo+"/retention-policies/newest/runs",
		store.RetentionRequest{ExpectedRevision: 1, Reason: "Preview after the first run", DryRun: true}, "")
	var plan store.RetentionPlan
	if preview.Code != 200 || json.Unmarshal(preview.Body.Bytes(), &plan) != nil || plan.Eligible != 0 {
		t.Fatal("a second preview", preview.Code, preview.Body.String())
	}
	for _, item := range plan.Items {
		if item.Path == narInfoPath(paths["LIB1"]) && item.Status != "referenced" {
			t.Fatal("the referenced library in a second preview", item)
		}
	}
}
