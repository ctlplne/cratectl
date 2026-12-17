//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock git and git-lfs push objects to a source tenant's Git LFS repository;
// a replica in another tenant pulls them, and a reader clones through the
// replica with the source's exact bytes. The replica refuses uploads, and a
// denial at the source withdraws the object so a clone fails.
func TestReplicationPullsGitLFSObjectsWithStockGitLFS(t *testing.T) {
	replicationGitLFSJourney(t, false)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesGitLFSObjectsWithStockGitLFS(t *testing.T) {
	replicationGitLFSJourney(t, true)
}

func replicationGitLFSJourney(t *testing.T, push bool) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	feedReader := provision(admin.Tenant, "lfs-replication-reader", "reader")
	replicaAdmin := provision("lfs-replica", "operator", "admin")
	replicaReader := provision("lfs-replica", "lfs-consumer", "reader")
	replicaIdentity, err := s.DB.Authenticate(ctx, replicaAdmin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	s.UpstreamCredentials["lfs-replica/assets-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	const repo = "assets"
	if push {
		// The source pushes to a push replica with the replica's administrator.
		s.UpstreamCredentials[admin.Tenant+"/push-target"] = UpstreamCredential{Value: replicaAdmin, AllowedURL: base + "/api/v1/repositories/"}
		mavenRepositories(t, s, replicaIdentity, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
		mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
				Target: upstream.Config{URL: base + "/api/v1/repositories/" + repo + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "push-target"}}}})
	} else {
		mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"})
		mavenRepositories(t, s, replicaIdentity, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
				Source: upstream.Config{URL: base + "/api/v1/repositories/" + repo + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "assets-feed"}}}})
	}

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": owner, "reader": replicaReader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"transfer\"]\n\tmaxretries = 1\n" +
			"[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && echo username=lfs && echo password=" + token + "; }; f\"\n"
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) {
		t.Helper()
		if out, err := run(actor, dir, args...); err != nil {
			t.Fatal("git", args, err, out)
		}
	}
	version, _ := run("writer", private, "lfs", "version")
	t.Logf("stock %s", strings.TrimSpace(version))
	remote := filepath.Join(private, "remote.git")
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--bare", "--quiet", remote)
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+base+"/lfs/"+repo+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	model, texture := bytes.Repeat([]byte("replicated model\n"), 12000), bytes.Repeat([]byte("replicated texture\n"), 4000)
	for name, body := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if err := os.WriteFile(filepath.Join(work, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")

	replicate := func() map[string]any {
		t.Helper()
		w := mavenHTTP(t, s, replicaAdmin, "POST", "/api/v1/repositories/"+repo+"/replication/run", "")
		if push {
			w = mavenHTTP(t, s, owner, "POST", "/api/v1/repositories/"+repo+"/replication/push", "")
		}
		var out map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["complete"] != true || out["failure"] != nil {
			t.Fatal("replication run", w.Code, w.Body.String())
		}
		return out
	}
	if first := replicate(); first["outcomes"].(map[string]any)["copied"] != float64(2) {
		t.Fatal("first pass", first)
	}
	clone := func(name string) (string, string, error) {
		dir := filepath.Join(private, name)
		out, err := run("reader", private, "-c", "lfs.url="+base+"/lfs/"+repo, "clone", "--quiet", remote, dir)
		return dir, out, err
	}
	dir, out, err := clone("clone")
	if err != nil {
		t.Fatal("clone through the replica", err, out)
	}
	for name, want := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatal("replica bytes differ", name, err)
		}
	}

	// The replica refuses uploads.
	raw, _ := json.Marshal(map[string]any{"operation": "upload", "objects": []map[string]any{{"oid": crypt.Digest([]byte("new")), "size": 3}}})
	if w := nugetHTTP(t, s, replicaAdmin, http.MethodPost, "/lfs/"+repo+"/objects/batch", raw, gitLFSMedia, "Accept", gitLFSMedia); w.Code != 405 ||
		!strings.Contains(w.Body.String(), "read_only_replica") {
		t.Fatal("upload batch on a replica", w.Code, w.Body.String())
	}

	// A denial at the source withdraws the object from the replica.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, store.GitLFSObjectPath(crypt.Digest(model)), crypt.Digest(model), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if pass := replicate(); pass["outcomes"].(map[string]any)["withdrawn"] != float64(1) {
		t.Fatal("denial pass", pass)
	}
	if _, out, err := clone("denied"); err == nil {
		t.Fatal("clone smudged an object withdrawn at the source", out)
	}
}
