//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	// authentikImage is Authentik 2026.11.1, an identity provider product,
	// and authentikDatabaseImage the PostgreSQL 16 its reference deployment
	// runs beside it.
	authentikImage         = "ghcr.io/goauthentik/server@sha256:14657b22a2a406c7f33bf4884c6bef5ae69ac328fd9e8df183adccd9b28f1c9d"
	authentikDatabaseImage = "docker.io/library/postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
)

// authentik is a running Authentik server and worker: its API address and
// the administrator's bootstrap API token.
type authentik struct {
	t            *testing.T
	docker       string
	base, token  string
	server, work string
	client       *http.Client
}

// startAuthentik runs Authentik as its reference deployment does, a server
// and a worker on their own PostgreSQL, with the server's HTTP port on a
// loopback address. Both reach the test registry as example.com and trust
// caFile through REQUESTS_CA_BUNDLE. The containers stop when the test ends.
func startAuthentik(t *testing.T, docker, caFile string) *authentik {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("docker", args[:min(len(args), 4)], err, out.String())
		}
		return out.String()
	}
	for _, image := range []string{authentikImage, authentikDatabaseImage} {
		if strings.TrimSpace(run("images", "-q", image)) == "" {
			run("pull", image)
			// Authentik's image is over 2 GB unpacked: one this test pulled
			// is removed after its containers, to spare later tests' disk.
			t.Cleanup(func() {
				for attempt := 0; attempt < 10; attempt++ {
					if exec.Command(docker, "rmi", image).Run() == nil {
						return
					}
					time.Sleep(time.Second)
				}
			})
		}
	}
	secret := func() string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	suffix := strings.ToLower(secret()[:10])
	network, db := "cratectl-authentik-net-"+suffix, "cratectl-authentik-db-"+suffix
	a := &authentik{t: t, docker: docker, token: secret(), server: "cratectl-authentik-" + suffix, work: "cratectl-authentik-worker-" + suffix,
		client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	password := secret()
	private := t.TempDir()
	env := filepath.Join(private, "authentik.env")
	if err := os.WriteFile(env, []byte(strings.Join([]string{
		"AUTHENTIK_POSTGRESQL__HOST=" + db, "AUTHENTIK_POSTGRESQL__USER=authentik", "AUTHENTIK_POSTGRESQL__NAME=authentik",
		"AUTHENTIK_POSTGRESQL__PASSWORD=" + password, "AUTHENTIK_SECRET_KEY=" + secret() + secret(), "AUTHENTIK_BOOTSTRAP_TOKEN=" + a.token,
		"AUTHENTIK_BOOTSTRAP_EMAIL=admin@example.test", "AUTHENTIK_WEB__BASE_URL=http://localhost:9000",
		"AUTHENTIK_ERROR_REPORTING__ENABLED=false", "AUTHENTIK_DISABLE_UPDATE_CHECK=true", "AUTHENTIK_DISABLE_STARTUP_ANALYTICS=true",
		"REQUESTS_CA_BUNDLE=/opt/cratectl/ca.pem", ""}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	dbEnv := filepath.Join(private, "db.env")
	if err := os.WriteFile(dbEnv, []byte("POSTGRES_USER=authentik\nPOSTGRES_DB=authentik\nPOSTGRES_PASSWORD="+password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The CA is public; the containers' unprivileged user reads it.
	trust := filepath.Join(t.TempDir(), "trust")
	if err := os.Mkdir(trust, 0o755); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trust, "ca.pem"), ca, 0o644); err != nil {
		t.Fatal(err)
	}
	run("network", "create", network)
	t.Cleanup(func() {
		for _, name := range []string{a.server, a.work, db} {
			exec.Command(docker, "stop", "--time", "2", name).Run()
		}
		exec.Command(docker, "network", "rm", network).Run()
	})
	run("run", "--detach", "--rm", "--name", db, "--network", network, "--env-file", dbEnv, authentikDatabaseImage)
	for attempt := 0; ; attempt++ {
		if out, err := exec.Command(docker, "exec", db, "pg_isready", "-U", "authentik", "-d", "authentik").CombinedOutput(); err == nil {
			break
		} else if attempt == 60 {
			t.Fatal("Authentik's PostgreSQL did not start", string(out))
		}
		time.Sleep(time.Second)
	}
	for _, role := range []struct{ name, command string }{{a.server, "server"}, {a.work, "worker"}} {
		args := []string{"run", "--detach", "--rm", "--name", role.name, "--network", network, "--add-host", "example.com:host-gateway",
			"--env-file", env, "--mount", "type=bind,source=" + trust + ",target=/opt/cratectl,readonly"}
		if role.command == "server" {
			args = append(args, "--publish", "127.0.0.1::9000")
		}
		run(append(args, authentikImage, role.command)...)
	}
	address := strings.TrimSpace(strings.SplitN(run("port", a.server, "9000/tcp"), "\n", 2)[0])
	a.base = "http://" + address
	deadline := time.Now().Add(6 * time.Minute)
	for {
		code, _ := a.try("GET", "/core/users/me/", nil)
		if code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Authentik did not start", code, a.logs(a.server), a.logs(a.work))
		}
		time.Sleep(2 * time.Second)
	}
	return a
}

// logs returns the tail of a container's log, for a failure report.
func (a *authentik) logs(name string) string {
	out, _ := exec.Command(a.docker, "logs", "--tail", "60", name).CombinedOutput()
	return string(out)
}

// try calls Authentik's API as its administrator.
func (a *authentik) try(method, path string, body any) (int, []byte) {
	a.t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, a.base+"/api/v3"+path, reader)
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, out
}

// call calls the API and requires the status want, decoding the answer into
// v when it is not nil.
func (a *authentik) call(want int, method, path string, body, v any) {
	a.t.Helper()
	code, out := a.try(method, path, body)
	if code != want {
		a.t.Fatal("Authentik", method, path, code, string(out))
	}
	if v != nil {
		if err := json.Unmarshal(out, v); err != nil {
			a.t.Fatal("Authentik", method, path, err, string(out))
		}
	}
}

// scimRequestLog records the SCIM requests the registry answers: method,
// path, status and the client's User-Agent.
type scimRequestLog struct {
	mu      sync.Mutex
	entries []string
	agents  map[string]bool
}

func (l *scimRequestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.entries, "\n")
}

// Authentik 2026.11.1, an identity provider product, provisions cratectl
// accounts and groups through its own SCIM provider over TLS, with a
// provisioning credential: what an administrator does to a user in
// Authentik (grouping, deactivating, ungrouping, deleting) governs which
// cratectl credentials that account may hold.
func TestSCIMProvisioningFromStockAuthentik(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Authentik; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "scim-authentik-other", true)
	defer done()
	requests := &scimRequestLog{agents: map[string]bool{}}
	intercept := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/scim/v2") {
			return false
		}
		entry := r.Method + " " + r.URL.RequestURI()
		if r.Method == http.MethodPatch {
			body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			if err != nil {
				t.Error(err)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			entry += " " + string(body)
		}
		rec := &statusRecorder{ResponseWriter: w}
		p.s.ServeHTTP(rec, r)
		requests.mu.Lock()
		requests.entries = append(requests.entries, entry+" "+strconv.Itoa(rec.code()))
		requests.agents[r.UserAgent()] = true
		requests.mu.Unlock()
		return true
	}
	p.intercept.Store(&intercept)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/scim/roles", `{"mappings":{"Engineering":"writer"}}`, "Content-Type", "application/json"); w.Code != 200 {
		t.Fatal("role mappings", w.Code, w.Body.String())
	}
	issued := 0
	issue := func(actor, role string) (int, string) {
		t.Helper()
		issued++
		expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials", `{"actor":"`+actor+`","role":"`+role+`","expires_at":"`+expires+`","description":"authentik journey"}`,
			"Idempotency-Key", "authentik-issue-"+strconv.Itoa(issued), "Content-Type", "application/json")
		var credential struct{ Token string }
		json.Unmarshal(w.Body.Bytes(), &credential)
		return w.Code, credential.Token
	}
	code, provisioner := issue("authentik-scim", "provisioner")
	if code != 201 || provisioner == "" {
		t.Fatal("provisioning credential", code)
	}

	a := startAuthentik(t, docker, p.caFile)
	var version struct {
		Current string `json:"version_current"`
	}
	a.call(200, "GET", "/admin/version/", nil, &version)
	t.Log("stock Authentik", version.Current)
	if version.Current != "2026.11.1" {
		t.Fatal("unexpected Authentik version", version.Current)
	}
	// Authentik's worker creates the default SCIM mappings from its
	// blueprints after it starts.
	mapping := func(managed string) string {
		t.Helper()
		deadline := time.Now().Add(5 * time.Minute)
		for {
			var found struct {
				Results []struct{ PK string }
			}
			code, out := a.try("GET", "/propertymappings/provider/scim/?managed="+url.QueryEscape(managed), nil)
			if code == 200 && json.Unmarshal(out, &found) == nil && len(found.Results) == 1 {
				return found.Results[0].PK
			}
			if time.Now().After(deadline) {
				t.Fatal("Authentik's default SCIM mapping", managed, code, string(out), a.logs(a.work))
			}
			time.Sleep(2 * time.Second)
		}
	}
	var provider struct{ PK int }
	a.call(201, "POST", "/providers/scim/", map[string]any{
		"name": "cratectl", "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1) + "/scim/v2", "token": provisioner,
		"verify_certificates": true, "exclude_users_service_account": true,
		"property_mappings":       []string{mapping("goauthentik.io/providers/scim/user")},
		"property_mappings_group": []string{mapping("goauthentik.io/providers/scim/group")},
	}, &provider)
	a.call(201, "POST", "/core/applications/", map[string]any{"name": "cratectl", "slug": "cratectl", "backchannel_providers": []int{provider.PK}}, nil)
	status := func() string {
		_, out := a.try("GET", "/providers/scim/"+strconv.Itoa(provider.PK)+"/sync/status/", nil)
		return string(out)
	}

	// account reads the account named alice as cratectl holds it.
	type account struct {
		ID     string
		Active bool
		Groups []struct{ Display string }
	}
	lookup := func(token string) (int, []account) {
		t.Helper()
		w := mavenHTTP(t, p.s, token, "GET", "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "alice"`), "")
		var list struct{ Resources []account }
		json.Unmarshal(w.Body.Bytes(), &list)
		return w.Code, list.Resources
	}
	waitFor := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Minute)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal("Authentik did not "+what+" within three minutes; SCIM requests:\n"+requests.String(), "\nsync status:", status(), "\nworker:", a.logs(a.work))
			}
			time.Sleep(time.Second)
		}
	}
	inEngineering := func(active bool) func() bool {
		return func() bool {
			_, found := lookup(p.sourceOwner)
			if len(found) != 1 || found[0].Active != active {
				return false
			}
			for _, group := range found[0].Groups {
				if group.Display == "Engineering" {
					return true
				}
			}
			return false
		}
	}

	// An administrator creates the Engineering group and alice in Authentik,
	// then adds alice to the group.
	var group struct{ PK string }
	a.call(201, "POST", "/core/groups/", map[string]any{"name": "Engineering"}, &group)
	var alice struct{ PK int }
	a.call(201, "POST", "/core/users/", map[string]any{"username": "alice", "name": "Alice Example", "email": "alice@example.test", "is_active": true, "path": "users"}, &alice)
	user := "/core/users/" + strconv.Itoa(alice.PK) + "/"
	a.call(204, "POST", "/core/groups/"+group.PK+"/add_user/", map[string]any{"pk": alice.PK}, nil)
	waitFor("provision alice into Engineering", inEngineering(true))

	if code, _ := issue("alice", "admin"); code != 409 {
		t.Fatal("an admin credential beyond the account's writer group was issued", code)
	}
	code, writer := issue("alice", "writer")
	if code != 201 || writer == "" {
		t.Fatal("writer credential", code)
	}
	if w := mavenHTTP(t, p.s, writer, "PUT", "/r/files/authentik/1.0/a.txt", "alpha\n"); w.Code != 201 {
		t.Fatal("writer upload", w.Code, w.Body.String())
	}

	// Deactivating alice in Authentik revokes her credentials.
	a.call(200, "PATCH", user, map[string]any{"is_active": false}, nil)
	waitFor("revoke a deactivated account's credentials", func() bool {
		return mavenHTTP(t, p.s, writer, "GET", "/r/files/authentik/1.0/a.txt", "").Code == 401
	})
	if code, _ := issue("alice", "reader"); code != 409 {
		t.Fatal("a deactivated account was issued a credential", code)
	}

	// Reactivated, removing her from Engineering revokes what she holds.
	a.call(200, "PATCH", user, map[string]any{"is_active": true}, nil)
	waitFor("reactivate alice", inEngineering(true))
	code, reader := issue("alice", "reader")
	if code != 201 {
		t.Fatal("reader credential", code)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/r/files/authentik/1.0/a.txt", ""); w.Code != 200 {
		t.Fatal("reader download", w.Code)
	}
	a.call(204, "POST", "/core/groups/"+group.PK+"/remove_user/", map[string]any{"pk": alice.PK}, nil)
	waitFor("revoke an ungrouped account's credential", func() bool {
		return mavenHTTP(t, p.s, reader, "GET", "/r/files/authentik/1.0/a.txt", "").Code == 401
	})

	// Back in Engineering she may hold a writer credential again. Renaming
	// the group in Authentik to a name with no mapping revokes it.
	a.call(204, "POST", "/core/groups/"+group.PK+"/add_user/", map[string]any{"pk": alice.PK}, nil)
	waitFor("regroup alice", inEngineering(true))
	code, writer = issue("alice", "writer")
	if code != 201 {
		t.Fatal("writer credential after regrouping", code)
	}
	a.call(200, "PATCH", "/core/groups/"+group.PK+"/", map[string]any{"name": "Platform"}, nil)
	waitFor("revoke a credential its renamed group no longer grants", func() bool {
		return mavenHTTP(t, p.s, writer, "GET", "/r/files/authentik/1.0/a.txt", "").Code == 401
	})
	if code, _ := issue("alice", "writer"); code != 409 {
		t.Fatal("a writer credential was issued through a renamed group", code)
	}

	// Renamed back, deleting her in Authentik revokes her credential and
	// removes the account.
	a.call(200, "PATCH", "/core/groups/"+group.PK+"/", map[string]any{"name": "Engineering"}, nil)
	waitFor("rename the group back", inEngineering(true))
	code, writer = issue("alice", "writer")
	if code != 201 {
		t.Fatal("writer credential after renaming back", code)
	}
	if code, found := lookup(p.replicaAdmin); code != 200 || len(found) != 0 {
		t.Fatal("another tenant saw the provisioned account", code, found)
	}
	a.call(204, "DELETE", user, nil, nil)
	waitFor("delete alice", func() bool {
		_, found := lookup(p.sourceOwner)
		return len(found) == 0 && mavenHTTP(t, p.s, writer, "GET", "/r/files/authentik/1.0/a.txt", "").Code == 401
	})

	// The provisioning credential reached nothing outside SCIM.
	if w := mavenHTTP(t, p.s, provisioner, "GET", "/r/files/authentik/1.0/a.txt", ""); w.Code != 401 && w.Code != 403 {
		t.Fatal("the provisioning credential read a repository", w.Code)
	}
	requests.mu.Lock()
	agents := make([]string, 0, len(requests.agents))
	for agent := range requests.agents {
		agents = append(agents, agent)
	}
	requests.mu.Unlock()
	t.Log("SCIM clients:", agents)
	t.Log("SCIM requests Authentik made:\n" + requests.String())
	t.Log("sync status:", status())
	for _, kind := range []string{"Users", "Groups"} {
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/scim/v2/"+kind, "")
		var list struct {
			Resources []struct{ UserName, DisplayName string }
		}
		json.Unmarshal(w.Body.Bytes(), &list)
		t.Log("cratectl", kind, "at the end:", list.Resources)
	}
	for _, agent := range agents {
		if !strings.Contains(agent, "authentik") {
			t.Fatal("a SCIM request came from another client", agent)
		}
	}
}
