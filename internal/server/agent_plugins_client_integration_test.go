//go:build integration && jf_agent

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Both the direct path and harness use a disposable home. CI must
// refuse the unsigned plugin. No agent, hook or package code runs.
// Test packages consist solely of JSON and inert documentation.
type jfPluginClient struct {
	t         *testing.T
	cli, home string
	env       []string
}

type jfOutput struct{ buf bytes.Buffer }

func (b *jfOutput) Write(p []byte) (int, error) {
	b.buf.Write(p[:min(len(p), (64<<10)-b.buf.Len())])
	return len(p), nil
}

func newJFPluginClient(t *testing.T, origin, ca, token string) *jfPluginClient {
	t.Helper()
	cli := os.Getenv("CRATECTL_JFROG")
	if !filepath.IsAbs(cli) {
		t.Fatal("CRATECTL_JFROG must name the absolute stock jf CLI path")
	}
	root := t.TempDir()
	certs := filepath.Join(root, "jfrog", "security", "certs")
	if err := os.MkdirAll(certs, 0700); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(ca)
	if err != nil || os.WriteFile(filepath.Join(certs, "gallery.crt"), cert, 0600) != nil {
		t.Fatal("client CA", err)
	}
	c := &jfPluginClient{t: t, cli: cli, home: root, env: []string{
		"HOME=" + root, "CFFIXED_USER_HOME=" + root, "TMPDIR=" + root, "JFROG_CLI_HOME_DIR=" + root + "/jfrog", "JFROG_CLI_TEMP_DIR=" + root + "/tmp", "CI=true", "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "JFROG_CLI_OFFER_CONFIG=false", "JFROG_CLI_AVOID_NEW_VERSION_WARNING=true", "JFROG_CLI_REPORT_USAGE=false", "JFROG_CLI_LOG_LEVEL=INFO",
		"HTTP_PROXY=" + origin, "HTTPS_PROXY=" + origin, "NO_PROXY=127.0.0.1,::1,localhost"}}
	c.run(token, "config", "add", "cratectl-plugins", "--url="+origin, "--access-token-stdin", "--interactive=false", "--disable-token-refresh")
	return c
}

func (c *jfPluginClient) run(input string, args ...string) {
	c.t.Helper()
	c.execute(input, false, args...)
}

// attempt runs the CLI and returns its bounded output, which may hold
// credentials and must not be logged as it is.
func (c *jfPluginClient) attempt(input string, args ...string) (string, error) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.cli, args...)
	cmd.Dir, cmd.Env = c.home, c.env
	cmd.WaitDelay = 3 * time.Second
	if input != "" {
		cmd.Stdin = strings.NewReader(input + "\n")
	}
	out := new(jfOutput)
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	return out.buf.String(), err
}

func (c *jfPluginClient) execute(input string, expectMissingEvidence bool, args ...string) {
	t := c.t
	t.Helper()
	out, err := c.attempt(input, args...)
	if expectMissingEvidence {
		if err != nil && strings.Contains(strings.ToLower(out), "evidence verification failed") {
			return
		}
		if err == nil {
			t.Fatal("unsigned installation was accepted in CI")
		}
	}
	if err != nil {
		// Never emit command output, URLs with userinfo, or client config.
		for _, term := range []string{"401", "403", "404", "400", "503", "evidence", "download", "marketplace", "AQL", "unexpected", "repository", "upload", "not found", "X509", "version", "harness", "flag", "project", "target", "path"} {
			if strings.Contains(out, term) {
				t.Log("client diagnostic", term)
			}
		}
		t.Fatal("jf", args[0], args[1], err)
	}
}

func (c *jfPluginClient) publish(repo, name, version string) {
	c.t.Helper()
	c.run("", c.publication(repo, name, version, name+" "+version+"\n")...)
}

// publication writes an inert plugin and returns the arguments that publish it.
func (c *jfPluginClient) publication(repo, name, version, readme string) []string {
	t := c.t
	t.Helper()
	path := filepath.Join(c.home, name+"-"+version)
	if err := os.MkdirAll(filepath.Join(path, ".claude-plugin"), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"name": name, "version": version, "description": "Cratectl private sample", "author": map[string]string{"name": "cratectl"}})
	if err != nil || os.WriteFile(filepath.Join(path, ".claude-plugin", "plugin.json"), data, 0600) != nil || os.WriteFile(filepath.Join(path, "README.md"), []byte(readme), 0600) != nil {
		t.Fatal("inert package", err)
	}
	return []string{"agent", "plugins", "publish", path, "--repo=" + repo, "--version=" + version, "--server-id=cratectl-plugins"}
}

func TestJFPluginAccessRulesHoldAcrossKills(t *testing.T) {
	const name = "cratectl-words"
	const archive = name + "/1.0.0/" + name + "-1.0.0.zip"
	f := newReclaimProcesses(t, "plugin-access")
	accessJourney{format: store.AgentPluginsFormat, governs: func(path string) bool { return path == archive },
		publish: func(token, repo, text string) (string, error) {
			client := newJFPluginClient(t, f.url(), f.ca, token)
			out, err := client.attempt("", client.publication(repo, name, "1.0.0", text)...)
			return strings.ReplaceAll(out, token, "[redacted]"), err
		},
		fetch: func(token, endpoint string) (string, string) {
			client := newJFPluginClient(t, f.url(), f.ca, token)
			out, err := client.attempt("", "rt", "dl", endpoint+"/"+archive, client.home+"/got/", "--flat=true", "--fail-no-op", "--server-id=cratectl-plugins")
			out = strings.ReplaceAll(out, token, "[redacted]")
			if err != nil {
				return "", out
			}
			text, err := zipMemberText(mustRead(t, filepath.Join(client.home, "got", filepath.Base(archive))), "README.md")
			if err != nil {
				t.Fatal("downloaded plugin", err)
			}
			return text, out
		}}.run(f, "plugin-access")
}

// The JFrog CLI publishes and downloads a plugin with the commands that the
// console shows, through the two profiles that it names.
func TestJFPluginConsoleTemplate(t *testing.T) {
	p, done := newReplicationPairWith(t, "plugin-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "plugins"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.AgentPluginsFormat, Mode: "hosted", Access: "tenant"})
	template := consoleTemplate(t, p.base, p.sourceOwner, repo)
	run := func(profile, token, script string) string {
		t.Helper()
		client := newJFPluginClient(t, p.base, p.caFile, token)
		client.run(token, "config", "add", profile, "--url="+p.base, "--access-token-stdin", "--interactive=false", "--disable-token-refresh")
		client.publication(repo, "notes", "1.10.0", "notes from the template\n")
		if err := os.Rename(filepath.Join(client.home, "notes-1.10.0"), filepath.Join(client.home, "notes")); err != nil {
			t.Fatal(err)
		}
		runTemplate(t, client.home, token, script, append(client.env, "PATH="+commandDir(t, "jf", client.cli)+":/usr/bin:/bin")...)
		return client.home
	}
	run("plugins-write", p.sourceOwner, templateLines(t, template, "jf agent plugins publish", 1))
	home := run("plugins-read", provisionReader(t, p, "plugin-template-reader"), templateLines(t, template, "jf rt dl", 2))
	archive := mustRead(t, filepath.Join(home, "notes-1.10.0.zip"))
	if text, err := zipMemberText(archive, "README.md"); err != nil || text != "notes from the template\n" {
		t.Fatal("downloaded plugin", err, text)
	}
	if !bytes.Contains(mustRead(t, filepath.Join(home, "marketplace.json")), []byte(crypt.Digest(archive))) {
		t.Fatal("the marketplace names another digest")
	}
}

func TestJFPluginMarketplace(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "plugins-test")
	defer done()
	const repo = "private-plugins"
	const name = "cratectl-notes"
	var mu sync.Mutex
	uploaded := map[string]string{}
	reads := map[string]int{}
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "CONNECT" || r.Host != "127.0.0.1:38443" {
			w.WriteHeader(403)
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "GET" {
			reads[r.URL.Path]++
		}
		if r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/artifactory/"+repo+"/") {
			data, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
			r.Body.Close()
			if err != nil || len(data) == 2<<20 {
				w.WriteHeader(413)
				return true
			}
			uploaded[r.URL.Path] = crypt.Digest(data)
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		return false
	}
	p.intercept.Store(&watch)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.AgentPluginsFormat, Access: "restricted"})
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "plugin-writer", "writer")
	read := galleryToken(t, p.ownerDSN, p.source.Tenant, "plugin-reader", "reader")
	galleryGrant(t, p.s, p.source, repo, "plugin-writer", true, true)
	galleryGrant(t, p.s, p.source, repo, "plugin-reader", true, false)
	publisher := newJFPluginClient(t, p.base, p.caFile, writer)
	publisher.publish(repo, name, "1.9.0")
	publisher.publish(repo, name, "1.10.0")
	reader := newJFPluginClient(t, p.base, p.caFile, read)
	dest := filepath.Join(reader.home, "installed")
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	const zip = "cratectl-notes-1.10.0.zip"
	const rel = repo + "/" + name + "/1.10.0/" + zip
	const path = "/artifactory/" + rel
	reader.execute("", true, "agent", "plugins", "install", "--repo="+repo, "--path="+dest, "--server-id=cratectl-plugins", name)
	if _, err := os.Stat(filepath.Join(dest, name, "README.md")); !os.IsNotExist(err) {
		t.Fatal("client left unsigned installed files", err)
	}
	checkRead := func(path string, count int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if reads[path] < count {
			t.Fatal("missing GET", path)
		}
	}
	checkRead(path, 1)
	reader.run("", "rt", "dl", rel, dest+"/", "--flat=true", "--fail-no-op", "--server-id=cratectl-plugins")
	data, err := os.ReadFile(filepath.Join(dest, zip))
	mu.Lock()
	expected := uploaded[path]
	mu.Unlock()
	if err != nil || crypt.Digest(data) != expected {
		t.Fatal("stock download bytes", err)
	}
	reader.execute("", true, "agent", "plugins", "install", "--repo="+repo, "--harness=claude", "--server-id=cratectl-plugins", name)
	checkRead("/artifactory/"+repo+"/claude-marketplace.json", 1)
	checkRead(path, 3)
	const group = "reviewed-plugins"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: group, Mode: "group", Format: store.AgentPluginsFormat, Access: "restricted", RequireReview: true, Settings: store.RepositorySettings{Members: []string{repo}}})
	galleryGrant(t, p.s, p.source, group, "plugin-reader", true, false)
	download := func(target string) []byte {
		t.Helper()
		reader.run("", "rt", "dl", group+"/"+target, dest+"/", "--flat=true", "--fail-no-op", "--server-id=cratectl-plugins")
		b, err := os.ReadFile(filepath.Join(dest, filepath.Base(target)))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	readMarket(t, download("marketplace.json"), 0)
	galleryDecide(t, p.s, p.source, repo, strings.TrimPrefix(rel, repo+"/"), data, "allowed")
	item := readMarket(t, download("marketplace.json"), 1)[0]
	if item.Source.URL != p.base+"/artifactory/"+group+"/"+item.Path()+"?sha256="+expected {
		t.Fatal("group digest binding")
	}
	if err := os.Remove(filepath.Join(dest, zip)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(download(item.Path()), data) {
		t.Fatal("group did not serve approved ZIP")
	}
	galleryDecide(t, p.s, p.source, repo, item.Path(), data, "denied")
	readMarket(t, download("marketplace.json"), 0)
	t.Log("Stock group marketplace and ZIP downloads followed approval and withdrawal.")
	t.Log("Latest archive requested by path and by marketplace. CI refused missing evidence for both. Stock rt dl matched publisher SHA-256.")
}

// terminalAnswer runs a command on a terminal of its own and answers one
// question. It ends in 97 if the command never asked.
const terminalAnswer = `import os, pty, select, sys, time
question, answer, *command = sys.argv[1:]
child, terminal = pty.fork()
if child == 0:
    os.execvp(command[0], command)
output, asked, end = b"", False, time.time() + 90
while time.time() < end:
    if not select.select([terminal], [], [], 1)[0]:
        continue
    try:
        data = os.read(terminal, 4096)
    except OSError:
        break
    if not data:
        break
    output += data
    if not asked and question.encode() in output:
        os.write(terminal, answer.encode() + b"\n")
        asked = True
else:
    os.kill(child, 9)
status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
sys.stdout.buffer.write(output)
sys.exit(status if asked else 97)
`

// The JFrog CLI installs a plugin into a real agent, stock Codex, and updates it
// there. The registry offers a version once its digest is approved. JFrog's
// evidence is missing, so a person is asked, and with a no nothing is installed.
// A job without a terminal is refused unless it is set to accept packages
// without evidence, in the way that JFrog documents. A denied version leaves
// new machines on the older one. Codex runs no session and uses no account.
func TestJFPluginInstallsIntoCodexAndUpdates(t *testing.T) {
	codex, python := os.Getenv("CRATECTL_CODEX"), stockTool(t, "python3")
	if !filepath.IsAbs(codex) {
		t.Fatal("CRATECTL_CODEX must name the absolute stock Codex CLI path")
	}
	p, done := newReplicationPairWithIdentity(t, "plugins-codex")
	defer done()
	outside := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "CONNECT" || r.Host != "127.0.0.1:38443" {
			w.WriteHeader(403)
			return true
		}
		return false
	}
	p.intercept.Store(&outside)
	const repo = "private-plugins"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.AgentPluginsFormat, Access: "restricted", RequireReview: true})
	writer, read := galleryToken(t, p.ownerDSN, p.source.Tenant, "codex-writer", "writer"), galleryToken(t, p.ownerDSN, p.source.Tenant, "codex-reader", "reader")
	galleryGrant(t, p.s, p.source, repo, "codex-writer", true, true)
	galleryGrant(t, p.s, p.source, repo, "codex-reader", true, false)

	skill := func(version string) string {
		return "---\nname: notes\ndescription: Team notes for a release.\n---\n\nWrite the notes of " + version + ".\n"
	}
	publisher := newJFPluginClient(t, p.base, p.caFile, writer)
	digests := map[string]string{}
	path := func(version string) string { return "notes/" + version + "/notes-" + version + ".zip" }
	publish := func(version string) {
		t.Helper()
		dir := filepath.Join(publisher.home, "source-"+version)
		if err := os.MkdirAll(filepath.Join(dir, ".codex-plugin"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "skills", "notes"), 0700); err != nil {
			t.Fatal(err)
		}
		lifecycleFile(t, filepath.Join(dir, ".codex-plugin"), "plugin.json", []byte(`{"name":"notes","version":"`+version+`","description":"Team notes","author":{"name":"Docs"},"skills":"./skills/"}`))
		lifecycleFile(t, filepath.Join(dir, "skills", "notes"), "SKILL.md", []byte(skill(version)))
		publisher.run("", "agent", "plugins", "publish", dir, "--repo="+repo, "--version="+version, "--server-id=cratectl-plugins")
		stored, err := p.s.DB.ArtifactState(t.Context(), p.source, repo, path(version))
		if err != nil {
			t.Fatal("the published plugin", version, err)
		}
		digests[version] = stored.Digest
	}
	decide := func(version, decision string) {
		t.Helper()
		if err := p.s.DB.Tx(t.Context(), p.source, true, func(tx pgx.Tx) error {
			_, err := store.Decide(t.Context(), tx, p.source, repo, path(version), digests[version], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// machine is a new home with both programs. A job has no terminal.
	machine := func(job ...string) *jfPluginClient {
		t.Helper()
		c := newJFPluginClient(t, p.base, p.caFile, read)
		if err := os.Mkdir(filepath.Join(c.home, ".codex"), 0700); err != nil {
			t.Fatal(err)
		}
		if len(job) == 0 {
			c.env = slices.DeleteFunc(c.env, func(v string) bool { return v == "CI=true" })
		}
		c.env = append(append(c.env, job...), "TERM=dumb", "PATH="+commandDir(t, "codex", codex)+":/usr/bin:/bin")
		return c
	}
	command := func(c *jfPluginClient, program string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir, cmd.Env = c.home, c.env
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), read, "[redacted]"), err
	}
	answer := func(c *jfPluginClient, reply string, args ...string) (string, error) {
		t.Helper()
		return command(c, python, append([]string{"-c", terminalAnswer, "Continue with", reply, c.cli}, args...)...)
	}
	// installed is the version that Codex has, with the text of its skill.
	installed := func(c *jfPluginClient) string {
		t.Helper()
		out, err := command(c, codex, "plugin", "list", "--json")
		var list struct {
			Installed []struct {
				PluginID, Version string
				Enabled           bool
			}
		}
		if at := strings.Index(out, "{"); err != nil || at < 0 || json.Unmarshal([]byte(out[at:]), &list) != nil {
			t.Fatal("codex plugin list", err, out)
		}
		for _, plugin := range list.Installed {
			if plugin.PluginID == "notes@"+repo && plugin.Enabled {
				text := mustRead(t, filepath.Join(c.home, ".codex", "plugins", "cache", repo, "notes", plugin.Version, "skills", "notes", "SKILL.md"))
				if string(text) != skill(plugin.Version) {
					t.Fatal("the installed skill", plugin.Version, string(text))
				}
				return plugin.Version
			}
		}
		return ""
	}
	install := []string{"agent", "plugins", "install", "notes", "--repo=" + repo, "--harness=codex", "--server-id=cratectl-plugins"}
	person := machine()
	publish("1.9.0")
	if out, err := answer(person, "y", install...); err == nil || installed(person) != "" {
		t.Fatal("a version that nobody approved was installed", err, out)
	}
	decide("1.9.0", "allowed")
	if out, err := answer(person, "n", install...); err == nil || !strings.Contains(out, "installation aborted by user") || installed(person) != "" {
		t.Fatal("the person said no", err, out)
	}
	if out, err := answer(person, "y", install...); err != nil || installed(person) != "1.9.0" {
		t.Fatal("jf agent plugins install", err, installed(person), out)
	}
	publish("1.10.0")
	update := []string{"agent", "plugins", "update", "--slug=notes", "--repo=" + repo, "--harness=codex", "--server-id=cratectl-plugins"}
	if out, err := answer(person, "y", update...); installed(person) != "1.9.0" {
		t.Fatal("an update to a version that nobody approved", err, out)
	}
	decide("1.10.0", "allowed")
	if out, err := answer(person, "y", update...); err != nil || installed(person) != "1.10.0" {
		t.Fatal("jf agent plugins update", err, installed(person), out)
	}
	// The client's own search and list commands.
	if out, err := command(person, person.cli, "agent", "plugins", "search", "note", "--repo="+repo, "--format=json", "--server-id=cratectl-plugins"); err != nil || !strings.Contains(out, `"1.10.0"`) || !strings.Contains(out, "Team notes") {
		t.Fatal("jf agent plugins search", err, out)
	}
	if out, err := command(person, person.cli, "agent", "plugins", "list", "--repo="+repo, "--format=json", "--server-id=cratectl-plugins"); err != nil || !strings.Contains(out, `"notes"`) || !strings.Contains(out, `"1.10.0"`) {
		t.Fatal("jf agent plugins list of the repository", err, out)
	}
	if out, err := command(person, person.cli, "agent", "plugins", "list", "--harness=codex", "--global", "--format=json", "--server-id=cratectl-plugins"); err != nil || !strings.Contains(out, `"1.10.0"`) {
		t.Fatal("jf agent plugins list of the machine", err, out)
	}
	careful := machine("CI=true")
	if out, err := command(careful, careful.cli, install...); err == nil || !strings.Contains(strings.ToLower(out), "evidence verification failed") || installed(careful) != "" {
		t.Fatal("a job installed a plugin without evidence", err, out)
	}
	job := []string{"CI=true", "JFROG_AGENT_PLUGINS_DISABLE_QUIET_FAILURE=true"}
	trusting := machine(job...)
	if out, err := command(trusting, trusting.cli, install...); err != nil || installed(trusting) != "1.10.0" {
		t.Fatal("a job that accepts packages without evidence", err, installed(trusting), out)
	}
	exact := machine(job...)
	if out, err := command(exact, exact.cli, append(install, "--version=1.9.0")...); err != nil || installed(exact) != "1.9.0" {
		t.Fatal("an exact version", err, installed(exact), out)
	}
	decide("1.10.0", "denied")
	later := machine(job...)
	if out, err := command(later, later.cli, install...); err != nil || installed(later) != "1.9.0" {
		t.Fatal("after a denial", err, installed(later), out)
	}
}

func TestJFPluginReplica(t *testing.T) {
	p, done := newReplicationPairOn(t, "jf-replica", true, true)
	defer done()
	const repo = "private-plugins"
	p.replicaRepositories(repo, store.AgentPluginsFormat)
	files, _ := pluginFixtures(t)
	for path, data := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", "/artifactory/"+repo+"/"+path, data); w.Code != 201 {
			t.Fatal(path, w.Code)
		}
	}
	if result := p.sync(repo); result["copied"] != 4 {
		t.Fatal(result)
	}
	check := func(version string) {
		t.Helper()
		reader := newJFPluginClient(t, p.rbase, p.caFile, p.replicaReader)
		download := func(path string) []byte {
			t.Helper()
			reader.run("", "rt", "dl", repo+"/"+path, reader.home+"/", "--flat=true", "--fail-no-op", "--server-id=cratectl-plugins")
			data, err := os.ReadFile(filepath.Join(reader.home, filepath.Base(path)))
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		item := readMarket(t, download("claude-marketplace.json"), 2)[1]
		if item.Name != "notes" || item.Version != version || item.Source.URL != p.rbase+"/artifactory/"+repo+"/"+item.Path()+"?sha256="+crypt.Digest(files[item.Path()]) || !bytes.Equal(download(item.Path()), files[item.Path()]) {
			t.Fatal("replica version, origin or bytes", version)
		}
	}
	check("1.10.0")
	const path = "notes/1.10.0/notes-1.10.0.zip"
	p.deny(repo, path, crypt.Digest(files[path]))
	if result := p.sync(repo); result["withdrawn"] != 1 {
		t.Fatal(result)
	}
	check("1.9.0")
	galleryDecide(t, p.s, p.source, repo, path, files[path], "allowed")
	if result := p.sync(repo); result["restored"] != 1 {
		t.Fatal(result)
	}
	check("1.10.0")
}

// Stock JF CLI downloads the marketplace and a pinned ZIP through a proxy of
// another installation's repository. A reviewed proxy offers nothing until
// the exact digest is approved, and offers nothing again once it is denied.
func TestJFPluginProxy(t *testing.T) {
	p, done := newReplicationPairOn(t, "jf-mirror", true, true)
	defer done()
	const origin = "/artifactory/private-plugins/"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "private-plugins", Format: store.AgentPluginsFormat, Access: "restricted"})
	files, _ := pluginFixtures(t)
	for path, data := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", origin+path, data); w.Code != 201 {
			t.Fatal(path, w.Code)
		}
	}
	feed := galleryToken(t, p.ownerDSN, p.source.Tenant, "jf-origin-reader", "reader")
	galleryGrant(t, p.s, p.source, "private-plugins", "jf-origin-reader", true, false)
	p.rs.UpstreamCredentials[p.replica.Tenant+"/jf-origin"] = UpstreamCredential{AllowedURL: p.base + origin, Value: feed}
	pluginProxy(t, p, "plugins-mirror", p.base+origin, "jf-origin", true, 0)
	reader := newJFPluginClient(t, p.rbase, p.caFile, p.replicaReader)
	download := func(path string) []byte {
		t.Helper()
		local := filepath.Join(reader.home, filepath.Base(path))
		if err := os.Remove(local); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		reader.run("", "rt", "dl", "plugins-mirror/"+path, reader.home+"/", "--flat=true", "--fail-no-op", "--server-id=cratectl-plugins")
		data, err := os.ReadFile(local)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const path = "notes/1.10.0/notes-1.10.0.zip"
	readMarket(t, download("claude-marketplace.json"), 0)
	if w := galleryRequest(p.rs, p.replicaReader, "GET", "/artifactory/plugins-mirror/"+path+"?sha256="+crypt.Digest(files[path]), nil); w.Code != 403 {
		t.Fatal("unreviewed archive", w.Code)
	}
	galleryDecide(t, p.rs, p.replica, "plugins-mirror", path, files[path], "allowed")
	item := readMarket(t, download("claude-marketplace.json"), 1)[0]
	if item.Name != "notes" || item.Version != "1.10.0" || item.Source.URL != p.rbase+"/artifactory/plugins-mirror/"+path+"?sha256="+crypt.Digest(files[path]) {
		t.Fatal("mirrored listing", item)
	}
	if !bytes.Equal(download(path), files[path]) {
		t.Fatal("mirrored bytes")
	}
	galleryDecide(t, p.rs, p.replica, "plugins-mirror", path, files[path], "denied")
	readMarket(t, download("claude-marketplace.json"), 0)
}
