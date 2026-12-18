//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// slapd runs a stock OpenLDAP directory on a private Unix socket, with no TCP
// port, loaded with test users and groups.
func slapd(t *testing.T, ldif string) string {
	t.Helper()
	uri, _, _ := slapdServer(t, ldif, nil)
	return uri
}

// freeLoopbackPort returns a loopback port that was free a moment ago.
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
}

// slapdServer runs slapd as slapd does and, given a TLS identity, also on
// ephemeral loopback ports: ldaps:// and ldap:// with StartTLS. It returns
// the ldapi, ldaps and ldap URLs; the last two are empty without TLS.
func slapdServer(t *testing.T, ldif string, identity *crypt.LocalTLS) (string, string, string) {
	t.Helper()
	// Homebrew keeps slapd out of PATH; Debian and Ubuntu install it in
	// /usr/sbin, which may be on PATH. The client tools and schema follow
	// the slapd that was found.
	server, err := exec.LookPath("slapd")
	if err != nil {
		server = "/opt/homebrew/opt/openldap/libexec/slapd"
		if _, statErr := os.Stat(server); statErr != nil {
			server = "/usr/sbin/slapd"
		}
	}
	tools, schema := "/opt/homebrew/opt/openldap/bin", "/opt/homebrew/etc/openldap/schema"
	if !strings.HasPrefix(server, "/opt/homebrew/") {
		tools, schema = "/usr/bin", "/etc/ldap/schema"
	}
	if _, err := os.Stat(server); err != nil {
		t.Fatal("stock OpenLDAP slapd is required; integration never silently skips", err)
	}
	// A short path keeps the socket within the platform's limit.
	dir, err := os.MkdirTemp("/tmp", "cratectl-ldap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.MkdirAll(filepath.Join(dir, "data"), 0700)
	modules := ""
	if strings.HasPrefix(server, "/usr/sbin") {
		modules = "modulepath /usr/lib/ldap\nmoduleload back_mdb\n"
		// Ubuntu's AppArmor profile confines /usr/sbin/slapd to its own
		// configuration paths; a private copy runs the same stock binary
		// with this test's configuration.
		stock, err := os.ReadFile(server)
		if err != nil {
			t.Fatal("stock slapd", err)
		}
		server = filepath.Join(dir, "slapd")
		if err := os.WriteFile(server, stock, 0700); err != nil {
			t.Fatal(err)
		}
	}
	tlsConfig, listeners, ldaps, starttls := "", "", "", ""
	if identity != nil {
		for name, value := range map[string]string{"ca.pem": identity.CA, "cert.pem": identity.Certificate, "key.pem": identity.Key} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
		tlsConfig = "TLSCACertificateFile " + dir + "/ca.pem\nTLSCertificateFile " + dir + "/cert.pem\nTLSCertificateKeyFile " + dir + "/key.pem\n"
		ldaps, starttls = "ldaps://127.0.0.1:"+freeLoopbackPort(t), "ldap://127.0.0.1:"+freeLoopbackPort(t)
		listeners = " " + ldaps + "/ " + starttls + "/"
	}
	config := modules + "include " + schema + "/core.schema\ninclude " + schema + "/cosine.schema\ninclude " + schema + "/inetorgperson.schema\n" + tlsConfig +
		"pidfile " + dir + "/slapd.pid\ndatabase mdb\nmaxsize 10485760\nsuffix \"dc=acme,dc=test\"\nrootdn \"cn=admin,dc=acme,dc=test\"\nrootpw admin-secret\ndirectory " + dir + "/data\n"
	os.WriteFile(filepath.Join(dir, "slapd.conf"), []byte(config), 0600)
	socket := url.PathEscape(filepath.Join(dir, "s"))
	socket = strings.ReplaceAll(socket, "/", "%2F")
	uri := "ldapi://" + socket
	cmd := exec.Command(server, "-f", filepath.Join(dir, "slapd.conf"), "-h", uri+listeners, "-d", "0")
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal("slapd", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for attempt := 0; ; attempt++ {
		if _, err := os.Stat(filepath.Join(dir, "s")); err == nil {
			break
		}
		if attempt > 100 {
			t.Fatal("slapd did not start", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	os.WriteFile(filepath.Join(dir, "data.ldif"), []byte(ldif), 0600)
	// The socket appears just before slapd accepts connections.
	for attempt := 0; ; attempt++ {
		add := exec.Command(filepath.Join(tools, "ldapadd"), "-H", uri, "-x", "-D", "cn=admin,dc=acme,dc=test", "-w", "admin-secret", "-f", filepath.Join(dir, "data.ldif"))
		out, err := add.CombinedOutput()
		if err == nil {
			break
		}
		if attempt > 50 || !strings.Contains(string(out), "Can't contact") {
			t.Fatal("ldapadd", err, string(out), log.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	// cratectl names the socket by its path.
	return "ldapi://" + filepath.Join(dir, "s"), ldaps, starttls
}

const directoryFixture = `dn: dc=acme,dc=test
objectClass: dcObject
objectClass: organization
dc: acme
o: Acme

dn: ou=people,dc=acme,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=acme,dc=test
objectClass: organizationalUnit
ou: groups
` + `
dn: uid=alice,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: Writer
userPassword: alice-directory-pass

dn: uid=bob,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: bob
cn: Bob
sn: Reader
userPassword: bob-directory-pass

dn: uid=carol,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: carol
cn: Carol
sn: Unmapped
userPassword: carol-directory-pass

dn: uid=dave,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: dave
cn: Dave
sn: Throttled
userPassword: dave-directory-pass

dn: cn=artifact-writers,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: artifact-writers
member: uid=alice,ou=people,dc=acme,dc=test

dn: cn=artifact-readers,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: artifact-readers
member: uid=bob,ou=people,dc=acme,dc=test
member: uid=dave,ou=people,dc=acme,dc=test

dn: cn=marketing,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: marketing
member: uid=carol,ou=people,dc=acme,dc=test
`

// Directory users sign in to native clients with USER@TENANT and their
// directory password. Against a stock OpenLDAP directory, stock twine
// publishes as a member of the writers group and stock pip installs as a
// reader; the reader cannot publish, an unmapped user, a wrong password,
// another tenant and a disabled directory are refused, repeated failures are
// throttled, and sign-ins are journaled.
func TestLDAPDirectorySignInWithStockClients(t *testing.T) {
	uri := slapd(t, directoryFixture)
	root, _ := filepath.Abs("../..")
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	twine, pip, python := filepath.Join(venv, "twine"), filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	if found, err := exec.LookPath("twine"); err == nil {
		twine, venv = found, filepath.Dir(found)
		pip, python = filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	}
	if _, err := os.Stat(twine); err != nil {
		t.Fatal("stock twine and pip are required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "directory-other")
	defer done()
	tenant := p.source.Tenant
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pydir", Format: "pypi", Mode: "hosted", Access: "tenant"})
	settings := func(enabled bool) string {
		raw, _ := json.Marshal(map[string]any{"enabled": enabled, "config": map[string]any{"url": uri, "user_dn_template": "uid={user},ou=people,dc=acme,dc=test",
			"group_base_dn": "ou=groups,dc=acme,dc=test", "group_filter": "(&(objectClass=groupOfNames)(member={dn}))",
			"role_mappings": map[string]string{"cn=artifact-writers,ou=groups,dc=acme,dc=test": "writer", "cn=artifact-readers,ou=groups,dc=acme,dc=test": "reader"}}})
		return string(raw)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/directory", `{"enabled": true, "config": {"url": "ldap://directory.example.test", "user_dn_template": "uid=x", "group_base_dn": "", "group_filter": "", "role_mappings": {}}}`); w.Code < 400 {
		t.Fatal("an invalid directory was accepted", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/directory", settings(true)); w.Code != 200 {
		t.Fatal("configure directory", w.Code, w.Body.String())
	}
	private := t.TempDir()
	env := []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	run := func(program string, args ...string) (string, error) {
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	name, raw := pythonWheel(t, "directory_words", "1.0", "", "salutation = 'Hello from the directory'\n")
	wheel := filepath.Join(private, name)
	os.WriteFile(wheel, raw, 0600)
	upload := func(user, password string) error {
		out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/pydir/", "-u", user+"@"+tenant, "-p", password, wheel)
		if err != nil {
			t.Log(out)
		}
		return err
	}
	if upload("bob", "bob-directory-pass") == nil {
		t.Fatal("a directory reader published")
	}
	if upload("alice", "alice-directory-pass") != nil {
		t.Fatal("a directory writer could not publish")
	}
	install := func(user, password string) error {
		index, _ := url.Parse(p.base + "/pypi/pydir/simple/")
		index.User = url.UserPassword(user+"@"+tenant, password)
		target := filepath.Join(private, "site-"+user+"-"+time.Now().Format("150405.000000"))
		_, err := run(pip, "install", "--no-cache-dir", "--target", target, "--index-url", index.String(), "directory-words==1.0")
		if err == nil {
			check := exec.Command(python, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from directory_words import salutation; print(salutation, end='')", target)
			if said, err := check.Output(); err != nil || string(said) != "Hello from the directory" {
				t.Fatal("import", err, string(said))
			}
		}
		return err
	}
	if install("bob", "bob-directory-pass") != nil {
		t.Fatal("a directory reader could not install")
	}
	for _, refused := range [][2]string{{"carol", "carol-directory-pass"}, {"bob", "wrong-pass"}, {"nobody", "x"}} {
		if install(refused[0], refused[1]) == nil {
			t.Fatal("installed with refused credentials", refused[0])
		}
	}
	// Another tenant has no directory: its USER@TENANT names do not resolve.
	if w := basicRequest(t, p.s, "bob@"+p.replica.Tenant, "bob-directory-pass", "/api/v1/repositories"); w != 401 {
		t.Fatal("another tenant accepted the directory user", w)
	}
	// Ten failures throttle the user even with the right password.
	for range 10 {
		basicRequest(t, p.s, "dave@"+tenant, "wrong", "/api/v1/repositories")
	}
	if w := basicRequest(t, p.s, "dave@"+tenant, "dave-directory-pass", "/api/v1/repositories"); w != 401 {
		t.Fatal("throttling did not apply", w)
	}
	// Sign-ins are journaled.
	head, err := p.s.DB.JournalCheckpoint(context.Background(), p.source)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.s.DB.JournalPage(context.Background(), p.source, store.JournalRange{Through: head.Sequence, ThroughHash: head.Hash, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	journal, _ := json.Marshal(page)
	if !strings.Contains(string(journal), "identity.directory.login") || !strings.Contains(string(journal), `\"actor\":\"alice\"`) || strings.Contains(string(journal), "alice-directory-pass") {
		t.Fatal("directory sign-ins are not journaled correctly")
	}
	// Disabling the directory ends sign-ins at once.
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/directory", settings(false)); w.Code != 200 {
		t.Fatal("disable directory", w.Code)
	}
	if install("bob", "bob-directory-pass") == nil {
		t.Fatal("installed through a disabled directory")
	}
}

func basicRequest(t *testing.T, s *Server, user, password, target string) int {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	r.SetBasicAuth(user, password)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Code
}

const nestedDirectoryFixture = `dn: dc=acme,dc=test
objectClass: dcObject
objectClass: organization
dc: acme
o: Acme

dn: ou=people,dc=acme,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=acme,dc=test
objectClass: organizationalUnit
ou: groups

dn: uid=erin,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: erin
cn: Erin
sn: Nested
userPassword: erin-directory-pass

dn: uid=frank,ou=people,dc=acme,dc=test
objectClass: inetOrgPerson
uid: frank
cn: Frank
sn: Cycle
userPassword: frank-directory-pass

dn: cn=release-engineers,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: release-engineers
member: uid=erin,ou=people,dc=acme,dc=test

dn: cn=platform,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: platform
member: cn=release-engineers,ou=groups,dc=acme,dc=test

dn: cn=artifact-writers,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: artifact-writers
member: cn=platform,ou=groups,dc=acme,dc=test

dn: cn=loop-a,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: loop-a
member: uid=frank,ou=people,dc=acme,dc=test

dn: cn=loop-b,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: loop-b
member: cn=loop-a,ou=groups,dc=acme,dc=test

dn: cn=artifact-readers,ou=groups,dc=acme,dc=test
objectClass: groupOfNames
cn: artifact-readers
member: cn=loop-b,ou=groups,dc=acme,dc=test
`

// The directory is stock OpenLDAP serving ldaps:// and StartTLS on loopback
// ports under a generated identity whose CA the tenant configures. Stock
// curl, over HTTPS, signs in as directory users. erin's writer role comes
// from a group two levels below the mapped writers group, and frank's reader
// role through a membership cycle; both count only with nested_groups. A
// directory whose certificate the configured CA did not issue refuses every
// sign-in.
func TestLDAPDirectoryOverTLSWithNestedGroupsAndStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	identity, err := crypt.LocalIdentity("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypt.LocalIdentity("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, ldaps, starttls := slapdServer(t, nestedDirectoryFixture, &identity)
	p, done := newReplicationPairWith(t, "ldaps-other", true)
	defer done()
	tenant := p.source.Tenant
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	configure := func(uri, ca string, nested bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"enabled": true, "config": map[string]any{"url": uri, "ca_pem": ca, "nested_groups": nested,
			"user_dn_template": "uid={user},ou=people,dc=acme,dc=test", "group_base_dn": "ou=groups,dc=acme,dc=test",
			"group_filter":  "(&(objectClass=groupOfNames)(member={dn}))",
			"role_mappings": map[string]string{"cn=artifact-writers,ou=groups,dc=acme,dc=test": "writer", "cn=artifact-readers,ou=groups,dc=acme,dc=test": "reader"}}})
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/directory", string(raw)); w.Code != 200 {
			t.Fatal("configure directory", uri, w.Code, w.Body.String())
		}
	}
	private := t.TempDir()
	upload := filepath.Join(private, "notes.txt")
	if err := os.WriteFile(upload, []byte("released through a nested directory group\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// request runs stock curl as USER@TENANT and returns the HTTP status.
	request := func(user, password, method, path string) int {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--cacert", p.caFile, "--user", user + "@" + tenant + ":" + password, "--output", "/dev/null", "--write-out", "%{http_code}"}
		if method == "PUT" {
			args = append(args, "--upload-file", upload)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+"/r/files/"+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err, out.String())
		}
		code, _ := strconv.Atoi(out.String())
		return code
	}

	// Over ldaps://, without nested groups, neither has a mapped role.
	configure(ldaps, identity.CA, false)
	if code := request("erin", "erin-directory-pass", "PUT", "notes/1.0/notes.txt"); code != 401 {
		t.Fatal("a member of a nested group was granted a role without nested_groups", code)
	}
	if code := request("frank", "frank-directory-pass", "GET", "notes/1.0/notes.txt"); code != 401 {
		t.Fatal("a member through a cycle was granted a role without nested_groups", code)
	}
	// With nested groups, erin writes and frank reads.
	configure(ldaps, identity.CA, true)
	if code := request("erin", "erin-directory-pass", "PUT", "notes/1.0/notes.txt"); code != 201 {
		t.Fatal("a nested writer could not publish over ldaps://", code)
	}
	if code := request("frank", "frank-directory-pass", "GET", "notes/1.0/notes.txt"); code != 200 {
		t.Fatal("a reader through a membership cycle could not read", code)
	}
	if code := request("frank", "frank-directory-pass", "PUT", "notes/1.1/notes.txt"); code != 403 {
		t.Fatal("a reader published", code)
	}
	if code := request("erin", "wrong-pass", "GET", "notes/1.0/notes.txt"); code != 401 {
		t.Fatal("a wrong password was accepted", code)
	}
	// ldap:// upgrades with StartTLS under the same CA.
	configure(starttls, identity.CA, true)
	if code := request("erin", "erin-directory-pass", "PUT", "notes/1.2/notes.txt"); code != 201 {
		t.Fatal("a nested writer could not publish over StartTLS", code)
	}
	// Another CA does not trust the directory's certificate, on either URL.
	for _, uri := range []string{ldaps, starttls} {
		configure(uri, other.CA, true)
		if code := request("erin", "erin-directory-pass", "GET", "notes/1.0/notes.txt"); code != 401 {
			t.Fatal("signed in to a directory whose certificate the configured CA did not issue", uri, code)
		}
	}
}
