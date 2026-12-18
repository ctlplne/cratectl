//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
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

// With stock curl an administrator defines a repository template, creates
// repositories from it and changes it; stock twine and pip then publish to
// and install from a repository made from the template. Readers cannot
// manage templates, invalid templates and duplicate names are refused,
// changing or deleting a template leaves existing repositories as they were,
// and another tenant cannot see or use the template. A template can also give
// restricted repositories their grants and owners: its write grant
// publishes, its read grant installs, actors without a grant and its owner
// (who has no content access) cannot install, and the owner can grant read.
func TestRepositoryTemplatesCreateWorkingRepositoriesWithStockClients(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	tool := func(name string) string {
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		local := filepath.Join(venv, name)
		if _, err := os.Stat(local); err != nil {
			t.Fatal("stock "+name+" is required; integration never silently skips", err)
		}
		return local
	}
	twine, curl := tool("twine"), tool("curl")
	venv = filepath.Dir(twine)
	pip, python := filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	p, done := newReplicationPair(t, "templates-other")
	defer done()
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	env := []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	run := func(program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	calls := 0
	call := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: templates-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		out, err := run(curl, append(args, p.base+target)...)
		if err != nil {
			t.Fatal("curl", err, out)
		}
		n := strings.LastIndexByte(out, '\n')
		code, _ := strconv.Atoi(out[n+1:])
		return code, out[:n]
	}
	template := `{"definition": {"format": "pypi", "mode": "hosted", "access": "tenant", "require_review": false, "settings": {}}, "labels": {"team": "python", "tier": "prod"}}`
	if code, _ := call(reader, "PUT", "/api/v1/templates/python-team", template); code != 403 {
		t.Fatal("a reader defined a template", code)
	}
	for _, bad := range []string{
		`{"definition": {"name": "fixed", "format": "pypi", "mode": "hosted", "access": "tenant", "settings": {}}}`,
		`{"definition": {"format": "nonesuch", "mode": "hosted", "access": "tenant", "settings": {}}}`,
		`{"definition": {"format": "pypi", "mode": "hosted", "access": "tenant", "settings": {}}, "labels": {"Bad Key": "x"}}`,
	} {
		if code, _ := call(p.sourceOwner, "PUT", "/api/v1/templates/broken", bad); code < 400 {
			t.Fatal("an invalid template was accepted", bad, code)
		}
	}
	if code, body := call(p.sourceOwner, "PUT", "/api/v1/templates/python-team", template); code != 200 || !strings.Contains(body, `"revision":1`) {
		t.Fatal("define template", code, body)
	}
	for _, name := range []string{"py-alpha", "py-beta"} {
		if code, body := call(p.sourceOwner, "POST", "/api/v1/repositories", `{"name": "`+name+`", "template": "python-team"}`); code != 201 {
			t.Fatal("create from template", name, code, body)
		}
	}
	if code, _ := call(p.sourceOwner, "POST", "/api/v1/repositories", `{"name": "py-alpha", "template": "python-team"}`); code != 409 {
		t.Fatal("a duplicate repository name was accepted", code)
	}
	if code, _ := call(p.sourceOwner, "POST", "/api/v1/repositories", `{"name": "py-gamma", "template": "missing"}`); code != 404 {
		t.Fatal("a missing template was instantiated", code)
	}
	if code, body := call(reader, "GET", "/api/v1/repositories?label="+url.QueryEscape("team=python"), ""); code != 200 || !strings.Contains(body, `"py-alpha"`) || !strings.Contains(body, `"py-beta"`) {
		t.Fatal("template labels", code, body)
	}

	// A repository made from the template works with stock clients.
	name, raw := pythonWheel(t, "templated_words", "1.0", "", "salutation = 'Hello from a template'\n")
	file := filepath.Join(private, name)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/py-alpha/", "-u", "token", "-p", p.sourceOwner, file); err != nil {
		t.Fatal("twine upload", err, out)
	}
	index, _ := url.Parse(p.base + "/pypi/py-alpha/simple/")
	index.User = url.UserPassword("token", reader)
	target := filepath.Join(private, "site")
	if out, err := run(pip, "install", "--no-cache-dir", "--target", target, "--index-url", index.String(), "templated-words==1.0"); err != nil {
		t.Fatal("pip install", err, out)
	}
	check := exec.Command(python, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from templated_words import salutation; print(salutation, end='')", target)
	if said, err := check.Output(); err != nil || string(said) != "Hello from a template" {
		t.Fatal("import", err, string(said))
	}

	// Changing the template leaves existing repositories alone.
	changed := strings.Replace(template, `"require_review": false`, `"require_review": true`, 1)
	if code, body := call(p.sourceOwner, "PUT", "/api/v1/templates/python-team", changed); code != 200 || !strings.Contains(body, `"revision":2`) {
		t.Fatal("change template", code, body)
	}
	if code, _ := call(p.sourceOwner, "POST", "/api/v1/repositories", `{"name": "py-gamma", "template": "python-team"}`); code != 201 {
		t.Fatal("create from the changed template", code)
	}
	if code, body := call(p.sourceOwner, "GET", "/api/v1/repositories", ""); code != 200 || !strings.Contains(body, `"name":"py-gamma","format":"pypi","mode":"hosted","require_review":true`) || !strings.Contains(body, `"name":"py-alpha","format":"pypi","mode":"hosted","require_review":false`) {
		t.Fatal("template change reached an existing repository", code, body)
	}
	if code, _ := call(p.sourceOwner, "DELETE", "/api/v1/templates/python-team", ""); code != 200 {
		t.Fatal("delete template", code)
	}
	if out, err := run(pip, "install", "--no-cache-dir", "--target", filepath.Join(private, "site2"), "--index-url", index.String(), "templated-words==1.0"); err != nil {
		t.Fatal("a repository stopped working after its template was deleted", err, out)
	}
	// Another tenant never sees this tenant's templates.
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/templates/shared-name", template); code != 200 {
		t.Fatal("second template", code)
	}
	if code, body := call(p.replicaAdmin, "GET", "/api/v1/templates", ""); code != 200 || strings.Contains(body, "shared-name") {
		t.Fatal("another tenant listed templates", code, body)
	}
	if code, _ := call(p.replicaAdmin, "POST", "/api/v1/repositories", `{"name": "stolen", "template": "shared-name"}`); code != 404 {
		t.Fatal("another tenant used a template", code)
	}

	// A template gives each restricted repository its grants and owners.
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	writer, outsider, owner := provision("template-writer", "writer"), provisionReader(t, p, "template-outsider"), provision("template-owner", "reader")
	definition := `"definition": {"format": "pypi", "mode": "hosted", "access": "restricted", "require_review": false, "settings": {}}, "labels": {"team": "python"}`
	for name, access := range map[string]string{
		"write without read": `{"grants": [{"actor": "template-writer", "write": true}]}`,
		"duplicate grant":    `{"grants": [{"actor": "template-reader", "read": true}, {"actor": "template-reader", "read": true, "write": true}]}`,
		"invalid owner":      `{"owners": ["Template Owner"]}`,
		"unknown field":      `{"grants": [], "admins": ["template-owner"]}`,
	} {
		if code, body := call(p.sourceOwner, "PUT", "/api/v1/templates/broken-access", `{`+definition+`, "access": `+access+`}`); code != 400 {
			t.Fatal("invalid template access accepted", name, code, body)
		}
	}
	restricted := `{` + definition + `, "access": {"grants": [{"actor": "template-reader", "read": true}, {"actor": "template-writer", "read": true, "write": true}], "owners": ["template-owner"]}}`
	if code, body := call(p.sourceOwner, "PUT", "/api/v1/templates/restricted-python", restricted); code != 200 || !strings.Contains(body, `"owners":["template-owner"]`) {
		t.Fatal("define restricted template", code, body)
	}
	if code, body := call(p.sourceOwner, "POST", "/api/v1/repositories", `{"name": "py-restricted", "template": "restricted-python"}`); code != 201 ||
		!strings.Contains(body, `"template_access":{"grants":[{"actor":"template-reader","read":true,"write":false},{"actor":"template-writer","read":true,"write":true}],"owners":["template-owner"]}`) {
		t.Fatal("create from the restricted template", code, body)
	}
	upload := func(token string) error {
		out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/py-restricted/", "-u", "token", "-p", token, file)
		if err != nil {
			t.Log(out)
		}
		return err
	}
	install := func(token, site string) error {
		index, _ := url.Parse(p.base + "/pypi/py-restricted/simple/")
		index.User = url.UserPassword("token", token)
		_, err := run(pip, "install", "--no-cache-dir", "--target", filepath.Join(private, site), "--index-url", index.String(), "templated-words==1.0")
		return err
	}
	if upload(reader) == nil {
		t.Fatal("a read grant published")
	}
	if err := upload(writer); err != nil {
		t.Fatal("the template's write grant could not publish", err)
	}
	if err := install(reader, "site-restricted-reader"); err != nil {
		t.Fatal("the template's read grant could not install", err)
	}
	for who, token := range map[string]string{"an actor without a grant": outsider, "an owner without content access": owner} {
		if install(token, "site-restricted-"+strings.ReplaceAll(who, " ", "-")) == nil {
			t.Fatal("installed from the restricted repository as", who)
		}
	}
	// The template's owner manages the repository's grants.
	if code, body := call(owner, "PUT", "/api/v1/repositories/py-restricted/grants", `{"actor": "template-outsider", "read": true, "write": false}`); code != 200 {
		t.Fatal("the template's owner could not grant read", code, body)
	}
	if err := install(outsider, "site-restricted-granted"); err != nil {
		t.Fatal("an owner's grant did not allow an install", err)
	}
	if code, _ := call(owner, "PUT", "/api/v1/repositories/py-alpha/grants", `{"actor": "template-outsider", "read": true, "write": false}`); code != 403 {
		t.Fatal("the template's owner managed a repository it does not own", code)
	}
}
