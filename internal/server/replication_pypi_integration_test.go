//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// pythonWheel builds a minimal installable wheel with a correct RECORD.
func pythonWheel(t *testing.T, name, version, requires, module string) (string, []byte) {
	t.Helper()
	return pythonWheelTagged(t, name, version, requires, module, "py3")
}

// pythonWheelTagged builds the wheel for one Python tag.
func pythonWheelTagged(t *testing.T, name, version, requires, module, python string) (string, []byte) {
	t.Helper()
	info := name + "-" + version + ".dist-info/"
	metadata := "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"
	if requires != "" {
		metadata += requires + "\n"
	}
	metadata += "\n"
	files := [][2]string{
		{name + "/__init__.py", module},
		{info + "METADATA", metadata},
		{info + "WHEEL", "Wheel-Version: 1.0\nGenerator: cratectl-fixture\nRoot-Is-Purelib: true\nTag: " + python + "-none-any\n"},
	}
	var record strings.Builder
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	for _, f := range files {
		w, err := writer.Create(f[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(f[1]))
		raw, _ := hex.DecodeString(crypt.Digest([]byte(f[1])))
		record.WriteString(f[0] + ",sha256=" + base64.RawURLEncoding.EncodeToString(raw) + "," + strconv.Itoa(len(f[1])) + "\n")
	}
	record.WriteString(info + "RECORD,,\n")
	w, err := writer.Create(info + "RECORD")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(record.String()))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return name + "-" + version + "-" + python + "-none-any.whl", out.Bytes()
}

// Stock twine uploads wheels to a source tenant; a replica in another tenant
// pulls them with their yank state, and stock pip installs and imports the
// dependent package from the replica. A yank at the source reaches the
// replica, which pip then honours; the replica refuses uploads, and a source
// denial of the only installable dependency makes a fresh install fail.
func TestReplicationPullsPyPIDistributionsAndYanksWithStockPip(t *testing.T) {
	replicationPyPIJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsPyPIDistributionsAndYanksWithStockPip(t *testing.T) {
	replicationPyPIJourney(t, true)
}

func replicationPyPIJourney(t *testing.T, installations bool) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// Stock clients come from PATH (CI) or the project client venv (local).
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
	twine := tool("twine")
	venv = filepath.Dir(twine)
	pip, python := filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	for _, path := range []string{pip, python} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("stock pip and python beside twine are required; integration never silently skips", err)
		}
	}
	p, done := newReplicationPairOn(t, "pypi-replica", false, installations)
	defer done()
	const repo = "pythonpkgs"
	p.repositories(repo, "pypi")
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
	version, _ := run(twine, "--version")
	t.Logf("stock %s", strings.SplitN(version, "\n", 2)[0])
	wheels := map[string][]byte{}
	for _, w := range [][4]string{
		{"replicated_words", "1.0", "", "salutation = 'Hello from a replica'\n"},
		{"replicated_words", "1.1", "", "salutation = 'Hello again'\n"},
		{"replicated_greeter", "1.0", "Requires-Dist: replicated-words>=1.0", "from replicated_words import salutation\n"},
	} {
		name, raw := pythonWheel(t, w[0], w[1], w[2], w[3])
		file := filepath.Join(private, name)
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/"+repo+"/", "-u", "token", "-p", p.sourceOwner, file); err != nil {
			t.Fatal("twine upload", name, err, out)
		}
		wheels[name] = raw
	}
	// Yank words 1.1 at the source.
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	if w := api("PUT", "/api/v1/repositories/"+repo+"/yanks", map[string]any{"filename": "replicated_words-1.1-py3-none-any.whl", "yanked": true, "reason": "broken salutation"}, "replication-yank"); w.Code != 200 {
		t.Fatal("yank", w.Code, w.Body.String())
	}
	if got := p.replicate(repo); got["copied"] != 3 {
		t.Fatal("first pass", got)
	}
	index := func() string {
		u, _ := url.Parse(p.rbase + "/pypi/" + repo + "/simple/")
		u.User = url.UserPassword("token", p.replicaReader)
		return u.String()
	}
	installs := 0
	install := func(spec string) (string, string, error) {
		installs++
		target := filepath.Join(private, "site", strconv.Itoa(installs))
		out, err := run(pip, "install", "--no-cache-dir", "--target", target, "--index-url", index(), spec)
		return target, out, err
	}
	target, out, err := install("replicated-greeter")
	if err != nil {
		t.Fatal("pip install from the replica", err, out)
	}
	check := exec.Command(python, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from replicated_greeter import salutation; print(salutation, end='')", target)
	if said, err := check.CombinedOutput(); err != nil || string(said) != "Hello from a replica" {
		t.Fatal("pip honoured the replicated yank and installed words 1.0", err, string(said))
	}
	if out, err := run(twine, "upload", "--repository-url", p.rbase+"/pypi/"+repo+"/", "-u", "token", "-p", p.replicaAdmin, filepath.Join(private, "replicated_words-1.0-py3-none-any.whl")); err == nil {
		t.Fatal("upload to a replica accepted", out)
	}

	// Unyanking at the source reaches the replica.
	if w := api("PUT", "/api/v1/repositories/"+repo+"/yanks", map[string]any{"filename": "replicated_words-1.1-py3-none-any.whl", "yanked": false, "reason": ""}, "replication-unyank"); w.Code != 200 {
		t.Fatal("unyank", w.Code, w.Body.String())
	}
	if got := p.replicate(repo); got["updated"] != 1 {
		t.Fatal("unyank pass", got)
	}
	if target, out, err := install("replicated-words"); err != nil || !strings.Contains(out, "replicated_words-1.1") && !strings.Contains(out, "replicated-words-1.1") {
		t.Fatal("unyanked version from the replica", err, out, target)
	}

	// Yank 1.1 again and deny 1.0 at the source: nothing installable remains.
	if w := api("PUT", "/api/v1/repositories/"+repo+"/yanks", map[string]any{"filename": "replicated_words-1.1-py3-none-any.whl", "yanked": true, "reason": "broken"}, "replication-yank-again"); w.Code != 200 {
		t.Fatal("yank again", w.Code)
	}
	p.deny(repo, "replicated_words-1.0-py3-none-any.whl", crypt.Digest(wheels["replicated_words-1.0-py3-none-any.whl"]))
	if got := p.replicate(repo); got["withdrawn"] != 1 || got["updated"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := install("replicated-greeter"); err == nil {
		t.Fatal("installed a package whose only installable dependency was withdrawn at the source", out)
	}
}
