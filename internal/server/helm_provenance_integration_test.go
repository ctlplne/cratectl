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
	"ctlplne.dev/cratectl/internal/upstream"
)

// TestHelmProvenanceWithStockHelmAndGnuPG publishes charts signed by stock
// Helm (helm package --sign, a GnuPG key the publisher owns) with their
// provenance files and verifies them with stock helm pull --verify against the
// publisher's public keyring, from the hosted repository, a group and a
// replica, and through a proxy of the signed repository and a group with that
// proxy as a member, which fetch the upstream file at the archive URL with
// .prov appended. A provenance file must name the published archive's
// digest, the archive must come first, and both are immutable. The client
// refuses an unsigned chart and a signature under a key it does not trust;
// denying the provenance file or the chart withholds the file. cratectl never
// signs.
func TestHelmProvenanceWithStockHelmAndGnuPG(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "helm-provenance-replica")
	defer done()
	ctx := context.Background()
	const repo, group = "signed-charts", "signed-group"
	p.replicaRepositories(repo, store.HelmFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: group, Format: store.HelmFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, "chart-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// The publishers' keys. gpg-agent's socket lives in the home directory, so
	// it gets a short path; the agent is stopped with the test.
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	gpgEnv := []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}
	defer func() {
		cmd := exec.Command(filepath.Join(filepath.Dir(gpg), "gpgconf"), "--kill", "gpg-agent")
		cmd.Env = gpgEnv
		_ = cmd.Run()
		os.RemoveAll(home)
	}()
	runGPG := func(output string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(gpg, append([]string{"--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = gpgEnv, &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("gpg", args, err, stderr.String())
		}
		if output != "" {
			if err := os.WriteFile(output, out.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	keyring := func(name string) (secret, public string) {
		identity := name + " Publisher <" + strings.ToLower(name) + "@example.invalid>"
		runGPG("", "--quick-gen-key", identity, "rsa3072", "sign", "1d")
		secret, public = filepath.Join(private, strings.ToLower(name)+"-secret.gpg"), filepath.Join(private, strings.ToLower(name)+".gpg")
		runGPG(secret, "--export-secret-keys", identity)
		runGPG(public, "--export", identity)
		return secret, public
	}
	chartSecret, chartPublic := keyring("Chart")
	_, otherPublic := keyring("Other")
	t.Logf("stock %s", strings.SplitN(func() string {
		out, _ := exec.Command(gpg, "--version").Output()
		return string(out)
	}(), "\n", 2)[0])

	runHelm := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	mustHelm := func(args ...string) string {
		t.Helper()
		out, err := runHelm("", args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	t.Logf("stock helm %s", strings.TrimSpace(mustHelm("version", "--short")))
	packages := 0
	// pack packages a chart, signed with secret's key when given, into its
	// own directory and returns the archive path.
	pack := func(name, version, values, secret, signer string) string {
		t.Helper()
		packages++
		dir := filepath.Join(private, "src", strings.Repeat("x", packages), name)
		for file, body := range map[string]string{
			"Chart.yaml":               "apiVersion: v2\nname: " + name + "\nversion: " + version + "\ndescription: signed " + name + "\ntype: application\n",
			"values.yaml":              values,
			"templates/configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\ndata:\n  replicas: {{ .Values.replicas | quote }}\n",
		} {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("chart source", path, err)
			}
		}
		args := []string{"package", dir, "--destination", filepath.Dir(dir)}
		if secret != "" {
			args = append(args, "--sign", "--key", signer, "--keyring", secret)
		}
		mustHelm(args...)
		return filepath.Join(filepath.Dir(dir), name+"-"+version+".tgz")
	}
	put := func(path string, body []byte) (int, string) {
		t.Helper()
		media := "application/gzip"
		if strings.HasSuffix(path, ".prov") {
			media = "application/octet-stream"
		}
		w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/helm/"+repo+"/charts/"+path, body, media)
		return w.Code, w.Body.String()
	}

	web := pack("web", "1.0.0", "replicas: 1\n", chartSecret, "Chart Publisher")
	webProvenance := mustRead(t, web+".prov")
	if !bytes.Contains(webProvenance, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		t.Fatal("helm package --sign wrote no clear-signed provenance", string(webProvenance))
	}
	// The provenance file must follow its archive.
	if code, body := put("web-1.0.0.tgz.prov", webProvenance); code != 409 || !strings.Contains(body, "helm_chart_missing") {
		t.Fatal("provenance before its archive", code, body)
	}
	for _, path := range []string{"web-1.0.0.tgz", "web-1.0.0.tgz.prov", "web-1.0.0.tgz.prov"} {
		raw := webProvenance
		if !strings.HasSuffix(path, ".prov") {
			raw = mustRead(t, web)
		}
		if code, body := put(path, raw); code != 201 {
			t.Fatal("publish", path, code, body)
		}
	}
	// Another archive of the same coordinate, signed by the same key, binds a
	// different digest; other bytes binding the published archive (here an
	// added armor header) cannot replace the immutable file; a file names
	// exactly its own coordinate.
	rebuilt := pack("web", "1.0.0", "replicas: 2\n", chartSecret, "Chart Publisher")
	if code, body := put("web-1.0.0.tgz.prov", mustRead(t, rebuilt+".prov")); code != 409 || !strings.Contains(body, "helm_provenance_mismatch") {
		t.Fatal("provenance of another archive", code, body)
	}
	replaced := bytes.Replace(webProvenance, []byte("-----BEGIN PGP SIGNATURE-----\n"), []byte("-----BEGIN PGP SIGNATURE-----\nComment: replaced\n"), 1)
	if bytes.Equal(replaced, webProvenance) {
		t.Fatal("the signature block has an unexpected shape", string(webProvenance))
	}
	if code, body := put("web-1.0.0.tgz.prov", replaced); code != 409 {
		t.Fatal("replaced an immutable provenance file", code, body)
	}
	for path, raw := range map[string][]byte{
		"web-2.0.0.tgz.prov": webProvenance,
		"web-1.0.0.tgz.prov": bytes.Replace(webProvenance, []byte("files:"), []byte("file:"), 1),
	} {
		if code, body := put(path, raw); code != 400 || !strings.Contains(body, "invalid_helm_provenance") {
			t.Fatal("malformed or misplaced provenance", path, code, body)
		}
	}
	unsigned := pack("web", "2.0.0", "replicas: 1\n", "", "")
	cache := pack("cache", "0.1.0", "replicas: 1\n", chartSecret, "Chart Publisher")
	// A version with the leading v stock Helm accepts, beside a plain one.
	tool, oldTool := pack("tool", "v0.3.1", "replicas: 1\n", chartSecret, "Chart Publisher"), pack("tool", "0.2.0", "replicas: 1\n", "", "")
	for path, file := range map[string]string{"web-2.0.0.tgz": unsigned, "cache-0.1.0.tgz": cache, "tool-v0.3.1.tgz": tool, "tool-0.2.0.tgz": oldTool} {
		if code, body := put(path, mustRead(t, file)); code != 201 {
			t.Fatal("publish", path, code, body)
		}
	}
	for path, file := range map[string]string{"cache-0.1.0.tgz.prov": cache, "tool-v0.3.1.tgz.prov": tool} {
		if code, body := put(path, mustRead(t, file+".prov")); code != 201 {
			t.Fatal("publish provenance", path, code, body)
		}
	}
	var index helmIndexFile
	if w := nugetHTTP(t, p.s, reader, "GET", "/helm/"+repo+"/index.yaml", nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &index) != nil ||
		len(index.Entries["tool"]) != 2 || index.Entries["tool"][0].Version != "v0.3.1" || index.Entries["tool"][1].Version != "0.2.0" {
		t.Fatal("index order of a v-prefixed version", w.Code, w.Body.String())
	}

	add := func(alias, url, token string) {
		t.Helper()
		if out, err := runHelm(token, "repo", "add", alias, url, "--username", "token", "--password-stdin"); err != nil {
			t.Fatal("helm repo add", alias, err, out)
		}
	}
	add("signed", p.base+"/helm/"+repo, reader)
	add("grouped", p.base+"/helm/"+group, reader)
	pulls := 0
	pull := func(alias, chart, version, trusted string) (string, error) {
		t.Helper()
		pulls++
		destination := filepath.Join(private, "pulled", strings.Repeat("p", pulls))
		if err := os.MkdirAll(destination, 0700); err != nil {
			t.Fatal(err)
		}
		args := []string{"pull", alias + "/" + chart, "--version", version, "--destination", destination}
		if trusted != "" {
			args = append(args, "--verify", "--keyring", trusted)
		}
		out, err := runHelm("", args...)
		if err == nil && trusted != "" && chart == "web" && version == "1.0.0" &&
			!bytes.Equal(mustRead(t, filepath.Join(destination, "web-1.0.0.tgz.prov")), webProvenance) {
			t.Fatal("helm kept different provenance bytes", alias)
		}
		return out, err
	}
	for _, alias := range []string{"signed", "grouped"} {
		if out, err := pull(alias, "web", "1.0.0", chartPublic); err != nil {
			t.Fatal("helm pull --verify of a signed chart", alias, err, out)
		}
		if out, err := pull(alias, "cache", "0.1.0", chartPublic); err != nil {
			t.Fatal("helm pull --verify of a signed chart", alias, err, out)
		}
		if out, err := pull(alias, "tool", "v0.3.1", chartPublic); err != nil {
			t.Fatal("helm pull --verify of a signed v-prefixed chart", alias, err, out)
		}
		if out, err := pull(alias, "web", "1.0.0", otherPublic); err == nil {
			t.Fatal("helm verified a signature under an untrusted key", alias, out)
		}
		if out, err := pull(alias, "web", "2.0.0", chartPublic); err == nil {
			t.Fatal("helm verified a chart without provenance", alias, out)
		}
	}

	// A replica copies provenance files with their archives.
	if got := p.sync(repo); got["copied"] != 8 {
		t.Fatal("replication pass", got)
	}
	add("replica", p.rbase+"/helm/"+repo, p.replicaReader)
	for _, c := range [][2]string{{"web", "1.0.0"}, {"tool", "v0.3.1"}} {
		if out, err := pull("replica", c[0], c[1], chartPublic); err != nil {
			t.Fatal("helm pull --verify from a replica", c, err, out)
		}
	}

	// A proxy of the signed repository fetches each upstream provenance file
	// beside its archive, behind an origin path that answers without
	// cratectl's private cache headers; so does a group with the proxy as its
	// only member. A chart without an upstream file still fails verification,
	// and denying the proxy's cached file withholds it.
	const originBase, proxy, proxyGroup = "/helm-origin/", "signed-proxy", "signed-proxy-group"
	origin := func(w http.ResponseWriter, r *http.Request) bool {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			return false
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path, forwarded.RequestURI = "/helm/"+repo+"/"+rest, ""
		recorded := httptest.NewRecorder()
		p.s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			if k != "Cache-Control" && k != "Pragma" && k != "Expires" && k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
		return true
	}
	p.intercept.Store(&origin)
	config := upstream.Config{URL: p.base + originBase, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "helm-provenance-origin"}
	p.s.UpstreamCredentials[p.source.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: reader, AllowedURL: config.URL}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: proxy, Format: store.HelmFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config,
			Cache: store.CacheSettings{FreshSeconds: 60, StaleSeconds: 600, NegativeSeconds: 1}}},
		store.Repository{Name: proxyGroup, Format: store.HelmFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy}}})
	add("proxied", p.base+"/helm/"+proxy, reader)
	add("proxy-grouped", p.base+"/helm/"+proxyGroup, reader)
	for _, alias := range []string{"proxied", "proxy-grouped"} {
		if out, err := pull(alias, "web", "1.0.0", chartPublic); err != nil {
			t.Fatal("helm pull --verify through a proxy", alias, err, out)
		}
		if out, err := pull(alias, "web", "1.0.0", otherPublic); err == nil {
			t.Fatal("helm verified a proxied signature under an untrusted key", alias, out)
		}
		if out, err := pull(alias, "web", "2.0.0", chartPublic); err == nil {
			t.Fatal("helm verified a proxied chart without provenance", alias, out)
		}
	}
	webDigest := crypt.Digest(mustRead(t, web))
	if w := nugetHTTP(t, p.s, reader, "GET", "/helm/"+proxy+"/sha256/"+webDigest+"/web-1.0.0.tgz.prov", nil, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), webProvenance) {
		t.Fatal("proxied provenance file", w.Code, w.Body.String())
	}
	p.deny(proxy, "sha256/"+webDigest+"/web-1.0.0.tgz.prov", crypt.Digest(webProvenance))
	for _, alias := range []string{"proxied", "proxy-grouped"} {
		if out, err := pull(alias, "web", "1.0.0", chartPublic); err == nil {
			t.Fatal("helm verified with a provenance file denied in the proxy", alias, out)
		}
	}

	// Denying the provenance file withholds it: verification fails while the
	// chart itself stays consumable. Denying a chart withholds its file too.
	p.deny(repo, "charts/web-1.0.0.tgz.prov", crypt.Digest(webProvenance))
	for _, alias := range []string{"signed", "grouped"} {
		if out, err := pull(alias, "web", "1.0.0", chartPublic); err == nil {
			t.Fatal("helm verified with a denied provenance file", alias, out)
		}
		if out, err := pull(alias, "web", "1.0.0", ""); err != nil {
			t.Fatal("helm pull without verification", alias, err, out)
		}
	}
	p.deny(repo, "charts/cache-0.1.0.tgz", crypt.Digest(mustRead(t, cache)))
	if w := nugetHTTP(t, p.s, reader, "GET", "/helm/"+repo+"/charts/cache-0.1.0.tgz.prov", nil, ""); w.Code == 200 {
		t.Fatal("served the provenance of a denied chart", w.Code)
	}
}
