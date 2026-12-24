//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock dart resolves and runs a program that uses yaml from the public
// pub.dev through a cratectl proxy: yaml and its five transitive dependencies
// come from pub.dev's listings, and each cached archive is exactly the one
// pub.dev serves at its advertised SHA-256. Denying yaml's newest version
// makes a fresh resolution take the version before it, also from pub.dev,
// until the denial is lifted.
func TestPubProxyOfPubDevWithStockDart(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	ctx := context.Background()
	// pub.dev's listings of popular packages exceed the harness's 1 MiB
	// object limit.
	if s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	const repo = "pub-dev"
	public := []string{"0.0.0.0/0", "::/0"}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.PubFormat, Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://pub.dev/", Networks: public},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	proxy := server.URL + "/pub/" + repo

	private := t.TempDir()
	run := func(cache, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, cache),
			"PUB_HOSTED_URL=" + proxy, "CRATECTL_PUB_TOKEN=" + owner, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := run("pub-cache", private, "pub", "token", "add", proxy, "--env-var", "CRATECTL_PUB_TOKEN"); err != nil {
		t.Fatal("dart pub token add", err, out)
	}
	apps := 0
	resolve := func() (map[string]string, string, error) {
		t.Helper()
		apps++
		name := "consumer" + string(rune('a'+apps))
		dir := filepath.Join(private, name)
		for file, body := range map[string]string{
			"pubspec.yaml": "name: " + name + "\npublish_to: none\nenvironment:\n  sdk: ^3.4.0\ndependencies:\n  yaml: ^3.1.0\n",
			"bin/app.dart": "import 'package:yaml/yaml.dart';\n\nvoid main() => print('parsed ${loadYaml(\"registry: proxied\")[\"registry\"]}');\n",
		} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0700); err != nil || os.WriteFile(filepath.Join(dir, file), []byte(body), 0600) != nil {
				t.Fatal("write", file, err)
			}
		}
		if out, err := run("pub-cache-"+name, dir, "pub", "get"); err != nil {
			return nil, out, err
		}
		lock, err := os.ReadFile(filepath.Join(dir, "pubspec.lock"))
		if err != nil {
			t.Fatal(err)
		}
		// Every package must come from the proxy, at the version locked.
		versions, current := map[string]string{}, ""
		for _, line := range strings.Split(string(lock), "\n") {
			switch {
			case strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.HasSuffix(line, ":"):
				current = strings.TrimSuffix(strings.TrimSpace(line), ":")
			case strings.HasPrefix(line, "      url: "):
				if url := strings.Trim(strings.TrimPrefix(line, "      url: "), `"`); strings.TrimSuffix(url, "/") != proxy {
					t.Fatal("resolved from another server", current, url)
				}
			case strings.HasPrefix(line, "    version: "):
				versions[current] = strings.Trim(strings.TrimPrefix(line, "    version: "), `"`)
			}
		}
		out, err := run("pub-cache-"+name, dir, "run", name+":app")
		return versions, out, err
	}
	versions, out, err := resolve()
	if err != nil || !strings.Contains(out, "parsed proxied") {
		t.Fatal("stock dart through the pub.dev proxy", err, out)
	}
	for _, name := range []string{"yaml", "source_span", "string_scanner", "collection", "path", "term_glyph"} {
		if versions[name] == "" {
			t.Fatal("the resolved graph lacks", name, versions)
		}
	}
	// pub.dev's own listing gives each version's archive and SHA-256; the
	// proxy's cached archive is exactly pub.dev's.
	listing := func(name string) map[string]struct {
		URL    string `json:"archive_url"`
		SHA256 string `json:"archive_sha256"`
	} {
		t.Helper()
		data := publicRead(t, "https://pub.dev/api/packages/"+name, "application/vnd.pub.v2+json")
		var body struct {
			Versions []struct {
				Version string `json:"version"`
				URL     string `json:"archive_url"`
				SHA256  string `json:"archive_sha256"`
			} `json:"versions"`
		}
		if err := json.Unmarshal(data, &body); err != nil {
			t.Fatal("pub.dev listing", name, err)
		}
		out := map[string]struct {
			URL    string `json:"archive_url"`
			SHA256 string `json:"archive_sha256"`
		}{}
		for _, v := range body.Versions {
			out[v.Version] = struct {
				URL    string `json:"archive_url"`
				SHA256 string `json:"archive_sha256"`
			}{v.URL, v.SHA256}
		}
		return out
	}
	for name, version := range versions {
		advertised := listing(name)[version]
		archive := publicRead(t, advertised.URL, "")
		cached, err := s.DB.ArtifactForPublication(ctx, admin, repo, pubpkg.PinnedPath(name, version, advertised.SHA256))
		if crypt.Digest(archive) != advertised.SHA256 || err != nil || cached.Digest != advertised.SHA256 {
			t.Fatal("the proxy's cached archive differs from pub.dev's", name, version, err)
		}
	}

	// Denying yaml's newest version makes a fresh resolution take the version
	// before it, fetched from pub.dev, until the denial is lifted.
	newest := versions["yaml"]
	path := pubpkg.PinnedPath("yaml", newest, listing("yaml")[newest].SHA256)
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, listing("yaml")[newest].SHA256, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	versions, out, err = resolve()
	if err != nil || versions["yaml"] == "" || versions["yaml"] == newest || !strings.Contains(out, "parsed proxied") {
		t.Fatal("resolution after denying yaml's newest version", err, versions["yaml"], out)
	}
	decide("allowed")
	if versions, out, err = resolve(); err != nil || versions["yaml"] != newest {
		t.Fatal("resolution after the denial was lifted", err, versions["yaml"], out)
	}
}

// awaitPublicHost waits until cratectl may reach a public host from here. Some
// GitHub runners send api.github.com through GitHub's own outbound proxy: there
// the name resolves to a loopback address (actions/runner-images#15583). On
// such a runner this first proves that cratectl refuses the address, then
// approves that one address as an operator behind such a proxy would. TLS still
// verifies the public host. Anywhere else a private answer fails the test.
func awaitPublicHost(t *testing.T, s *Server, host string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(10 * time.Second) {
		addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", host)
		public, loopback := err == nil && len(addresses) > 0, err == nil && len(addresses) == 1
		for _, address := range addresses {
			address = address.Unmap()
			public = public && address.IsGlobalUnicast() && !address.IsPrivate()
			loopback = loopback && address.IsLoopback()
		}
		if public {
			return
		}
		if loopback && os.Getenv("GITHUB_ACTIONS") == "true" {
			address := addresses[0].Unmap()
			reach := func(approved ...string) error {
				endpoint, err := upstream.New(upstream.Config{URL: "https://" + host + "/", Networks: []string{"0.0.0.0/0", "::/0"}}, "", approved...)
				if err != nil {
					t.Fatal(err)
				}
				defer endpoint.Close()
				response, err := deliveryFetch(t.Context(), []*upstream.Endpoint{endpoint}, "https://"+host+"/", nil)
				if err == nil {
					response.Body.Close()
				}
				return err
			}
			if err := reach(s.PrivateUpstreamNetworks...); !errors.Is(err, upstream.ErrDestination) {
				t.Fatal("cratectl did not refuse an unapproved loopback address of", host, address, err)
			}
			s.PrivateUpstreamNetworks = append(s.PrivateUpstreamNetworks, netip.PrefixFrom(address, address.BitLen()).String())
			if err := reach(s.PrivateUpstreamNetworks...); err != nil {
				t.Fatal("cratectl did not reach", host, "through this runner's own proxy at", address, err)
			}
			t.Log("this runner sends", host, "through its own proxy; approved only", address)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(host, "has no public address on this machine", addresses, err)
		}
		t.Log("waiting for a public address of", host, addresses, err)
	}
}

// publicRead reads a public URL directly, following redirects as clients do.
func publicRead(t *testing.T, raw, accept string) []byte {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal("public read", raw, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 32<<20))
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatal("public read", raw, response.StatusCode, err)
	}
	return data
}
