//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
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

// restartJourney takes one format through publications that are cut short, with
// its stock client. Every package has version 1.0.0. Names and texts tell them
// apart.
type restartJourney struct {
	format string
	// names of three packages in the format's own syntax.
	names  [3]string
	client accessClient
	// raw is the request that publishes a version, so that it can be cut off.
	raw   func(repo, name, text string) (path string, header map[string]string, body []byte)
	serve func(label string) *exec.Cmd
}

// haltedBody gives the first half of a publication, reports that it was taken
// and ends in an error once it is told to.
type haltedBody struct {
	half       *bytes.Reader
	taken, end chan struct{}
	once       sync.Once
}

func (b *haltedBody) Read(p []byte) (int, error) {
	if n, err := b.half.Read(p); err == nil {
		return n, nil
	}
	b.once.Do(func() { close(b.taken) })
	<-b.end
	return 0, errors.New("the client went away")
}

// A publication that loses its client halfway, or whose server is killed
// halfway, leaves nothing, and succeeds when it is repeated whole. Of four
// clients that publish one version with different bytes at the same moment one
// wins, and nobody can replace what is there. Clients with empty caches read
// the exact bytes from the repository and through a group, also after each
// kill.
func (j restartJourney) run(f *reclaimProcesses, tenant string) {
	t := f.t
	t.Helper()
	starts := 0
	var daemon *exec.Cmd
	start := func() {
		t.Helper()
		starts++
		daemon = j.serve(j.format + "-restart-" + strconv.Itoa(starts))
	}
	start()
	for _, repository := range []store.Repository{
		{Name: "libs", Format: j.format, Mode: "hosted", Access: "tenant"},
		{Name: "all", Format: j.format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"libs"}}},
	} {
		if code, out := f.request("POST", "/api/v1/repositories", j.format+"-restart-"+repository.Name, repository); code != 0 {
			t.Fatal("create", repository.Name, string(out))
		}
	}
	writer, reader := grantActor(t, f.database.OwnerDSN, tenant, "writer", "writer"), grantActor(t, f.database.OwnerDSN, tenant, "reader", "reader")
	publish := func(name, text string) {
		t.Helper()
		if out, err := j.client.publish(writer, "libs", name, text); err != nil {
			t.Fatal("publish", name, err, out)
		}
	}
	expect := func(stage, name, want string) {
		t.Helper()
		for _, endpoint := range []string{"libs", "all"} {
			if got, out := j.client.fetch(reader, endpoint, name); got != want {
				t.Fatalf("%s: %s %s through %s gave %.60q, want %.60q\n%.4000s", stage, j.format, name, endpoint, got, want, out)
			}
		}
	}
	// halfway sends the first half of a publication and then loses it.
	halfway := func(name, text string, lose func()) {
		t.Helper()
		path, header, body := j.raw("libs", name, text)
		halted := &haltedBody{half: bytes.NewReader(body[:len(body)/2]), taken: make(chan struct{}), end: make(chan struct{})}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPut, f.url()+path, halted)
		if err != nil {
			t.Fatal(err)
		}
		r.ContentLength = int64(len(body))
		r.Header.Set("Authorization", "Bearer "+writer)
		for key, value := range header {
			if value == "" {
				r.Header.Del("Authorization")
				value = writer
			}
			r.Header.Set(key, value)
		}
		ended := make(chan error, 1)
		go func() {
			w, err := f.client(time.Minute).Do(r)
			if err == nil {
				w.Body.Close()
				if w.StatusCode/100 != 2 {
					err = fmt.Errorf("status %d", w.StatusCode)
				}
			}
			ended <- err
		}()
		select {
		case <-halted.taken:
		case err := <-ended:
			t.Fatal("the publication ended before its half was sent", err)
		}
		if lose != nil {
			lose()
		}
		close(halted.end)
		if err := <-ended; err == nil {
			t.Fatal("half of a publication was accepted")
		}
	}
	// long makes a text that no archive shrinks into one packet.
	long := func(what string) string {
		t.Helper()
		var text strings.Builder
		text.WriteString(what)
		for text.Len() < 256<<10 {
			token, err := crypt.Token()
			if err != nil {
				t.Fatal(err)
			}
			text.WriteString(" " + token)
		}
		return text.String()
	}

	first, second, contested := j.names[0], j.names[1], j.names[2]
	publish(first, "the first words")
	expect("a publication", first, "the first words")
	words := long("the second words")
	halfway(second, words, nil)
	expect("after a lost client", second, "")
	expect("the other package after a lost client", first, "the first words")
	halfway(second, words, func() { stopProcess(t, daemon) })
	start()
	expect("after a killed server", second, "")
	expect("the other package after a killed server", first, "the first words")
	publish(second, words)
	expect("the repeated publication", second, words)

	texts, results := make([]string, 4), make([]error, 4)
	var wait sync.WaitGroup
	for n := range texts {
		texts[n] = "the words of client " + strconv.Itoa(n)
		wait.Go(func() { _, results[n] = j.client.publish(writer, "libs", contested, texts[n]) })
	}
	wait.Wait()
	winner := ""
	for n, err := range results {
		if err == nil && winner != "" {
			t.Fatal("two clients published one version")
		}
		if err == nil {
			winner = texts[n]
		}
	}
	if winner == "" {
		t.Fatal("none of four clients published", results)
	}
	expect("the winner of four", contested, winner)
	if out, err := j.client.publish(writer, "libs", first, "other words"); err == nil {
		t.Fatal("a published version was replaced", out)
	}
	stopProcess(t, daemon)
	start()
	for name, want := range map[string]string{first: "the first words", second: words, contested: winner} {
		expect("after the last kill", name, want)
	}
}

func TestComposerSurvivesKillsAndContestedPublicationWithStockComposer(t *testing.T) {
	const tenant = "composer-restart"
	f := newReclaimProcesses(t, tenant)
	restartJourney{format: "composer", names: [3]string{"cratectl/first", "cratectl/second", "cratectl/contested"}, client: composerAccessClient(t, f), serve: f.serveTLS,
		raw: func(repo, name, text string) (string, map[string]string, []byte) {
			return "/composer/" + repo + "/dist/" + name + "/1.0.0.zip", map[string]string{"Content-Type": "application/zip"}, composerArchive(t, name, "1.0.0", "", text)
		}}.run(f, tenant)
}

func TestNuGetSurvivesKillsAndContestedPublicationWithStockDotnet(t *testing.T) {
	const tenant = "nuget-restart"
	f := newReclaimProcesses(t, tenant)
	restartJourney{format: "nuget", names: [3]string{"Restart.First", "Restart.Second", "Restart.Contested"}, client: nugetAccessClient(t, f), serve: f.serve,
		raw: func(repo, name, text string) (string, map[string]string, []byte) {
			body, media := nugetMultipart(t, nugetPackage(t, name, "1.0.0", "", text), 0)
			return "/nuget/" + repo + "/api/v2/package", map[string]string{"Content-Type": media, "X-NuGet-ApiKey": ""}, body
		}}.run(f, tenant)
}

const cranRestartClient = `
repo <- Sys.getenv("CRATECTL_CRAN_REPOSITORY")
name <- Sys.getenv("CRATECTL_CRAN_NAME")
dir <- Sys.getenv("CRATECTL_CRAN_DOWNLOADS")
hdr <- c(Authorization = paste("Bearer", readLines(Sys.getenv("CRATECTL_CRAN_READER"), n = 1L)))
index <- utils::available.packages(repos = repo, type = "source", method = "libcurl", headers = hdr)
stopifnot(name %in% rownames(index))
out <- utils::download.packages(name, destdir = dir, available = index, repos = repo, type = "source", method = "libcurl", headers = hdr, quiet = TRUE)
stopifnot(nrow(out) == 1L)
utils::untar(out[1L, 2L], exdir = dir, tar = "internal")
`

func TestCRANSurvivesKillsAndContestedPublicationWithStockR(t *testing.T) {
	const tenant = "cran-restart"
	f, rHome := newReclaimProcesses(t, tenant), stockRHome(t)
	path := func(repo, name string) string { return "/cran/" + repo + "/src/contrib/" + name + "_1.0.0.tar.gz" }
	restartJourney{format: "cran", names: [3]string{"CratectlFirst", "CratectlSecond", "CratectlContested"}, serve: f.serveTLS,
		client: accessClient{
			publish: func(token, repo, name, text string) (string, error) {
				return curlPut(t, f, token, path(repo, name), "application/gzip", cranSource(t, name, "1.0.0", "", text))
			},
			fetch: func(token, endpoint, name string) (string, string) {
				dir := t.TempDir()
				out, err := runCRANDownload(t, rHome, dir, dir, lifecycleFile(t, dir, "client.R", []byte(cranRestartClient)), f.ca, f.url()+"/cran/"+endpoint,
					lifecycleFile(t, dir, "reader.token", []byte(token+"\n")), "CRATECTL_CRAN_NAME="+name)
				if err != nil {
					return "", out
				}
				return string(mustRead(t, filepath.Join(dir, name, "inst", "extdata", "owned.txt"))), out
			}},
		raw: func(repo, name, text string) (string, map[string]string, []byte) {
			return path(repo, name), map[string]string{"Content-Type": "application/gzip"}, cranSource(t, name, "1.0.0", "", text)
		}}.run(f, tenant)
}

func TestChefSurvivesKillsAndContestedPublicationWithStockBerkshelf(t *testing.T) {
	const tenant = "chef-restart"
	f := newReclaimProcesses(t, tenant)
	berks, environment := berksClient(t)
	cookbook := func(name, text string) []byte {
		return puppetRelease(t, name, map[string]string{"metadata.json": `{"name": "` + name + `", "version": "1.0.0", "dependencies": {}}`,
			"recipes/default.rb": "log '" + name + "'\n", "files/words.txt": text})
	}
	path := func(repo, name string) string {
		return "/chef/" + repo + "/cookbooks/" + name + "/1.0.0/" + name + "-1.0.0.tar.gz"
	}
	restartJourney{format: store.ChefFormat, names: [3]string{"first", "second", "contested"}, serve: f.serve,
		client: accessClient{
			publish: func(token, repo, name, text string) (string, error) {
				return curlPut(t, f, token, path(repo, name), "application/gzip", cookbook(name, text))
			},
			fetch: func(token, endpoint, name string) (string, string) {
				dir := t.TempDir()
				source := strings.Replace(f.url(), "http://", "http://token:#{ENV.fetch('CRATECTL_TOKEN')}@", 1) + "/chef/" + endpoint
				lifecycleFile(t, dir, "Berksfile", []byte("source \""+source+"\"\ncookbook \""+name+"\", \"1.0.0\"\n"))
				run := func(args ...string) (string, error) {
					return lifecycleClient(t, dir, token, append([]string{"HOME=" + dir, "TMPDIR=" + dir, "BERKSHELF_PATH=" + filepath.Join(dir, "berkshelf"), "CRATECTL_TOKEN=" + token, "LC_ALL=C.UTF-8"}, environment...), berks, args...)
				}
				if out, err := run("install"); err != nil {
					return "", out
				}
				out, err := run("vendor", filepath.Join(dir, "vendor"))
				if err != nil {
					t.Fatal("berks vendor after an installation", err, out)
				}
				return string(mustRead(t, filepath.Join(dir, "vendor", name, "files", "words.txt"))), out
			}},
		raw: func(repo, name, text string) (string, map[string]string, []byte) {
			return path(repo, name), map[string]string{"Content-Type": "application/gzip"}, cookbook(name, text)
		}}.run(f, tenant)
}

// The administrator signs the index again after each publication, as apt needs.
func TestAPTSurvivesKillsAndContestedPublicationWithStockAPT(t *testing.T) {
	const tenant = "apt-restart"
	f := newReclaimProcesses(t, tenant)
	c, _ := startAPTClientAt(t, stockTool(t, "docker"), processClientURL, "")
	var container sync.Mutex
	debian := func(name, text string) []byte {
		t.Helper()
		container.Lock()
		defer container.Unlock()
		c.docker2(true, "cp", lifecycleFile(t, t.TempDir(), "words.txt", []byte(text)), c.name+":/tmp/words.txt")
		if out, err := c.exec("set -e; rm -rf /tmp/package; mkdir -p /tmp/package/DEBIAN /tmp/package/usr/share/" + name + "; cp /tmp/words.txt /tmp/package/usr/share/" + name + "/; " +
			"printf 'Package: " + name + "\\nVersion: 1.0-1\\nArchitecture: all\\nMaintainer: cratectl fixtures <fixtures@example.com>\\nDescription: Restart fixture\\n' > /tmp/package/DEBIAN/control; " +
			"dpkg-deb --root-owner-group --build /tmp/package /tmp/package.deb"); err != nil {
			t.Fatal("dpkg-deb", err, out)
		}
		built := filepath.Join(t.TempDir(), "package.deb")
		c.docker2(true, "cp", c.name+":/tmp/package.deb", built)
		return mustRead(t, built)
	}
	path := func(repo, name string) string {
		return "/apt/" + repo + "/pool/" + name + "/1.0-1/all/" + name + ".deb"
	}
	started := false
	restartJourney{format: "apt", names: [3]string{"cratectl-first", "cratectl-second", "cratectl-contested"},
		serve: func(label string) *exec.Cmd {
			if started {
				return f.serve(label)
			}
			started = true
			return serveForContainers(t, f, label)
		},
		client: accessClient{
			publish: func(token, repo, name, text string) (string, error) {
				out, err := curlPut(t, f, token, path(repo, name), "application/vnd.debian.binary-package", debian(name, text))
				if err != nil {
					return out, err
				}
				container.Lock()
				defer container.Unlock()
				for _, signed := range []string{repo, "all"} {
					if code := c.signWith(signed, "signer", f.hosted); code != 201 {
						t.Error("sign", signed, code)
					}
				}
				return out, nil
			},
			fetch: func(token, endpoint, name string) (string, string) {
				c.configure(token, endpoint)
				if out, err := c.exec("chmod 600 /etc/apt/auth.conf.d/cratectl.conf; chmod 644 /opt/signer.gpg; dpkg --purge " + name + " >/dev/null 2>&1; apt-get clean; rm -rf /var/lib/apt/lists/*; " +
					"apt-get -q update 2>&1 && apt-get -y -q install --no-install-recommends " + name + " 2>&1"); err != nil {
					return "", strings.ReplaceAll(out, token, "[redacted]")
				}
				local := filepath.Join(t.TempDir(), "words.txt")
				c.docker2(true, "cp", c.name+":/usr/share/"+name+"/words.txt", local)
				text, err := os.ReadFile(local)
				if err != nil {
					t.Fatal(err)
				}
				return string(text), ""
			}},
		raw: func(repo, name, text string) (string, map[string]string, []byte) {
			return path(repo, name), map[string]string{"Content-Type": "application/vnd.debian.binary-package"}, debian(name, text)
		}}.run(f, tenant)
}
