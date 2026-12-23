//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock curl uses generic repositories of a real cratectld process that is
// killed in the middle of its transfers. An upload cut off by the kill leaves
// nothing, and repeated it is stored. A download cut off by the kill resumes
// where it stopped and ends with the exact bytes. An archive the source breaks
// off is neither served nor kept, and once it was fetched whole it is served
// through a source outage and another kill, directly and through a group. A
// group asks its members in order and stops when a source is down. Grants,
// denials and tenants hold before and after each restart.
func TestGenericSurviveDaemonKillsAndInterruptedTransfersWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant, neighbor = "generic-process", "generic-neighbor"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-generic")
	tokens := map[string]string{"admin": f.admin}
	for _, who := range []struct{ name, tenant, role string }{{"reader", tenant, "reader"}, {"writer", tenant, "writer"}, {"stranger", neighbor, "admin"}} {
		tokens[who.name] = grantActor(t, f.database.OwnerDSN, who.tenant, who.name, who.role)
	}
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	for name, token := range tokens {
		if err := os.WriteFile(filepath.Join(f.private, name+".header"), []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := func(who string, args ...string) *exec.Cmd {
		cmd := exec.Command(curl, append([]string{"--disable", "--silent", "--show-error", "--noproxy", "*", "--max-time", "60", "--header", "@" + filepath.Join(f.private, who+".header")}, args...)...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private
		return cmd
	}
	// call returns the status and body of one finished request.
	call := func(who string, args ...string) (int, []byte) {
		t.Helper()
		body := filepath.Join(t.TempDir(), "body")
		out, err := command(who, append([]string{"--output", body, "--write-out", "%{http_code}"}, args...)...).CombinedOutput()
		code, parsed := strconv.Atoi(string(out))
		if err != nil || parsed != nil {
			t.Fatal("curl", args, err, string(out))
		}
		data, _ := os.ReadFile(body)
		return code, data
	}
	at := func(repo, path string) string { return reclaimPublicURL + "/r/" + repo + "/" + path }
	expect := func(why string, code int, body []byte, want int, bytesWanted []byte) {
		t.Helper()
		if code != want || bytesWanted != nil && !bytes.Equal(body, bytesWanted) {
			t.Fatal(why, "HTTP", code, "want", want, len(body), "bytes of", len(bytesWanted))
		}
	}
	file := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(f.private, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	content := func(label string, size int) []byte {
		out := make([]byte, 0, size+64)
		for n := 0; len(out) < size; n++ {
			out = append(out, crypt.Digest(fmt.Appendf(nil, "%s %d", label, n))...)
		}
		return out[:size]
	}
	kill := func() {
		t.Helper()
		_ = serve.Process.Kill()
		_ = serve.Wait()
	}

	archive, words := content("archive", 2<<20), []byte("words from the source\n")
	bodies := map[string][]byte{"/remote/archive.bin": archive, "/remote/words.txt": words, "/remote/shared.txt": []byte("the source's shared\n")}
	origin, mode := recoveryOrigin(t, bodies, ".bin")
	networks := []string{"::1/128"}
	cache := store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}
	for _, repo := range []store.Repository{{Name: "files", Mode: "hosted", Access: "tenant"}, {Name: "vault", Mode: "hosted", Access: "restricted"},
		{Name: "remote", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin + "/remote/", Networks: networks}, Cache: cache}},
		{Name: "all", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"files", "remote"}}},
		{Name: "remote-first", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"remote", "files"}}},
		{Name: "secure", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"vault", "files"}}}} {
		repo.Format = "generic"
		if code, raw := f.request("POST", "/api/v1/repositories", "generic-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(raw))
		}
	}

	// An upload cut off by the kill of the daemon.
	big := content("big", 48<<20)
	bigFile := file("big.bin", big)
	received := func() (size int64) {
		_ = filepath.Walk(f.objects, func(_ string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				size += info.Size()
			}
			return nil
		})
		return size
	}
	waitFor := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("never happened:", what)
			}
		}
	}
	upload := command("writer", "--limit-rate", "12M", "--upload-file", bigFile, at("files", "releases/big.bin"))
	if err := upload.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor("the daemon receives the upload", func() bool { return received() > 4<<20 })
	kill()
	if err := upload.Wait(); err == nil {
		t.Fatal("curl reported success for an upload whose server was killed")
	}
	serve = f.serve("cratectld-generic-upload-restarted")
	code, body := call("reader", at("files", "releases/big.bin"))
	expect("an upload cut off by a kill", code, body, 404, nil)
	var recorded int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.artifacts WHERE tenant=$1`, tenant).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("references after a cut off upload", recorded, err)
	}
	code, body = call("writer", "--upload-file", bigFile, "--header", "X-Checksum-Sha256: "+crypt.Digest(content("other", 100)), at("files", "releases/big.bin"))
	expect("an upload whose bytes do not match its checksum", code, body, 400, nil)
	code, body = call("writer", "--upload-file", bigFile, "--header", "X-Checksum-Sha256: "+crypt.Digest(big), at("files", "releases/big.bin"))
	expect("the repeated upload", code, body, 201, nil)
	code, body = call("reader", at("files", "releases/big.bin"))
	expect("the repeated upload's bytes", code, body, 200, big)
	code, body = call("reader", "--upload-file", bigFile, at("files", "releases/reader.bin"))
	expect("a reader's upload", code, body, 403, nil)

	// A download cut off by the kill resumes.
	partial := filepath.Join(f.private, "partial.bin")
	download := command("reader", "--fail", "--limit-rate", "8M", "--output", partial, at("files", "releases/big.bin"))
	if err := download.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor("the download has begun", func() bool { info, err := os.Stat(partial); return err == nil && info.Size() > 2<<20 })
	kill()
	if err := download.Wait(); err == nil {
		t.Fatal("curl reported a whole download from a killed server")
	}
	had, err := os.Stat(partial)
	if err != nil || had.Size() == 0 || had.Size() >= int64(len(big)) {
		t.Fatal("the cut off download", had, err)
	}
	serve = f.serve("cratectld-generic-download-restarted")
	if out, err := command("reader", "--fail", "--continue-at", "-", "--output", partial, at("files", "releases/big.bin")).CombinedOutput(); err != nil {
		t.Fatal("resume", err, string(out))
	}
	if !bytes.Equal(mustRead(t, partial), big) {
		t.Fatal("a resumed download has other bytes")
	}
	code, body = call("reader", "--range", "1000-1999", at("all", "releases/big.bin"))
	expect("a range through the group", code, body, 206, big[1000:2000])
	etag := filepath.Join(f.private, "etag")
	code, body = call("reader", "--etag-save", etag, at("files", "releases/big.bin"))
	expect("a download that saves its tag", code, body, 200, big)
	code, body = call("reader", "--etag-compare", etag, at("files", "releases/big.bin"))
	expect("an unchanged file", code, body, 304, nil)

	// A transfer the source breaks off is not served and not kept.
	mode.Store(1)
	for _, repo := range []string{"remote", "all"} {
		if out, err := command("reader", "--fail", "--output", filepath.Join(f.private, "broken.bin"), at(repo, "archive.bin")).CombinedOutput(); err == nil {
			t.Fatal("a transfer the source broke off was served", repo, string(out))
		}
	}
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	for _, path := range []struct {
		repo, name string
		want       []byte
	}{{"remote", "archive.bin", archive}, {"all", "archive.bin", archive}, {"remote", "words.txt", words}, {"remote", "shared.txt", bodies["/remote/shared.txt"]}} {
		code, body = call("reader", at(path.repo, path.name))
		expect("from the source "+path.repo+"/"+path.name, code, body, 200, path.want)
	}
	local := []byte("the hosted shared\n")
	code, body = call("writer", "--upload-file", file("shared.txt", local), at("files", "shared.txt"))
	expect("publish the shared name", code, body, 201, nil)
	code, body = call("writer", "--upload-file", file("own.txt", local), at("files", "own.txt"))
	expect("publish a name of its own", code, body, 201, nil)
	code, body = call("reader", at("remote-first", "own.txt"))
	expect("a name the first member does not have", code, body, 200, local)
	code, body = call("writer", "--upload-file", file("write.txt", local), at("all", "write.txt"))
	expect("an upload to a group", code, body, 405, nil)

	// Grants and denials, set before the next kill.
	secret := []byte("for granted readers\n")
	code, body = call("admin", "--upload-file", file("secret.txt", secret), at("vault", "secret.txt"))
	expect("publish to the restricted repository", code, body, 201, nil)
	grant := func(key string, read bool) {
		t.Helper()
		if code, raw := f.request("PUT", "/api/v1/repositories/vault/grants", key, map[string]any{"actor": "reader", "read": read, "write": false}); code != 0 {
			t.Fatal("grant", string(raw))
		}
	}
	guarded := func(why string, want int) {
		t.Helper()
		for _, repo := range []string{"vault", "secure"} {
			if code, body := call("reader", at(repo, "secret.txt")); code != want || want == 200 && !bytes.Equal(body, secret) {
				t.Fatal(why, repo, code, "want", want)
			}
		}
	}
	guarded("a restricted file without a grant", 403)
	grant("generic-grant-reader", true)
	guarded("a restricted file with a grant", 200)
	if code, raw := f.request("PUT", "/api/v1/repositories/files/decisions", "generic-deny-own", map[string]string{"path": "own.txt", "digest": crypt.Digest(local), "decision": "denied"}); code != 0 {
		t.Fatal("deny", string(raw))
	}

	settled := func(when string) {
		t.Helper()
		for _, path := range []struct {
			repo, name string
			want       []byte
		}{{"files", "releases/big.bin", big}, {"all", "releases/big.bin", big}, {"remote", "archive.bin", archive}, {"all", "archive.bin", archive}, {"all", "words.txt", words},
			{"all", "shared.txt", local}, {"remote-first", "shared.txt", bodies["/remote/shared.txt"]}} {
			// The denied bytes are also those of the hosted shared file: a
			// decision holds for a digest under every name.
			want := 200
			if bytes.Equal(path.want, local) {
				want = 403
			}
			code, body := call("reader", at(path.repo, path.name))
			if want != 200 {
				path.want = nil
			}
			expect(when+": "+path.repo+"/"+path.name, code, body, want, path.want)
		}
		for _, repo := range []string{"files", "all"} {
			code, body := call("reader", at(repo, "own.txt"))
			expect(when+": a denied file in "+repo, code, body, 403, nil)
			if code, _ := call("stranger", at(repo, "releases/big.bin")); code != 404 && code != 403 {
				t.Fatal(when, "another tenant's administrator", repo, code)
			}
		}
	}
	settled("while the source is up")
	mode.Store(2)
	kill()
	serve = f.serve("cratectld-generic-outage")
	time.Sleep(1200 * time.Millisecond)
	settled("after a kill with the source down")
	guarded("a grant after a kill", 200)
	code, body = call("reader", at("remote", "never-fetched.txt"))
	expect("a file never fetched, with the source down", code, body, 502, nil)
	code, body = call("reader", at("remote-first", "releases/big.bin"))
	expect("a group whose first member is down", code, body, 502, nil)
	code, body = call("reader", "--range", "-100", at("all", "archive.bin"))
	expect("the end of a stale archive", code, body, 206, archive[len(archive)-100:])
	grant("generic-revoke-reader", false)
	guarded("a restricted file after the grant ended", 403)
	kill()
	serve = f.serve("cratectld-generic-revoked")
	guarded("a withdrawn grant after a kill", 403)
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	code, body = call("reader", at("remote", "never-there.txt"))
	expect("an absent file once the source is back", code, body, 404, nil)
	code, body = call("reader", at("remote-first", "releases/big.bin"))
	expect("a group whose first member is back", code, body, 200, big)
	if strings.Contains(string(mustRead(t, filepath.Join(f.private, "cratectld-generic-revoked.log"))), tokens["reader"]) {
		t.Fatal("a credential reached the log")
	}
}
