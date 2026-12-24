//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/testdb"
)

// publicAttempts bounds how often a journey through a public registry runs.
const publicAttempts = 3

// publicJourney runs a journey through a public registry in a process of its
// own, and reports whether the caller is done. A journey that fails is repeated
// only if a public source failed for a moment during it: cratectl recorded a
// temporary upstream failure, or a direct read kept failing. Each repeat is
// logged as REPEATED, which go_test_outcomes.py prints. Every other failure, a
// data race and a panic fail at once.
func publicJourney(t *testing.T) bool {
	t.Helper()
	if os.Getenv(testdb.PublicJourney) == t.Name() {
		return false
	}
	for attempt := 1; ; attempt++ {
		command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v", "-test.timeout=20m")
		command.Env = append(os.Environ(), testdb.PublicJourney+"="+t.Name())
		out, err := command.CombinedOutput()
		if err == nil && bytes.Contains(out, []byte("--- PASS: "+t.Name()+" (")) {
			return true
		}
		cause := publicSourceFailure(out)
		if cause == "" || attempt == publicAttempts {
			t.Fatalf("attempt %d: %v\n%s", attempt, err, out)
		}
		t.Logf("REPEATED: %s failed in attempt %d: %s", t.Name(), attempt, cause)
		time.Sleep(time.Duration(attempt) * 30 * time.Second)
	}
}

// publicSourceFailure returns what a failed journey reported about its public
// source, or nothing if it failed for another reason as well.
func publicSourceFailure(out []byte) string {
	if bytes.Contains(out, []byte("DATA RACE")) || bytes.Contains(out, []byte("\npanic: ")) {
		return ""
	}
	_, rest, found := bytes.Cut(out, []byte(testdb.PublicSourceFailed))
	if !found {
		return ""
	}
	line, _, _ := strings.Cut(string(rest), "\n")
	return line
}

func TestPublicJourneysRepeatOnlyAfterASourceFailed(t *testing.T) {
	for out, want := range map[string]string{
		"--- FAIL: TestX (1.00s)\n    x_test.go:1: wrong bytes\n":                                                                     "",
		"    db.go:1: " + testdb.PublicSourceFailed + "transient_upstream_failure in galaxy\n--- FAIL: TestX (1.00s)\n":               "transient_upstream_failure in galaxy",
		"WARNING: DATA RACE\n    db.go:1: " + testdb.PublicSourceFailed + "transient_upstream_failure in galaxy\n--- FAIL: TestX\n":   "",
		"    db.go:1: " + testdb.PublicSourceFailed + "transient_upstream_failure in galaxy\n--- FAIL: TestX\npanic: nil pointer\n\n": "",
	} {
		if got := publicSourceFailure([]byte(out)); got != want {
			t.Errorf("%q was read as %q, want %q", out, got, want)
		}
	}
}

// publicRead reads a public URL directly, following redirects as clients do.
// It reads again for up to a minute while the site does not answer or answers
// that it cannot.
func publicRead(t *testing.T, raw, accept string) []byte {
	t.Helper()
	for attempt := 1; ; attempt++ {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if accept != "" {
			request.Header.Set("Accept", accept)
		}
		status := 0
		response, err := http.DefaultClient.Do(request)
		if err == nil {
			var data []byte
			status = response.StatusCode
			data, err = io.ReadAll(io.LimitReader(response.Body, 32<<20))
			response.Body.Close()
			if err == nil && status == http.StatusOK {
				return data
			}
		}
		if err == nil && status != http.StatusTooManyRequests && status < 500 {
			t.Fatal("public read", raw, status)
		}
		if attempt == 5 {
			t.Fatal(testdb.PublicSourceFailed+"public read", raw, status, err)
		}
		time.Sleep(time.Duration(attempt) * 5 * time.Second)
	}
}
