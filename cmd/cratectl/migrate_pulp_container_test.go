// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A registry token challenge is read with quoted values that may hold commas.
func TestParseBearerChallenge(t *testing.T) {
	got, err := parseBearerChallenge(`Bearer realm="http://127.0.0.1/token/",service="127.0.0.1",scope="repository:acme/words:pull,push"`)
	if err != nil || got["realm"] != "http://127.0.0.1/token/" || got["service"] != "127.0.0.1" || got["scope"] != "repository:acme/words:pull,push" {
		t.Fatal(got, err)
	}
	if got, err := parseBearerChallenge(`Bearer realm=https://pulp.example/token,service=pulp`); err != nil || got["realm"] != "https://pulp.example/token" || got["service"] != "pulp" {
		t.Fatal("unquoted values", got, err)
	}
	for _, bad := range []string{`Basic realm="x"`, `Bearer service="x"`, `Bearer realm="x`, `Bearer realm="a",realm="b"`, `Bearer realm="a" service="b"`, "Bearer"} {
		if _, err := parseBearerChallenge(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

// pulpRegistry answers a token challenge with the source credentials only
// when the realm is on the source's own host, then reads with the token.
func TestPulpRegistryFollowsOnlyItsOwnTokenRealm(t *testing.T) {
	var tokenAuth, readAuth []string
	mux := http.NewServeMux()
	realm := ""
	mux.HandleFunc("/token/", func(w http.ResponseWriter, r *http.Request) {
		tokenAuth = append(tokenAuth, r.Header.Get("Authorization")+" "+r.URL.Query().Get("scope"))
		io.WriteString(w, `{"token":"pulp-token"}`)
	})
	var contentAuth []string
	mux.HandleFunc("/v2/acme/words/blobs/sha256:1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pulp-token" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="pulp",scope="repository:acme/words:pull"`)
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, "/pulp/container/acme/words/blobs/sha256:1?validate_token=signed", http.StatusFound)
	})
	mux.HandleFunc("/pulp/container/acme/words/blobs/sha256:1", func(w http.ResponseWriter, r *http.Request) {
		contentAuth = append(contentAuth, r.Header.Get("Authorization"))
		io.WriteString(w, "blob")
	})
	mux.HandleFunc("/v2/acme/words/manifests/1.0", func(w http.ResponseWriter, r *http.Request) {
		readAuth = append(readAuth, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer pulp-token" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="pulp",scope="repository:acme/words:pull"`)
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "manifest")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	realm = server.URL + "/token/"
	r := &pulpRegistry{n: source, tokens: map[string]string{}}
	res, err := r.registry(context.Background(), "acme/words", "manifests", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "manifest" || len(tokenAuth) != 1 || !strings.HasPrefix(tokenAuth[0], "Basic ") || !strings.HasSuffix(tokenAuth[0], " repository:acme/words:pull") {
		t.Fatal("token flow", string(body), tokenAuth, readAuth)
	}
	// A second read reuses the token.
	if res, err := r.registry(context.Background(), "acme/words", "manifests", "1.0"); err != nil || len(tokenAuth) != 1 {
		t.Fatal("token reuse", err, tokenAuth)
	} else {
		res.Body.Close()
	}
	// A blob read follows Pulp's redirect to its content app.
	if res, err := r.registry(context.Background(), "acme/words", "blobs", "sha256:1"); err != nil {
		t.Fatal("redirected blob", err)
	} else {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(body) != "blob" || len(contentAuth) != 1 || contentAuth[0] != "Bearer pulp-token" {
			t.Fatal("redirected blob", string(body), contentAuth)
		}
	}
	// A realm on another host never receives the credentials.
	tokenAuth = nil
	realm = "http://attacker.invalid/token/"
	r = &pulpRegistry{n: source, tokens: map[string]string{}}
	if _, err := r.registry(context.Background(), "acme/words", "manifests", "1.0"); err == nil || !strings.Contains(err.Error(), "only to the source") || len(tokenAuth) != 0 {
		t.Fatal("a foreign realm", err, tokenAuth)
	}
}

func TestPulpContainerNames(t *testing.T) {
	for digest, want := range map[string]string{
		"sha256:940f71cfb389ac3a29fb19556caa0c75779293d27f23375a01938a4c5bead8a8": "940f71cfb389ac3a29fb19556caa0c75779293d27f23375a01938a4c5bead8a8",
		"sha512:940f71cfb389ac3a29fb19556caa0c75779293d27f23375a01938a4c5bead8a8": "",
		"sha256:940F71CFB389AC3A29FB19556CAA0C75779293D27F23375A01938A4C5BEAD8A8": "",
		"sha256:940f": "",
	} {
		if got := pulpSHA256(digest); got != want {
			t.Errorf("%s: %q", digest, got)
		}
	}
	for name, ok := range map[string]bool{"acme/words": true, "words": true, "a.b/c-d__e": true, "Acme/words": false, "acme//words": false, "/acme": false, "acme/": false} {
		if pulpImageName.MatchString(name) != ok {
			t.Errorf("%s: want %v", name, ok)
		}
	}
}
