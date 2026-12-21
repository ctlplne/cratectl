//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// An external gateway authenticates its own caller and authorizes one
// private feed. Only the gateway supplies registry credentials. Use
// independent loopback TLS identities and the actual daemon on the other
// address, so accidentally advertising the internal origin fails the test.
func TestJetBrainsAuthenticatedGateway(t *testing.T) {
	const tenant = "plugins-via-gateway"
	const public = "https://[::1]:38443"
	const feed = "/jetbrains/private/"
	const index = feed + "updatePlugins.xml"
	const path = feed + "plugins/dev.app/1.jar"
	f := newReclaimProcesses(t, tenant)
	f.advertised = public
	f.serveTLS("jetbrains-gateway")
	if code, _ := f.request("POST", "/api/v1/repositories", "private-plugins", store.Repository{Name: "private", Access: "restricted", Format: "jetbrains"}); code != 0 {
		t.Fatal("create gallery", code)
	}
	data := jetBrainsFixture(t, "dev.app", "1", "241", "", "", false)
	if code, _ := f.hosted("PUT", path, data); code != 201 {
		t.Fatal("publish", code)
	}
	reader := galleryToken(t, f.database.OwnerDSN, tenant, "gateway-reader", "reader")
	grant := func(enabled bool, key string) {
		t.Helper()
		if code, _ := f.request("PUT", "/api/v1/repositories/private/grants", key, map[string]any{"actor": "gateway-reader", "read": enabled}); code != 0 {
			t.Fatal("grant", code)
		}
	}
	caller, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	expected := crypt.DigestToken([]byte(caller))
	origin, err := url.Parse(f.url())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.ReverseProxy{
		Transport: f.client(10 * time.Second).Transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(origin)
			p.Out.Header = make(http.Header)
			p.Out.Header.Set("Authorization", "Bearer "+reader)
		},
	}
	gateway := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("gallery")
			if err != nil || !expected.Matches(c.Value) {
				w.WriteHeader(401)
				return
			}
			if r.Method != "GET" || r.URL.Path != index && r.URL.Path != path {
				w.WriteHeader(403)
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	identity, err := crypt.LocalIdentity("::1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(f.private, "gateway.crt"), filepath.Join(f.private, "gateway.key")
	for file, raw := range map[string]string{cert: identity.Certificate, key: identity.Key} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	trusted, err := crypt.TLSWithCA([]byte(identity.CA))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- gateway.ServeTLS(ln, cert, key) }()
	defer func() {
		gateway.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: trusted, DisableKeepAlives: true}, Timeout: 15 * time.Second}
	request := func(method, uri string, authenticated bool, status int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, public+uri, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authenticated {
			req.AddCookie(&http.Cookie{Name: "gallery", Value: caller})
		}
		// Supplied registry authorization must be ignored, including an
		// otherwise valid administrator token.
		req.Header.Set("Authorization", "Bearer "+f.admin)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil || resp.StatusCode != status || bytes.Contains(raw, []byte(caller)) || bytes.Contains(raw, []byte(reader)) || bytes.Contains(raw, []byte(f.admin)) {
			t.Fatal("gateway response", method, uri, resp.StatusCode, status, err)
		}
		return raw
	}
	request("GET", index, false, 401)
	request("GET", index, true, 403)
	grant(true, "open-gallery")
	request("GET", "/jetbrains/other/updatePlugins.xml", true, 403)
	request("PUT", path, true, 403)
	var entry jetBrainsIndex
	if err := xml.Unmarshal(request("GET", index+"?build=IU-241.2", true, 200), &entry); err != nil || len(entry.Plugins) != 1 {
		t.Fatal("feed", err)
	}
	uri := entry.Plugins[0].URL
	if uri != public+path+"?sha256="+crypt.Digest(data) {
		t.Fatal("manifest did not pin the gateway")
	}
	download := strings.TrimPrefix(uri, public)
	request("GET", download, false, 401)
	if !bytes.Equal(request("GET", download, true, 200), data) {
		t.Fatal("download")
	}
	grant(false, "close-gallery")
	request("GET", index, true, 403)
	request("GET", download, true, 403)
	grant(true, "reopen-gallery")
	request("GET", download, true, 200)
	if err := store.Revoke(t.Context(), f.database.OwnerDSN, reader); err != nil {
		t.Fatal(err)
	}
	request("GET", index, true, 401)
	request("GET", download, true, 401)
}
