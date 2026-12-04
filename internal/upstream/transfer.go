// SPDX-License-Identifier: BUSL-1.1
package upstream

import (
	"bytes"
	"context"
	"mime"
	"net/http"
	"net/textproto"
	"strings"
	"unicode"
)

// MaxPostBytes bounds a request body this package sends.
const MaxPostBytes = 1 << 20

// Transfer actions may set at most this many headers, each at most
// maxActionHeaderBytes long.
const (
	maxActionHeaders     = 16
	maxActionHeaderBytes = 8192
)

// Headers a transfer action never sets: they belong to the connection, carry
// another party's state, or change which bytes come back.
var reservedActionHeaders = map[string]bool{
	"Accept-Encoding": true, "Connection": true, "Content-Length": true, "Cookie": true, "Expect": true, "Host": true,
	"If-Match": true, "If-Modified-Since": true, "If-None-Match": true, "If-Range": true, "If-Unmodified-Since": true,
	"Keep-Alive": true, "Proxy-Authorization": true, "Proxy-Connection": true, "Range": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true,
}

// PostJSON sends a bounded JSON request to p under the base with this
// endpoint's credential, accepting the same media type back. Redirects are
// refused, so the body and credential never reach another resource.
func (e *Endpoint) PostJSON(ctx context.Context, p string, body []byte, media string) (*http.Response, error) {
	parsed, _, err := mime.ParseMediaType(media)
	if !SafePath(p) || len(body) > MaxPostBytes || err != nil || parsed != media {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += p
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrPath
	}
	r.Header.Set("Content-Type", media)
	r.Header.Set("Accept", media)
	if err := e.authorize(r); err != nil {
		return nil, err
	}
	r.Header.Set("Accept-Encoding", "identity")
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	response, err := client.Do(r)
	return response, sanitizeRegistryError(ctx, err)
}

// GetAction reads a transfer action: a complete URL inside this endpoint's
// authority and path, with a signed query only when the endpoint allows one,
// sent with the action's own bounded headers. An action's Authorization
// replaces this endpoint's credential, so the endpoint's credential never
// travels alongside another one. Redirects are not followed.
func (e *Endpoint) GetAction(ctx context.Context, raw string, header http.Header) (*http.Response, error) {
	if e.RegistryDeliveryPriority(raw) == 0 || len(header) > maxActionHeaders {
		return nil, ErrDestination
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, ErrDestination
	}
	for name, values := range header {
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if len(values) != 1 || !validHeaderName(name) || reservedActionHeaders[canonical] || len(name)+len(values[0]) > maxActionHeaderBytes ||
			strings.IndexFunc(values[0], func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) >= 0 {
			return nil, ErrDestination
		}
		r.Header.Set(canonical, values[0])
	}
	if r.Header.Get("Authorization") == "" {
		if err := e.authorize(r); err != nil {
			return nil, err
		}
	}
	r.Header.Set("Accept-Encoding", "identity")
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(r)
	return response, sanitizeRegistryError(ctx, err)
}

// validHeaderName accepts an HTTP token.
func validHeaderName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, c := range name {
		if c > '~' || c <= ' ' || strings.ContainsRune("\"(),/:;<=>?@[\\]{}", c) {
			return false
		}
	}
	return true
}
