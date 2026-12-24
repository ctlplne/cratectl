// SPDX-License-Identifier: BUSL-1.1
// Package upstream binds repository retrieval to operator-authorized destinations.
package upstream

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/spans"
)

var ErrDestination = errors.New("upstream destination is outside the configured network authority")

// trustRoots, when set, adds an operator's private CA bundle to the system
// roots for every endpoint created afterwards.
var trustRoots atomic.Pointer[crypt.ClientTLS]

// SetTrustRoots configures the private CA bundle upstream connections trust
// in addition to the system roots; an empty bundle clears it.
func SetTrustRoots(bundle []byte) error {
	if len(bundle) == 0 {
		trustRoots.Store(nil)
		return nil
	}
	config, err := crypt.UpstreamTrust(bundle)
	if err != nil {
		return err
	}
	trustRoots.Store(config)
	return nil
}

var ErrRedirect = errors.New("upstream redirect escaped the configured authority or path")
var ErrPath = errors.New("ambiguous upstream package path")

type Config struct {
	Authentication   string   `json:"authentication,omitempty"`
	URL              string   `json:"url"`
	Networks         []string `json:"networks"`
	CredentialRef    string   `json:"credential_ref,omitempty"`
	AllowSignedQuery bool     `json:"allow_signed_query,omitempty"`
	// RedirectSources are URL prefixes on other authorities that a redirect
	// from this source may reach, such as a CDN's mirror. Requests there
	// carry no credential and stay within Networks.
	RedirectSources []string `json:"redirect_sources,omitempty"`
}
type Endpoint struct {
	base             *url.URL
	exactPath        string
	networks         []netip.Prefix
	privateNetworks  []netip.Prefix
	client           *http.Client
	transport        *http.Transport
	credential       string
	authentication   string
	allowSignedQuery bool
	deliveryLimits   RegistryDeliveryLimits
	lookup           func(context.Context, string, string) ([]netip.Addr, error)
	redirects        []*url.URL
}

func New(c Config, credential string, privateNetworks ...string) (*Endpoint, error) {
	u, err := url.Parse(c.URL)
	if len(c.URL) > 2048 || err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.RawPath != "" {
		return nil, ErrDestination
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() {
			return nil, ErrDestination
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	exactPath := u.Path
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	if u.Path != "/" && !SafePath(strings.Trim(u.Path, "/")) {
		return nil, ErrDestination
	}
	if path.Clean(u.Path)+"/" != u.Path && u.Path != "/" {
		return nil, ErrDestination
	}
	e := &Endpoint{base: u, exactPath: exactPath, credential: credential, authentication: c.Authentication, allowSignedQuery: c.AllowSignedQuery, deliveryLimits: DefaultRegistryDeliveryLimits(), lookup: net.DefaultResolver.LookupNetIP}
	if len(c.RedirectSources) > 8 {
		return nil, ErrDestination
	}
	for _, raw := range c.RedirectSources {
		r, err := url.Parse(raw)
		if len(raw) > 2048 || err != nil || r.Host == "" || r.User != nil || r.RawQuery != "" || r.ForceQuery || r.Fragment != "" || r.Opaque != "" || r.RawPath != "" ||
			!strings.HasSuffix(r.Path, "/") || (r.Path != "/" && (!SafePath(strings.Trim(r.Path, "/")) || path.Clean(r.Path)+"/" != r.Path)) {
			return nil, ErrDestination
		}
		if r.Scheme != "https" {
			ip, err := netip.ParseAddr(r.Hostname())
			if r.Scheme != "http" || err != nil || !ip.IsLoopback() {
				return nil, ErrDestination
			}
		}
		e.redirects = append(e.redirects, r)
	}
	if len(c.Networks) == 0 || len(c.Networks) > 64 {
		return nil, ErrDestination
	}
	for _, s := range c.Networks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, ErrDestination
		}
		e.networks = append(e.networks, p)
	}
	for _, raw := range privateNetworks {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, ErrDestination
		}
		e.privateNetworks = append(e.privateNetworks, prefix)
	}

	if strings.ContainsAny(credential, "\r\n\x00") {
		return nil, ErrDestination
	}
	if c.Authentication == "basic" && credential != "" && !strings.Contains(credential, ":") {
		return nil, ErrDestination
	}
	if (c.Authentication == "cargo-token" || c.Authentication == "token") && (len(credential) > 4096 || strings.IndexFunc(credential, func(r rune) bool { return r < '!' || r > '~' }) >= 0) {
		return nil, ErrDestination
	}
	if c.Authentication != "" && c.Authentication != "bearer" && c.Authentication != "basic" && c.Authentication != "cargo-token" && c.Authentication != "token" {
		return nil, ErrDestination
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if config := trustRoots.Load(); config != nil {
		transport.TLSClientConfig = config.Clone()
	}
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.MaxConnsPerHost = 2
	transport.MaxIdleConns = 2
	transport.MaxIdleConnsPerHost = 2
	transport.MaxResponseHeaderBytes = 32 << 10
	transport.ResponseHeaderTimeout = 15 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrDestination
		}
		if host != e.base.Hostname() {
			return nil, ErrDestination
		}
		addresses, err := e.lookup(ctx, "ip", host)
		if err != nil {
			return nil, errors.New("upstream DNS resolution failed")
		}
		if len(addresses) == 0 || len(addresses) > 64 {
			return nil, ErrDestination
		}
		for _, a := range addresses {
			allowed := false
			a = a.Unmap()
			for _, p := range e.networks {
				if p.Contains(a) {
					allowed = true
					break
				}
			}
			if a.IsUnspecified() || a.IsMulticast() {
				return nil, ErrDestination
			}
			if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast() {
				operatorAllowed := false
				for _, prefix := range e.privateNetworks {
					if prefix.Contains(a) {
						operatorAllowed = true
						break
					}
				}
				if !operatorAllowed {
					return nil, ErrDestination
				}
			}

			if !allowed {
				return nil, ErrDestination
			}
		}
		dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var last error
		for _, a := range addresses {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	e.transport = transport
	e.client = &http.Client{Transport: spanTransport{transport}, Timeout: 120 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !e.permittedRedirect(r.URL) {
			return ErrRedirect
		}
		if !e.sameAuthority(r.URL) {
			// A redirect source never receives this source's credential.
			r.Header.Del("Authorization")
		}
		return nil
	}}
	return e, nil
}

// KeepConnections lets an endpoint that outlives one request hold up to n
// connections. Call it before the first request.
func (e *Endpoint) KeepConnections(n int) {
	e.transport.MaxConnsPerHost, e.transport.MaxIdleConns, e.transport.MaxIdleConnsPerHost = n, n, n
}
func (e *Endpoint) Close() { e.transport.CloseIdleConnections() }
func SafePath(p string) bool {
	return p != "" && len(p) <= 2048 && utf8.ValidString(p) && path.Clean(p) == p && !strings.HasPrefix(p, "/") && p != "." && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsAny(p, "%\\?\x00\r\n#") && strings.IndexFunc(p, unicode.IsControl) < 0
}
func (e *Endpoint) Get(ctx context.Context, p string, validators http.Header) (*http.Response, error) {
	if !SafePath(p) {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += p
	return e.get(ctx, &u, validators)
}

// GetExact reads the configured URL itself. A discovery document may identify
// other configured authorities, but it cannot redirect this credential.
func (e *Endpoint) GetExact(ctx context.Context) (*http.Response, error) {
	u := *e.base
	u.Path = e.exactPath
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return e.getUsing(ctx, &u, nil, &client)
}

// nugetSearchKeys are the parameters a NuGet client sends a search
// resource (SearchQueryService).
var nugetSearchKeys = map[string]bool{"q": true, "skip": true, "take": true, "prerelease": true, "semVerLevel": true}

// GetNuGetSearch reads the configured NuGet search resource itself with only
// the query a NuGet client sends it: q, skip, take, prerelease and
// semVerLevel, each at most once, bounded and free of controls. Redirects
// are refused, so the query and credential reach only this resource.
func (e *Endpoint) GetNuGetSearch(ctx context.Context, query url.Values) (*http.Response, error) {
	for key, values := range query {
		if !nugetSearchKeys[key] || len(values) != 1 || len(values[0]) > 512 || !utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return nil, ErrPath
		}
	}
	u := *e.base
	u.Path = e.exactPath
	u.RawQuery = query.Encode()
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return e.getUsing(ctx, &u, nil, &client)
}

// GetNPMSearch reads an npm registry's search address under the base,
// -/v1/search, for one text, size and offset. Redirects are refused, so the
// text and credential reach only this registry.
func (e *Endpoint) GetNPMSearch(ctx context.Context, text string, size, from int) (*http.Response, error) {
	if text == "" || len(text) > 512 || !utf8.ValidString(text) || strings.IndexFunc(text, unicode.IsControl) >= 0 || size < 1 || size > 250 || from < 0 || from > 10000 {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += "-/v1/search"
	u.RawQuery = url.Values{"text": {text}, "size": {strconv.Itoa(size)}, "from": {strconv.Itoa(from)}}.Encode()
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return e.getUsing(ctx, &u, nil, &client)
}

// GetCargoSearch reads a Cargo registry's search address under the base,
// api/v1/crates, for one text and page size. Redirects are refused, so the
// text and credential reach only this registry.
func (e *Endpoint) GetCargoSearch(ctx context.Context, text string, size int) (*http.Response, error) {
	if text == "" || len(text) > 256 || !utf8.ValidString(text) || strings.IndexFunc(text, unicode.IsControl) >= 0 || size < 1 || size > 100 {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += "api/v1/crates"
	u.RawQuery = url.Values{"q": {text}, "per_page": {strconv.Itoa(size)}}.Encode()
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return e.getUsing(ctx, &u, nil, &client)
}

// gitLFSLockKeys are the parameters git-lfs sends a lock listing.
var gitLFSLockKeys = map[string]bool{"path": true, "id": true, "cursor": true, "limit": true, "refspec": true}

// GetGitLFSLocks reads the lock listing under the base, locks, with only the
// query git-lfs sends it: path, id, cursor, limit and refspec, each at most
// once, bounded and free of controls, and media as the accepted type.
// Redirects are refused, so the query and credential reach only this
// resource.
func (e *Endpoint) GetGitLFSLocks(ctx context.Context, query url.Values, media string) (*http.Response, error) {
	for key, values := range query {
		if !gitLFSLockKeys[key] || len(values) != 1 || len(values[0]) > 2048 || !utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return nil, ErrPath
		}
	}
	u := *e.base
	u.Path += "locks"
	u.RawQuery = query.Encode()
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return e.getUsing(ctx, &u, http.Header{"Accept": {media}}, &client)
}

// sameAuthority reports whether u names this endpoint's scheme and host. An
// explicit default port (443 for https, 80 for http) is the same origin as
// none, as registries such as Chef's Supermarket write it in their URLs.
// permittedRedirect admits a redirect inside this source, or into one of its
// redirect sources: the same scheme and authority, a canonical path below the
// source's path, and no user, query or fragment.
func (e *Endpoint) permittedRedirect(u *url.URL) bool {
	if e.permitted(u) {
		return true
	}
	for _, r := range e.redirects {
		if u.Scheme == r.Scheme && defaultPortless(u.Scheme, u.Host) == defaultPortless(r.Scheme, r.Host) && u.User == nil && u.Opaque == "" && u.RawQuery == "" &&
			!u.ForceQuery && u.Fragment == "" && strings.HasPrefix(u.Path, r.Path) && SafePath(strings.TrimSuffix(strings.TrimPrefix(u.Path, r.Path), "/")) {
			return true
		}
	}
	return false
}

func (e *Endpoint) sameAuthority(u *url.URL) bool {
	return u.Scheme == e.base.Scheme && defaultPortless(u.Scheme, u.Host) == defaultPortless(e.base.Scheme, e.base.Host)
}

func defaultPortless(scheme, host string) string {
	switch scheme {
	case "https":
		return strings.TrimSuffix(host, ":443")
	case "http":
		return strings.TrimSuffix(host, ":80")
	}
	return host
}

func (e *Endpoint) permitted(u *url.URL) bool {
	return e.sameAuthority(u) && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && strings.HasPrefix(u.Path, e.base.Path) && SafePath(strings.TrimSuffix(strings.TrimPrefix(u.Path, e.base.Path), "/"))
}

// AllowsURL checks a complete download URL before it can become a durable source
// binding. The decoded path must be canonical; double-encoded traversal fails.
func (e *Endpoint) AllowsURL(raw string) bool {
	u, err := url.Parse(raw)
	return len(raw) <= 2048 && err == nil && e.permitted(u)
}

func (e *Endpoint) GetURL(ctx context.Context, raw string, validators http.Header) (*http.Response, error) {
	if !e.AllowsURL(raw) {
		return nil, ErrDestination
	}
	u, _ := url.Parse(raw)
	return e.get(ctx, u, validators)
}

// GetPage reads one page of a paginated collection at p/ with only the
// integer limit and offset this endpoint chooses as the query. A source's own
// pagination links are never followed, so no other query reaches it. A
// redirect is followed only inside this endpoint and only when it keeps that
// exact query, as Galaxy NG moves its v3 listings to a distribution's path.
func (e *Endpoint) GetPage(ctx context.Context, p string, limit, offset int, validators http.Header) (*http.Response, error) {
	if !SafePath(p) || limit < 1 || limit > 1000 || offset < 0 || offset > 1<<20 {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += p + "/"
	u.RawQuery = "limit=" + strconv.Itoa(limit) + "&offset=" + strconv.Itoa(offset)
	client := *e.client
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		target := *r.URL
		if len(via) > 3 || target.RawQuery != u.RawQuery {
			return ErrRedirect
		}
		target.RawQuery = ""
		if !e.permitted(&target) {
			return ErrRedirect
		}
		return nil
	}
	return e.getUsing(ctx, &u, validators, &client)
}

func (e *Endpoint) GetPackage(ctx context.Context, name string, validators http.Header) (*http.Response, error) {
	if !SafePath(name) {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += name
	u.RawPath = e.base.EscapedPath() + url.PathEscape(name)
	return e.get(ctx, &u, validators)
}
func (e *Endpoint) GetIndex(ctx context.Context, name string, validators http.Header) (*http.Response, error) {
	if !SafePath(name) {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += name + "/"
	return e.get(ctx, &u, validators)
}

func (e *Endpoint) get(ctx context.Context, u *url.URL, validators http.Header, override ...string) (*http.Response, error) {
	return e.getUsing(ctx, u, validators, e.client, override...)
}
func (e *Endpoint) getUsing(ctx context.Context, u *url.URL, validators http.Header, client *http.Client, override ...string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrPath
	}
	// Validators are retained source metadata, never arbitrary downstream headers.
	for _, h := range []string{"If-None-Match", "If-Modified-Since", "Accept"} {
		if v := validators.Get(h); v != "" {
			r.Header.Set(h, v)
		}
	}
	if len(override) > 0 {
		if len(override[0]) > 16384 || strings.ContainsAny(override[0], "\r\n\x00") {
			return nil, ErrDestination
		}
		r.Header.Set("Authorization", "Bearer "+override[0])
	} else if err := e.authorize(r); err != nil {
		return nil, err
	}
	r.Header.Set("Accept-Encoding", "identity")
	return client.Do(r)
}

// authorize adds this endpoint's own credential, in its configured scheme.
func (e *Endpoint) authorize(r *http.Request) error {
	if e.credential == "" {
		return nil
	}
	switch e.authentication {
	case "basic":
		user, password, ok := strings.Cut(e.credential, ":")
		if !ok {
			return ErrDestination
		}
		r.SetBasicAuth(user, password)
	case "cargo-token":
		r.Header.Set("Authorization", e.credential)
	case "token":
		// Galaxy NG and Automation Hub accept only this scheme.
		r.Header.Set("Authorization", "Token "+e.credential)
	default:
		r.Header.Set("Authorization", "Bearer "+e.credential)
	}
	return nil
}

// GitRefs reads a git repository's smart HTTP fetch advertisement
// (protocol v0) at REPO/info/refs?service=git-upload-pack.
func (e *Endpoint) GitRefs(ctx context.Context, repo string) (*http.Response, error) {
	if !SafePath(repo) {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += repo + "/info/refs"
	u.RawQuery = "service=git-upload-pack"
	return e.get(ctx, &u, nil)
}

// GitUploadPack posts one stateless smart HTTP fetch request to
// REPO/git-upload-pack. Redirects are refused.
func (e *Endpoint) GitUploadPack(ctx context.Context, repo string, body []byte) (*http.Response, error) {
	if !SafePath(repo) || len(body) > 1<<20 {
		return nil, ErrPath
	}
	u := *e.base
	u.Path += repo + "/git-upload-pack"
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrPath
	}
	r.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	r.Header.Set("Accept", "application/x-git-upload-pack-result")
	r.Header.Set("Accept-Encoding", "identity")
	if err := e.authorize(r); err != nil {
		return nil, err
	}
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return client.Do(r)
}

// PostFormBasic posts a URL-encoded form to a permitted URL with HTTP Basic
// client authentication (an OAuth 2.0 token request). Redirects are refused.
func (e *Endpoint) PostFormBasic(ctx context.Context, raw string, form url.Values, user, password string) (*http.Response, error) {
	if !e.AllowsURL(raw) || strings.ContainsAny(user+password, "\r\n\x00") {
		return nil, ErrDestination
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrPath
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(password))
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	return client.Do(r)
}

// spanTransport records each round trip a traced request makes to an
// upstream as one client span, until the response headers arrive.
type spanTransport struct{ next http.RoundTripper }

// UserAgent names cratectl to upstreams. Registries throttle Go's default
// User-Agent, which many crawlers share: Maven Central answers it with 429.
const UserAgent = "cratectl"

func (t spanTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("User-Agent") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("User-Agent", UserAgent)
	}
	end := spans.Start(r.Context(), "upstream.request", spans.Client)
	response, err := t.next.RoundTrip(r)
	if err == nil && response.StatusCode >= 500 {
		end(errors.New(response.Status))
	} else {
		end(err)
	}
	return response, err
}
