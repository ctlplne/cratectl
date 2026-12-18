// SPDX-License-Identifier: MPL-2.0

// Package cratectl is a Go client for a cratectl registry: its management
// API and its path-addressed /r/ artifact endpoints. It uses only the
// standard library. A Client never follows redirects, bounds every response
// it reads and sends its token only to the configured base URL; supply an
// http.Client to trust a private certificate authority or set a proxy.
package cratectl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// MaxResponseBytes bounds a management response the client reads.
const MaxResponseBytes = 64 << 20

// Client calls one cratectl registry with one credential.
type Client struct {
	base  *url.URL
	token string
	http  *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient uses h for every request, for example one whose transport
// trusts a private certificate authority. The client still refuses
// redirects: CheckRedirect is replaced on a copy of h.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		copied := *h
		c.http = &copied
	}
}

// New returns a client for the registry at baseURL, such as
// https://cratectl.example.test, authenticating with token.
func New(baseURL, token string, options ...Option) (*Client, error) {
	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("cratectl: the base URL must be an http(s) URL without credentials, query or fragment")
	}
	if token == "" || len(token) > 4096 || strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return nil, errors.New("cratectl: supply a printable token")
	}
	c := &Client{base: base, token: token, http: &http.Client{Timeout: 5 * time.Minute}}
	for _, option := range options {
		option(c)
	}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// APIError is a refusal the registry explained.
type APIError struct {
	Status int
	Code   string
	Action string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return "cratectl: HTTP " + strconv.Itoa(e.Status)
	}
	return fmt.Sprintf("cratectl: HTTP %d %s: %s", e.Status, e.Code, e.Action)
}

// IsNotFound reports whether err is a 404 from the registry.
func IsNotFound(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Status == http.StatusNotFound
}

// segment escapes one path segment; escapedPath escapes each segment of a
// slash-separated path.
func segment(s string) string { return url.PathEscape(s) }

func escapedPath(p string) string {
	parts := strings.Split(p, "/")
	for n, part := range parts {
		parts[n] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// request sends one request and returns the response for status 2xx, or an
// APIError. The caller closes the body.
func (c *Client) request(ctx context.Context, method, path string, query url.Values, body io.Reader, size int64, headers map[string]string) (*http.Response, error) {
	target := *c.base
	target.RawPath = c.base.EscapedPath() + path
	unescaped, err := url.PathUnescape(target.RawPath)
	if err != nil {
		return nil, err
	}
	target.Path = unescaped
	if len(query) > 0 {
		target.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil && size >= 0 {
		req.ContentLength = size
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return response, nil
	}
	defer response.Body.Close()
	var refusal struct {
		Error struct {
			Code   string `json:"code"`
			Action string `json:"action"`
		} `json:"error"`
	}
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	_ = json.Unmarshal(raw, &refusal)
	return nil, &APIError{Status: response.StatusCode, Code: refusal.Error.Code, Action: refusal.Error.Action}
}

// call sends a JSON request and decodes a JSON response into out, if out
// is not nil.
func (c *Client) call(ctx context.Context, method, path string, query url.Values, in, out any, idempotencyKey string) error {
	var body io.Reader
	size := int64(-1)
	headers := map[string]string{}
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, size = bytes.NewReader(raw), int64(len(raw))
		headers["Content-Type"] = "application/json"
	}
	if idempotencyKey != "" {
		if !validKey(idempotencyKey) {
			return errors.New("cratectl: an idempotency key is 8-128 printable characters")
		}
		headers["Idempotency-Key"] = idempotencyKey
	}
	response, err := c.request(ctx, method, path, query, body, size, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxResponseBytes {
		return errors.New("cratectl: the response exceeds the client's limit")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func validKey(key string) bool {
	return len(key) >= 8 && len(key) <= 128 && strings.IndexFunc(key, func(r rune) bool { return r > unicode.MaxASCII || !unicode.IsPrint(r) }) < 0
}

// Repository is a repository as the registry reports it. Settings are
// reported to administrators only.
type Repository struct {
	Name          string          `json:"name"`
	Format        string          `json:"format"`
	Mode          string          `json:"mode"`
	Access        string          `json:"access"`
	RequireReview bool            `json:"require_review"`
	Settings      json.RawMessage `json:"settings,omitempty"`
}

// Repository reads one repository.
func (c *Client) Repository(ctx context.Context, name string) (Repository, error) {
	var out Repository
	err := c.call(ctx, http.MethodGet, "/api/v1/repositories/"+segment(name), nil, nil, &out, "")
	return out, err
}

// CreateRepository creates a repository; administrators only. Mode
// defaults to hosted and access to tenant.
func (c *Client) CreateRepository(ctx context.Context, r Repository, idempotencyKey string) error {
	return c.call(ctx, http.MethodPost, "/api/v1/repositories", nil, r, nil, idempotencyKey)
}

// Stored is what the registry stored for an upload.
type Stored struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Upload stores a file at a path of a generic or Maven repository. With
// properties, the registry sets them as the artifact's properties in the
// same transaction. sha256, when known, lets the registry refuse other
// bytes.
func (c *Client) Upload(ctx context.Context, repository, path string, body io.Reader, size int64, sha256 string, properties map[string]string) (Stored, error) {
	var out Stored
	target := "/r/" + segment(repository) + "/" + escapedPath(path)
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		target += ";" + segment(key) + "=" + segment(properties[key])
	}
	headers := map[string]string{"Content-Type": "application/octet-stream"}
	if sha256 != "" {
		headers["X-Checksum-Sha256"] = sha256
	}
	response, err := c.request(ctx, http.MethodPut, target, nil, body, size, headers)
	if err != nil {
		return out, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

// Download opens a file of a generic or Maven repository. The caller closes
// the reader.
func (c *Client) Download(ctx context.Context, repository, path string) (io.ReadCloser, error) {
	response, err := c.request(ctx, http.MethodGet, "/r/"+segment(repository)+"/"+escapedPath(path), nil, nil, -1, map[string]string{"Accept": "*/*"})
	if err != nil {
		return nil, err
	}
	return response.Body, nil
}

// Properties reads an artifact's properties.
func (c *Client) Properties(ctx context.Context, repository, path string) (map[string]string, error) {
	var out struct {
		Properties map[string]string `json:"properties"`
	}
	err := c.call(ctx, http.MethodGet, "/api/v1/repositories/"+segment(repository)+"/properties", url.Values{"path": {path}}, nil, &out, "")
	return out.Properties, err
}

// SetProperties replaces an artifact's properties; writers only.
func (c *Client) SetProperties(ctx context.Context, repository, path string, properties map[string]string) error {
	return c.call(ctx, http.MethodPut, "/api/v1/repositories/"+segment(repository)+"/properties", nil,
		map[string]any{"path": path, "properties": properties}, nil, "")
}

// Artifact is one search result.
type Artifact struct {
	Repository string    `json:"repository"`
	Path       string    `json:"path"`
	Digest     string    `json:"digest"`
	Size       int64     `json:"size"`
	MediaType  string    `json:"media_type"`
	Created    time.Time `json:"created_at"`
}

// SearchQuery is a tenant-wide search: Text across paths and digests, or a
// Package by the name its format's metadata gives it, optionally with a
// Version and Format. Property, as KEY=VALUE, narrows either.
type SearchQuery struct {
	Text, Package, Version, Format, Property string
	Limit                                    int
	Cursor                                   string
}

// SearchPage is one page of results and the cursor of the next, or "".
type SearchPage struct {
	Items []Artifact `json:"items"`
	Next  string     `json:"next"`
}

// Search runs one page of a tenant-wide search.
func (c *Client) Search(ctx context.Context, q SearchQuery) (SearchPage, error) {
	query := url.Values{}
	for key, value := range map[string]string{"q": q.Text, "package": q.Package, "version": q.Version, "format": q.Format, "property": q.Property, "cursor": q.Cursor} {
		if value != "" {
			query.Set(key, value)
		}
	}
	if q.Limit > 0 {
		query.Set("limit", strconv.Itoa(q.Limit))
	}
	var out SearchPage
	err := c.call(ctx, http.MethodGet, "/api/v1/search", query, nil, &out, "")
	return out, err
}
