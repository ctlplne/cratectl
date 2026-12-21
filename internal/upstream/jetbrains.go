// SPDX-License-Identifier: BUSL-1.1
package upstream

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// GetPluginResource admits one IDE build on the index, or a SHA-256
// query on a file inside the same configured prefix. Never forward an
// external query, a caller's credentials or an origin's redirect.
func (e *Endpoint) GetPluginResource(ctx context.Context, path, build, digest string, validators http.Header) (*http.Response, error) {
	if !SafePath(path) {
		return nil, ErrPath
	}
	query := url.Values{}
	if build != "" {
		if path != "updatePlugins.xml" || digest != "" || len(build) > 80 || strings.Trim(build, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != "" {
			return nil, ErrPath
		}
		query.Set("build", build)
	}
	if digest != "" {
		if path == "updatePlugins.xml" || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
			return nil, ErrPath
		}
		query.Set("sha256", digest)
	}
	u := *e.base
	u.Path += path
	u.RawQuery = query.Encode()
	client := *e.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	response, err := e.getUsing(ctx, &u, validators, &client)
	return response, sanitizeRegistryError(ctx, err)
}
