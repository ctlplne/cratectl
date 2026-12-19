// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Pulp container repositories (ADR 0200) are inventoried through Pulp's
// content API and copied through its registry API under the distribution's
// base path, which is the image name clients pull. Assets are named as Nexus
// names Docker content, so the Docker planner and copier apply unchanged:
// v2/IMAGE/manifests/TAG for each tag, v2/IMAGE/manifests/DIGEST for each
// manifest, and v2/-/blobs/DIGEST for each blob, which travels with the
// manifests that name it.

var pulpImageName = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)

func pulpSHA256(digest string) string {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return ""
	}
	return hex
}

func pulpContainerAssets(ctx context.Context, n nexusSource, name string, repo pulpRepository) ([]nexusAsset, error) {
	served, err := pulpServing(ctx, n, repo)
	if err != nil {
		return nil, err
	}
	image := strings.Trim(served.basePath, "/")
	if !pulpImageName.MatchString(image) || len(image) > 255 {
		return nil, fmt.Errorf("the distribution of %s serves %q, which is not an image name cratectl accepts", name, image)
	}
	version := repo.LatestVersion
	type manifest struct {
		Href   string `json:"pulp_href"`
		Digest string `json:"digest"`
	}
	type tag struct {
		Name     string `json:"name"`
		Manifest string `json:"tagged_manifest"`
	}
	type blob struct {
		Digest   string `json:"digest"`
		Artifact string `json:"artifact"`
	}
	q := func(fields string) string {
		return url.Values{"repository_version": {version}, "fields": {fields}, "limit": {"500"}, "offset": {"0"}}.Encode()
	}
	manifests, err := pulpPages[manifest](ctx, n, "/pulp/api/v3/content/container/manifests/?"+q("pulp_href,digest"), "manifests of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	tags, err := pulpPages[tag](ctx, n, "/pulp/api/v3/content/container/tags/?"+q("name,tagged_manifest"), "tags of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	blobs, err := pulpPages[blob](ctx, n, "/pulp/api/v3/content/container/blobs/?"+q("digest,artifact"), "blobs of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	if len(manifests)+len(tags)+len(blobs) > pulpMaxAssets {
		return nil, errors.New("source repository exceeds the asset limit")
	}
	out := []nexusAsset{}
	digests := map[string]string{}
	for _, m := range manifests {
		digests[m.Href] = m.Digest
		// A manifest with another digest algorithm keeps an empty SHA-256,
		// which the plan reports as unsupported.
		out = append(out, nexusAsset{Path: "v2/" + image + "/manifests/" + m.Digest, SHA256: pulpSHA256(m.Digest)})
	}
	for _, t := range tags {
		if t.Name == "" || strings.ContainsAny(t.Name, "/\x00") {
			return nil, fmt.Errorf("source repository %s lists an unusable tag", name)
		}
		out = append(out, nexusAsset{Path: "v2/" + image + "/manifests/" + t.Name, SHA256: pulpSHA256(digests[t.Manifest])})
	}
	for _, b := range blobs {
		size := int64(-1)
		if b.Artifact != "" {
			if raw, _, status, err := n.get(ctx, b.Artifact, 1<<20); err == nil && status == 200 {
				var artifact struct {
					Size int64 `json:"size"`
				}
				if json.Unmarshal(raw, &artifact) == nil {
					size = artifact.Size
				}
			}
		}
		out = append(out, nexusAsset{Path: "v2/-/blobs/" + b.Digest, Size: size, SHA256: pulpSHA256(b.Digest)})
	}
	return out, nil
}

// pulpRegistry reads one Pulp container distribution through Pulp's registry
// API. Pulp answers with a token challenge; a token is requested with the
// source credentials from the realm the registry names, and only when that
// realm is on the source's own scheme and host.
type pulpRegistry struct {
	n      nexusSource
	tokens map[string]string
}

func (r *pulpRegistry) registry(ctx context.Context, repository, kind, ref string) (*http.Response, error) {
	target := r.n.base + "/v2/" + repository + "/" + kind + "/" + ref
	for attempt := 0; ; attempt++ {
		res, err := r.get(ctx, target, repository, kind)
		if err != nil {
			return nil, err
		}
		if res.StatusCode == 200 {
			return res, nil
		}
		challenge := res.Header.Get("WWW-Authenticate")
		res.Body.Close()
		if res.StatusCode != 401 || attempt > 0 || !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
			return nil, fmt.Errorf("the source registry answered HTTP %d for %s %s", res.StatusCode, kind, ref)
		}
		token, err := r.token(ctx, challenge)
		if err != nil {
			return nil, err
		}
		r.tokens[repository] = token
	}
}

// get reads one registry URL, following the redirects Pulp answers blob
// reads with: to its content app, or to object storage. Credentials go only
// to the source's own scheme and host; copied bytes are digest-checked.
func (r *pulpRegistry) get(ctx context.Context, target, repository, kind string) (*http.Response, error) {
	base, err := url.Parse(r.n.base)
	if err != nil {
		return nil, err
	}
	for hop := 0; ; hop++ {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil {
			return nil, errors.New("the source registry redirected to an unusable URL")
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if err != nil {
			return nil, err
		}
		if kind == "manifests" {
			req.Header.Set("Accept", harborManifestAccept)
		}
		if u.Scheme == base.Scheme && strings.EqualFold(u.Host, base.Host) {
			if token := r.tokens[repository]; token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			} else {
				req.SetBasicAuth(r.n.user, r.n.password)
			}
		}
		res, err := r.n.client.Do(req)
		if err != nil {
			return nil, err
		}
		switch res.StatusCode {
		case 301, 302, 303, 307, 308:
			location := res.Header.Get("Location")
			res.Body.Close()
			next, err := u.Parse(location)
			if location == "" || err != nil || hop >= 3 {
				return nil, fmt.Errorf("the source registry redirected %s without a usable location", kind)
			}
			target = next.String()
			continue
		}
		return res, nil
	}
}

func (r *pulpRegistry) token(ctx context.Context, challenge string) (string, error) {
	params, err := parseBearerChallenge(challenge)
	if err != nil {
		return "", err
	}
	realm, err := url.Parse(params["realm"])
	base, baseErr := url.Parse(r.n.base)
	if err != nil || baseErr != nil || realm.Scheme != base.Scheme || !strings.EqualFold(realm.Host, base.Host) || realm.User != nil {
		return "", errors.New("the source registry names a token realm off the source's host; credentials go only to the source")
	}
	q := realm.Query()
	for _, key := range []string{"service", "scope"} {
		if params[key] != "" {
			q.Set(key, params[key])
		}
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", realm.String(), nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(r.n.user, r.n.password)
	res, err := r.n.client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body) != nil {
		return "", fmt.Errorf("the source's token realm answered HTTP %d", res.StatusCode)
	}
	if body.Token == "" {
		body.Token = body.AccessToken
	}
	if body.Token == "" || len(body.Token) > 16<<10 {
		return "", errors.New("the source's token realm returned no usable token")
	}
	return body.Token, nil
}

// parseBearerChallenge reads a Bearer challenge's realm, service and scope.
// Values may be quoted, and a quoted scope may hold commas.
func parseBearerChallenge(challenge string) (map[string]string, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(challenge), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || len(challenge) > 4096 {
		return nil, errors.New("unreadable registry token challenge")
	}
	values := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		key, tail, found := strings.Cut(rest, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !found || key == "" || values[key] != "" {
			return nil, errors.New("unreadable registry token challenge")
		}
		var value string
		if strings.HasPrefix(tail, `"`) {
			end := strings.Index(tail[1:], `"`)
			if end < 0 {
				return nil, errors.New("unreadable registry token challenge")
			}
			value, tail = tail[1:1+end], tail[2+end:]
		} else {
			value, tail, _ = strings.Cut(tail, ",")
			tail = "," + tail
		}
		values[key] = strings.TrimSpace(value)
		tail = strings.TrimSpace(tail)
		if tail == "" || tail == "," {
			break
		}
		if tail[0] != ',' {
			return nil, errors.New("unreadable registry token challenge")
		}
		rest = strings.TrimSpace(tail[1:])
	}
	if values["realm"] == "" {
		return nil, errors.New("the registry token challenge names no realm")
	}
	return values, nil
}
