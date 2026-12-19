// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Nexus stores a Docker repository's manifests under v2/IMAGE/manifests/REF,
// by tag or by digest, and its blobs once under v2/-/blobs/DIGEST.
var (
	nexusDockerManifest = regexp.MustCompile(`^v2/([a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)/manifests/([A-Za-z0-9_][A-Za-z0-9._-]{0,127}|sha256:[a-f0-9]{64})$`)
	nexusDockerBlob     = regexp.MustCompile(`^v2/-/blobs/sha256:[a-f0-9]{64}$`)
)

// dockerAsset classifies a Nexus Docker asset path.
func dockerAsset(source string) (image, ref string, blob, ok bool) {
	if nexusDockerBlob.MatchString(source) {
		return "", "", true, true
	}
	m := nexusDockerManifest.FindStringSubmatch(source)
	if m == nil {
		return "", "", false, false
	}
	return m[1], m[2], false, true
}

// dockerAction decides a Docker asset's action and fills in its image, tag
// and target path. Blobs travel with the manifests that name them; each
// manifest is copied by digest, and each tag is set only where the target
// does not already point it elsewhere.
func dockerAction(ctx context.Context, target agentClient, a *migrationAction, existing map[string]string) string {
	image, ref, blob, ok := dockerAsset(a.Path)
	switch {
	case !ok || len(a.SHA256) != 64:
		return "unsupported"
	case blob:
		return "referenced"
	}
	a.Image, a.TargetPath = image, image+"/manifests/sha256:"+a.SHA256
	if !strings.HasPrefix(ref, "sha256:") {
		a.Tag = ref
	} else if ref != "sha256:"+a.SHA256 {
		return "unsupported"
	}
	if a.Tag == "" {
		digest, present := existing[a.TargetPath]
		switch {
		case present && digest == a.SHA256:
			return "skip"
		case present:
			return "conflict"
		}
		return "copy"
	}
	digest, status := harborTarget{target}.head(ctx, a.Target, image, "manifests", a.Tag)
	switch {
	case status == 200 && digest == "sha256:"+a.SHA256:
		return "skip"
	case status == 200:
		a.Present = strings.TrimPrefix(digest, "sha256:")
		return "conflict"
	}
	return "copy"
}

// nexusRegistry reads one Nexus Docker repository through the registry API
// Nexus serves under the repository's own path, so no connector port is
// needed.
type nexusRegistry struct {
	n    nexusSource
	repo string
}

func (r nexusRegistry) registry(ctx context.Context, image, kind, ref string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", r.n.base+"/repository/"+url.PathEscape(r.repo)+"/v2/"+image+"/"+kind+"/"+ref, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(r.n.user, r.n.password)
	if kind == "manifests" {
		req.Header.Set("Accept", harborManifestAccept)
	}
	res, err := r.n.client.Do(req)
	if err == nil && res.StatusCode != 200 {
		res.Body.Close()
		return nil, fmt.Errorf("the source registry answered HTTP %d for %s %s", res.StatusCode, kind, ref)
	}
	return res, err
}

// copyDockerAsset copies one manifest with its children and blobs, verifying
// every digest, then points its tag at it.
func copyDockerAsset(ctx context.Context, n nexusSource, target agentClient, a migrationAction) error {
	t := harborTarget{target}
	var source manifestSource = nexusRegistry{n: n, repo: a.Source}
	if n.kind == "pulp" {
		// A Pulp distribution's registry name is its base path, the image.
		source = &pulpRegistry{n: n, tokens: map[string]string{}}
	}
	media, body, err := copyManifest(ctx, source, t, harborArtifact{Repository: a.Image, Image: a.Image, Target: a.Target}, "sha256:"+a.SHA256, 0)
	if err != nil || a.Tag == "" {
		return err
	}
	return t.putManifest(ctx, a.Target, a.Image, a.Tag, media, body)
}
