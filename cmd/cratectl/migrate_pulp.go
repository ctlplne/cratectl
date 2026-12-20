// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Pulp sources (ADR 0138, ADR 0200) list repositories and the file, RPM,
// Python and container content of each repository's latest version through
// the Pulp 3 API and download through the distribution that serves it.

const pulpMaxAssets = 100000

type pulpRepository struct {
	Name          string `json:"name"`
	Href          string `json:"pulp_href"`
	LatestVersion string `json:"latest_version_href"`
}

// pulpType reads a repository's plugin type ("file", "rpm", ...) from its
// href, /pulp/api/v3/repositories/PLUGIN/TYPE/ID/.
func pulpType(href string) string {
	parts := strings.Split(strings.Trim(href, "/"), "/")
	if len(parts) >= 6 && parts[3] == "repositories" {
		return parts[4]
	}
	return ""
}

func pulpRepositories(ctx context.Context, n nexusSource) ([]pulpRepository, error) {
	out := []pulpRepository{}
	next := "/pulp/api/v3/repositories/?limit=100&offset=0"
	for page := 0; next != ""; page++ {
		if page > 1000 {
			return nil, errors.New("source repository listing exceeds its page limit")
		}
		raw, _, status, err := n.get(ctx, next, 16<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list source repositories (HTTP %d)", status)
		}
		var listing struct {
			Next    *string          `json:"next"`
			Results []pulpRepository `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, errors.New("unreadable source repository list")
		}
		out = append(out, listing.Results...)
		next = ""
		if listing.Next != nil && *listing.Next != "" {
			u, err := url.Parse(*listing.Next)
			if err != nil {
				return nil, errors.New("unreadable source repository page")
			}
			next = u.RequestURI()
		}
	}
	return out, nil
}

func pulpSourceRepositories(ctx context.Context, n nexusSource) ([]nexusRepository, string, error) {
	repos, err := pulpRepositories(ctx, n)
	if err != nil {
		return nil, "", err
	}
	out := make([]nexusRepository, 0, len(repos))
	for _, r := range repos {
		out = append(out, nexusRepository{Name: r.Name, Format: pulpType(r.Href), Type: "hosted"})
	}
	server := "Pulp"
	if raw, _, status, err := n.get(ctx, "/pulp/api/v3/status/", 1<<20); err == nil && status == 200 {
		var st struct {
			Versions []struct {
				Component string `json:"component"`
				Version   string `json:"version"`
			} `json:"versions"`
		}
		if json.Unmarshal(raw, &st) == nil {
			for _, v := range st.Versions {
				if v.Component == "core" {
					server = "Pulp/" + v.Version
				}
			}
		}
	}
	return out, server, nil
}

func pulpFind(ctx context.Context, n nexusSource, name string) (pulpRepository, error) {
	repos, err := pulpRepositories(ctx, n)
	if err != nil {
		return pulpRepository{}, err
	}
	for _, r := range repos {
		if r.Name == name {
			return r, nil
		}
	}
	return pulpRepository{}, fmt.Errorf("source repository %s does not exist", name)
}

// pulpAssets lists the content of a repository's latest version: files with
// each file's size from its artifact, RPM packages, Python distributions,
// container images, Debian packages, Maven files, gems, npm packages and
// Ansible collections and roles.
func pulpAssets(ctx context.Context, n nexusSource, name string) ([]nexusAsset, error) {
	repo, err := pulpFind(ctx, n, name)
	if err != nil {
		return nil, err
	}
	out := []nexusAsset{}
	if repo.LatestVersion == "" {
		return out, nil
	}
	switch pulpType(repo.Href) {
	case "rpm":
		return pulpRPMAssets(ctx, n, name, repo.LatestVersion)
	case "python":
		return pulpPythonAssets(ctx, n, name, repo.LatestVersion)
	case "container":
		return pulpContainerAssets(ctx, n, name, repo)
	case "deb":
		return pulpDebAssets(ctx, n, name, repo)
	case "maven":
		return pulpMavenAssets(ctx, n, name, repo.LatestVersion)
	case "gem":
		return pulpGemAssets(ctx, n, name, repo)
	case "npm":
		return pulpNPMAssets(ctx, n, name, repo.LatestVersion)
	case "ansible":
		return pulpAnsibleAssets(ctx, n, name, repo.LatestVersion)
	case "file":
	default:
		// The planner supports no other type; never report one as empty.
		return nil, fmt.Errorf("source repository %s holds %s content, which this importer does not read", name, pulpType(repo.Href))
	}
	next := "/pulp/api/v3/content/file/files/?" + url.Values{"repository_version": {repo.LatestVersion}, "limit": {"500"}, "offset": {"0"}}.Encode()
	for next != "" {
		raw, _, status, err := n.get(ctx, next, 64<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list content of %s (HTTP %d)", name, status)
		}
		var listing struct {
			Next    *string `json:"next"`
			Results []struct {
				RelativePath string `json:"relative_path"`
				SHA256       string `json:"sha256"`
				Artifact     string `json:"artifact"`
				Created      string `json:"pulp_created"`
			} `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, errors.New("unreadable source content listing")
		}
		for _, c := range listing.Results {
			size := int64(-1)
			if raw, _, status, err := n.get(ctx, c.Artifact, 1<<20); err == nil && status == 200 {
				var artifact struct {
					Size int64 `json:"size"`
				}
				if json.Unmarshal(raw, &artifact) == nil {
					size = artifact.Size
				}
			}
			if len(out) >= pulpMaxAssets {
				return nil, errors.New("source repository exceeds the asset limit")
			}
			out = append(out, nexusAsset{Path: strings.TrimPrefix(c.RelativePath, "/"), Size: size, SHA256: c.SHA256, Modified: c.Created})
		}
		next = ""
		if listing.Next != nil && *listing.Next != "" {
			u, err := url.Parse(*listing.Next)
			if err != nil {
				return nil, errors.New("unreadable source content page")
			}
			next = u.RequestURI()
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// pulpPages reads every page of a Pulp list endpoint, decoding each result
// into one element of the slice it appends to.
func pulpPages[T any](ctx context.Context, n nexusSource, first, what string, limit int) ([]T, error) {
	out := []T{}
	for next, pages := first, 0; next != ""; pages++ {
		if pages > 1000 {
			return nil, fmt.Errorf("the %s listing exceeds its page limit", what)
		}
		raw, _, status, err := n.get(ctx, next, 64<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list %s (HTTP %d)", what, status)
		}
		var listing struct {
			Next    *string `json:"next"`
			Results []T     `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, fmt.Errorf("unreadable %s listing", what)
		}
		if len(out)+len(listing.Results) > limit {
			return nil, errors.New("source repository exceeds the asset limit")
		}
		out = append(out, listing.Results...)
		next = ""
		if listing.Next != nil && *listing.Next != "" {
			u, err := url.Parse(*listing.Next)
			if err != nil {
				return nil, fmt.Errorf("unreadable %s page", what)
			}
			next = u.RequestURI()
		}
	}
	return out, nil
}

// pulpRPMPath is where a publication with the given layout serves a package
// file (pulp_rpm's publish_artifacts): nested alphabetically by default, flat,
// or nested by the first six characters of the publication's checksum.
func pulpRPMPath(layout, file, sha256 string) (string, error) {
	switch layout {
	case "", "nested_alphabetically":
		return "Packages/" + strings.ToLower(file[:1]) + "/" + file, nil
	case "flat":
		return "Packages/" + file, nil
	case "nested_by_digest":
		if len(sha256) != 64 {
			return "", errors.New("a nested_by_digest publication needs the package's SHA-256")
		}
		return "Packages/" + strings.ToLower(file[:1]) + "/by-digest/" + sha256[:6] + "-" + file, nil
	}
	return "", fmt.Errorf("unsupported Pulp RPM publication layout %q", layout)
}

// pulpRPMAssets lists the RPM packages of a repository version. Each is
// published in cratectl at its canonical location, named by the package's
// name, version, release and architecture, and downloaded from where the
// version's publication serves it.
func pulpRPMAssets(ctx context.Context, n nexusSource, name, version string) ([]nexusAsset, error) {
	// The layout is the one of the publication the distribution serves: the
	// one it names, or else the latest for the inventoried version.
	layout := ""
	served := "/pulp/api/v3/publications/rpm/rpm/?" + url.Values{"repository_version": {version}, "limit": {"1"}}.Encode()
	if repo, err := pulpFind(ctx, n, name); err == nil {
		if distribution, err := pulpServing(ctx, n, repo); err == nil && distribution.publication != "" {
			served = distribution.publication
		}
	}
	raw, _, status, err := n.get(ctx, served, 1<<20)
	if err != nil || status != 200 {
		return nil, fmt.Errorf("cannot read the publication of %s (HTTP %d)", name, status)
	}
	type rpmPublication struct {
		Layout          string  `json:"layout"`
		ChecksumType    *string `json:"checksum_type"`
		PackageChecksum *string `json:"package_checksum_type"`
	}
	var publications struct {
		Results []rpmPublication `json:"results"`
	}
	if strings.Contains(served, "?") {
		if json.Unmarshal(raw, &publications) != nil {
			return nil, errors.New("unreadable source publication listing")
		}
	} else {
		var one rpmPublication
		if json.Unmarshal(raw, &one) != nil {
			return nil, errors.New("unreadable source publication")
		}
		publications.Results = []rpmPublication{one}
	}
	if len(publications.Results) > 0 {
		p := publications.Results[0]
		layout = p.Layout
		for _, checksum := range []*string{p.ChecksumType, p.PackageChecksum} {
			if layout == "nested_by_digest" && checksum != nil && *checksum != "" && *checksum != "sha256" {
				return nil, fmt.Errorf("the publication of %s nests packages by a %s checksum, which the inventory does not carry", name, *checksum)
			}
		}
	}
	type rpmPackage struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Release  string `json:"release"`
		Arch     string `json:"arch"`
		Location string `json:"location_href"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size_package"`
		Created  string `json:"pulp_created"`
	}
	q := url.Values{"repository_version": {version}, "fields": {"name,version,release,arch,location_href,sha256,size_package,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	packages, err := pulpPages[rpmPackage](ctx, n, "/pulp/api/v3/content/rpm/packages/?"+q.Encode(), "RPM packages of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	out := make([]nexusAsset, 0, len(packages))
	for _, p := range packages {
		file := path.Base(p.Location)
		if p.Name == "" || file == "" || file == "." || file == "/" || strings.ContainsAny(p.Name+p.Version+p.Release+p.Arch, "/\x00") {
			return nil, fmt.Errorf("source repository %s lists a package without a usable name or file", name)
		}
		download, err := pulpRPMPath(layout, file, p.SHA256)
		if err != nil {
			return nil, err
		}
		canonical := "Packages/" + strings.ToLower(p.Name[:1]) + "/" + p.Name + "-" + p.Version + "-" + p.Release + "." + p.Arch + ".rpm"
		out = append(out, nexusAsset{Path: canonical, Size: p.Size, SHA256: p.SHA256, Modified: p.Created, Download: download})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// pulpPythonAssets lists the Python distributions of a repository version.
// Each is named packages/NAME/VERSION/FILE, as Nexus names them, so that it
// publishes through cratectl's upload API under its project and version; the
// distribution serves it by file name.
func pulpPythonAssets(ctx context.Context, n nexusSource, name, version string) ([]nexusAsset, error) {
	type pythonPackage struct {
		File    string `json:"filename"`
		Name    string `json:"name"`
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
		Size    int64  `json:"size"`
		Created string `json:"pulp_created"`
	}
	q := url.Values{"repository_version": {version}, "fields": {"filename,name,version,sha256,size,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	packages, err := pulpPages[pythonPackage](ctx, n, "/pulp/api/v3/content/python/packages/?"+q.Encode(), "Python distributions of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	out := make([]nexusAsset, 0, len(packages))
	for _, p := range packages {
		if p.File == "" || p.Name == "" || p.Version == "" || strings.ContainsAny(p.File+p.Name+p.Version, "/\\\x00") || p.File == ".." {
			return nil, fmt.Errorf("source repository %s lists a distribution without a usable name, version or file", name)
		}
		out = append(out, nexusAsset{Path: "packages/" + p.Name + "/" + p.Version + "/" + p.File, Size: p.Size, SHA256: p.SHA256, Modified: p.Created, Download: p.File})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// pulpDistributions names each repository type's distribution and
// publication endpoints.
var pulpDistributions = map[string]string{"file": "file/file", "rpm": "rpm/rpm", "python": "python/pypi", "container": "container/container", "deb": "deb/apt", "maven": "maven/maven", "gem": "gem/gem", "npm": "npm/npm", "ansible": "ansible/ansible"}

// pulpServed is the distribution serving a repository: its content URL
// prefix, its base path and the publication it names, if any.
type pulpServed struct{ content, basePath, publication string }

// pulpServing finds the distribution that serves a repository, directly or
// through one of the repository's publications.
func pulpServing(ctx context.Context, n nexusSource, repo pulpRepository) (pulpServed, error) {
	endpoint, ok := pulpDistributions[pulpType(repo.Href)]
	if !ok {
		return pulpServed{}, fmt.Errorf("source repository %s has no distribution type this importer downloads from", repo.Name)
	}
	type distribution struct {
		BasePath    string  `json:"base_path"`
		Publication *string `json:"publication"`
	}
	serve := func(d distribution, publication string) (pulpServed, error) {
		base := strings.Trim(d.BasePath, "/")
		if base == "" {
			return pulpServed{}, fmt.Errorf("source repository %s has no distribution to download from", repo.Name)
		}
		return pulpServed{content: n.base + "/pulp/content/" + base + "/", basePath: base, publication: publication}, nil
	}
	direct, err := pulpPages[distribution](ctx, n, "/pulp/api/v3/distributions/"+endpoint+"/?"+url.Values{"repository": {repo.Href}, "limit": {"100"}}.Encode(), "distributions of "+repo.Name, 1000)
	if err != nil {
		return pulpServed{}, err
	}
	if len(direct) > 0 {
		return serve(direct[0], "")
	}
	type publication struct {
		Href string `json:"pulp_href"`
	}
	publications, err := pulpPages[publication](ctx, n, "/pulp/api/v3/publications/"+endpoint+"/?"+url.Values{"repository": {repo.Href}, "limit": {"100"}}.Encode(), "publications of "+repo.Name, 10000)
	if err != nil {
		return pulpServed{}, err
	}
	mine := map[string]bool{}
	for _, p := range publications {
		mine[p.Href] = true
	}
	if len(mine) > 0 {
		all, err := pulpPages[distribution](ctx, n, "/pulp/api/v3/distributions/"+endpoint+"/?limit=100", "distributions", 10000)
		if err != nil {
			return pulpServed{}, err
		}
		for _, d := range all {
			if d.Publication != nil && mine[*d.Publication] {
				return serve(d, *d.Publication)
			}
		}
	}
	return pulpServed{}, fmt.Errorf("source repository %s has no distribution to download from", repo.Name)
}

// pulpDownloadBase returns the content app URL prefix of the distribution
// serving a repository.
func pulpDownloadBase(ctx context.Context, n nexusSource, name string) (string, error) {
	repo, err := pulpFind(ctx, n, name)
	if err != nil {
		return "", err
	}
	served, err := pulpServing(ctx, n, repo)
	return served.content, err
}

// frozenSwitch records cutover and rollback for a source that cannot freeze
// repositories through its API: the operator freezes writes by hand and
// passes --source-frozen; cutover records the mapped inventory fingerprint
// and rollback reports a later change.
func frozenSwitch(ctx context.Context, n nexusSource, pairs [][2]string, state, command string, recorded map[string]string, out io.Writer) error {
	if !n.frozen {
		return fmt.Errorf("the source cannot freeze repositories through its API: freeze writes by hand, then rerun %s with --source-frozen", command)
	}
	var b strings.Builder
	changed := map[string]string{}
	for _, pair := range pairs {
		assets, err := sourceAssets(ctx, n, pair[0])
		if err != nil {
			return err
		}
		for _, a := range assets {
			fmt.Fprintf(&b, "%s\x00%s\x00%d\x00%s\n", pair[0], a.Path, a.Size, a.SHA256)
		}
		changed[pair[0]] = "frozen by operator"
	}
	fingerprint := crypt.Digest([]byte(b.String()))
	result := map[string]any{command: changed, "at": time.Now().UTC().Format(time.RFC3339), "source_inventory_sha256": fingerprint}
	if command == "cutover" {
		recorded["source_inventory_sha256"] = fingerprint
		if err := writeState(state, "cutover.json", recorded); err != nil {
			return err
		}
	} else {
		result["source_changed_since_cutover"] = recorded["source_inventory_sha256"] != fingerprint
	}
	return json.NewEncoder(out).Encode(result)
}
