// SPDX-License-Identifier: BUSL-1.1

// Package podspec serves CocoaPods pods (ADR 0120). It reads JSON podspecs
// as JSON and never evaluates Ruby podspecs or anything else, and checks pod
// archives without extracting them.
package podspec

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const (
	MaxArchiveBytes  = 256 << 20
	MaxExpandedBytes = 1 << 30
	MaxEntries       = 50000
	MaxSpecBytes     = 256 << 10
)

var ErrPod = errors.New("invalid CocoaPods pod")

var (
	podName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+.-]{0,127}$`)
	podVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,3}(-[A-Za-z0-9][A-Za-z0-9.]{0,63})?$`)
)

func ValidName(name string) bool {
	return podName.MatchString(name) && !strings.Contains(name, "..")
}
func ValidVersion(v string) bool { return podVersion.MatchString(v) }

// Coordinate names one pod version.
type Coordinate struct{ Name, Version string }

// ArchivePath and SpecPath are the version's stored source archive and JSON
// podspec.
func (c Coordinate) ArchivePath() string {
	return "pods/" + c.Name + "/" + c.Version + "/" + c.Name + "-" + c.Version + ".tar.gz"
}
func (c Coordinate) SpecPath() string {
	return "pods/" + c.Name + "/" + c.Version + "/" + c.Name + ".podspec.json"
}

// ParsePath recognizes ArchivePath or SpecPath exactly.
func ParsePath(p string) (Coordinate, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0] != "pods" {
		return Coordinate{}, "", false
	}
	c := Coordinate{Name: parts[1], Version: parts[2]}
	if !ValidName(c.Name) || !ValidVersion(c.Version) {
		return Coordinate{}, "", false
	}
	switch p {
	case c.ArchivePath():
		return c, "archive", true
	case c.SpecPath():
		return c, "spec", true
	}
	return Coordinate{}, "", false
}

// Shard is the CDN prefix of a pod name: the first three hex digits of the
// MD5 of its name, as CocoaPods' CDN source computes it.
func Shard(name string) []string {
	h := crypt.CompatibilityHash("md5")
	h.Write([]byte(name))
	digest := hex.EncodeToString(h.Sum(nil))
	return []string{digest[0:1], digest[1:2], digest[2:3]}
}

// VersionFile is the CDN source's version descriptor.
const VersionFile = "---\nmin: 1.0.0\nlast: 1.17.0\nprefix_lengths:\n- 1\n- 1\n- 1\n"

// CheckSpec validates a JSON podspec against a coordinate.
func CheckSpec(raw []byte, c Coordinate) (map[string]any, error) {
	var spec map[string]any
	if len(raw) > MaxSpecBytes || json.Unmarshal(raw, &spec) != nil || spec == nil {
		return nil, ErrPod
	}
	if name, _ := spec["name"].(string); name != c.Name {
		return nil, ErrPod
	}
	if version, _ := spec["version"].(string); version != c.Version {
		return nil, ErrPod
	}
	return spec, nil
}

// Serve renders a podspec whose source is the given archive URL and digest,
// replacing any source the publisher declared. An empty digest is left out:
// the archive is then pinned when it is first fetched.
func Serve(raw []byte, c Coordinate, archiveURL, sha256 string) ([]byte, error) {
	spec, err := CheckSpec(raw, c)
	if err != nil {
		return nil, err
	}
	source := map[string]string{"http": archiveURL, "type": "tgz"}
	if sha256 != "" {
		source["sha256"] = sha256
	}
	spec["source"] = source
	return json.Marshal(spec)
}

var (
	gitSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	gitTag     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$`)
	gitCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// GitArchiveURL is the archive of a podspec's git source on a host with
// GitHub's archive layout: https://HOST/OWNER/REPO/archive/refs/tags/TAG.tar.gz
// for a tag, or .../archive/COMMIT.tar.gz for a full commit ID. Only an https
// repository under one of prefixes qualifies, with exactly one of tag or
// commit and no other source key: an archive has no submodules, and a branch
// moves.
func GitArchiveURL(prefixes []string, source map[string]any) (string, bool) {
	repository, _ := source["git"].(string)
	tag, _ := source["tag"].(string)
	commit, _ := source["commit"].(string)
	for key := range source {
		if key != "git" && key != "tag" && key != "commit" {
			return "", false
		}
	}
	var ref string
	switch {
	case tag != "" && commit == "" && gitTag.MatchString(tag) && !strings.Contains(tag, ".."):
		ref = "refs/tags/" + tag
	case commit != "" && tag == "" && gitCommit.MatchString(commit):
		ref = commit
	default:
		return "", false
	}
	u, err := url.Parse(repository)
	if err != nil || len(repository) > 2048 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), ".git"), "/")
	if len(parts) != 2 || !gitSegment.MatchString(parts[0]) || !gitSegment.MatchString(parts[1]) || strings.Contains(parts[0]+parts[1], "..") {
		return "", false
	}
	base := "https://" + strings.ToLower(u.Host) + "/" + parts[0] + "/" + parts[1] + "/"
	for _, prefix := range prefixes {
		if strings.HasPrefix(base, prefix) {
			return base + "archive/" + ref + ".tar.gz", true
		}
	}
	return "", false
}

// InspectArchive checks a gzip tar of safe relative entries within limits.
func InspectArchive(ctx context.Context, input io.Reader) error {
	compressed, err := gzip.NewReader(io.LimitReader(input, MaxArchiveBytes+1))
	if err != nil {
		return ErrPod
	}
	compressed.Multistream(false)
	archive := tar.NewReader(io.LimitReader(compressed, MaxExpandedBytes+1))
	files := 0
	for entries := 0; ; entries++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries >= MaxEntries {
			return ErrPod
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		clean := path.Clean(name)
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(name, "\\\x00") {
			return ErrPod
		}
		switch header.Typeflag {
		case tar.TypeReg:
			files++
		case tar.TypeDir:
		default:
			// Links and devices could escape an extraction root.
			return ErrPod
		}
	}
	if files == 0 {
		return ErrPod
	}
	return nil
}
