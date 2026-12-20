// SPDX-License-Identifier: BUSL-1.1

// Package gitarchive names the archive of one git tag or commit on a host
// with GitHub's archive layout, for proxies that cache git sources as
// archives instead of cloning them (ADR 0121, ADR 0210).
package gitarchive

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	tag     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$`)
	commit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Commit reports whether ref is a full commit ID, which names fixed bytes.
func Commit(ref string) bool { return commit.MatchString(ref) }

// URL is the archive of an https repository's tag or full commit on a host
// with GitHub's archive layout: https://HOST/OWNER/REPO/archive/refs/tags/TAG.tar.gz
// for a tag, or .../archive/COMMIT.tar.gz for a commit. Exactly one of tag
// or ref must be set, and the repository, OWNER/REPO with an optional .git,
// must lie under one of prefixes. A branch is never archived: it moves.
func URL(prefixes []string, repository, tagName, commitID string) (string, bool) {
	var ref string
	switch {
	case tagName != "" && commitID == "" && tag.MatchString(tagName) && !strings.Contains(tagName, ".."):
		ref = "refs/tags/" + tagName
	case commitID != "" && tagName == "" && commit.MatchString(commitID):
		ref = commitID
	default:
		return "", false
	}
	u, err := url.Parse(repository)
	if err != nil || len(repository) > 2048 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), ".git"), "/")
	if len(parts) != 2 || !segment.MatchString(parts[0]) || !segment.MatchString(parts[1]) || strings.Contains(parts[0]+parts[1], "..") {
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
