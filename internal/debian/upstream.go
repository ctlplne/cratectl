// SPDX-License-Identifier: BUSL-1.1
package debian

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxUpstreamReleaseBytes bounds an upstream archive's InRelease, which for
// a full distribution lists every index of every component.
const MaxUpstreamReleaseBytes = 8 << 20

var upstreamIndexPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]{0,511}$`)

// UpstreamDigests reads the SHA256 entries of an upstream clear-signed
// InRelease: index path relative to the Release file mapped to its digest
// and size. APT verifies the signature against the archive's key; a proxy
// uses these entries only to admit exactly the indexes they name.
func UpstreamDigests(data []byte) (map[string]IndexDigest, error) {
	if len(data) == 0 || len(data) > MaxUpstreamReleaseBytes || !utf8.Valid(data) {
		return nil, ErrRelease
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	clear, ok := strings.CutPrefix(text, "-----BEGIN PGP SIGNED MESSAGE-----\n")
	if !ok {
		return nil, ErrRelease
	}
	_, clear, ok = strings.Cut(clear, "\n\n")
	if !ok {
		return nil, ErrRelease
	}
	stanza, signature, ok := strings.Cut(clear, "\n-----BEGIN PGP SIGNATURE-----\n")
	if !ok || !strings.Contains(signature, "-----END PGP SIGNATURE-----") {
		return nil, ErrRelease
	}
	out := map[string]IndexDigest{}
	inSHA256 := false
	for line := range strings.SplitSeq(stanza, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			key, value, _ := strings.Cut(line, ":")
			inSHA256 = strings.EqualFold(key, "SHA256") && strings.TrimSpace(value) == ""
			continue
		}
		if !inSHA256 {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 3 || !releaseDigest.MatchString(parts[0]) || !upstreamIndexPath.MatchString(parts[2]) || strings.Contains(parts[2], "..") {
			return nil, ErrRelease
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 || len(out) >= 100000 {
			return nil, ErrRelease
		}
		out[parts[2]] = IndexDigest{SHA256: parts[0], Size: size}
	}
	if len(out) == 0 {
		return nil, ErrRelease
	}
	return out, nil
}

// PoolFileName is the file name an archive gives a package:
// NAME_VERSION_ARCH.deb, without the version's epoch.
func (c Control) PoolFileName() string {
	version := c.Version
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	return c.Package + "_" + version + "_" + c.Architecture + ".deb"
}
