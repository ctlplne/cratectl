// SPDX-License-Identifier: BUSL-1.1

// Package nix reads Nix binary cache metadata: .narinfo files and the
// content-addressed NAR file names they point to. It never unpacks a NAR.
package nix

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MaxNarInfoBytes bounds one .narinfo.
	MaxNarInfoBytes = 64 << 10
	// MaxNarBytes bounds one uploaded NAR file.
	MaxNarBytes = 16 << 30
	// CacheInfo is served at nix-cache-info.
	CacheInfo = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n"
)

// ErrNarInfo reports malformed metadata or paths.
var ErrNarInfo = errors.New("invalid Nix binary cache object")

const alphabet = "0123456789abcdfghijklmnpqrsvwxyz"

var (
	hashPart  = regexp.MustCompile(`^[0123456789abcdfghijklmnpqrsvwxyz]{32}$`)
	storePath = regexp.MustCompile(`^/nix/store/([0123456789abcdfghijklmnpqrsvwxyz]{32})-[A-Za-z0-9+._?=-]{1,211}$`)
	narPath   = regexp.MustCompile(`^nar/([0123456789abcdfghijklmnpqrsvwxyz]{52})\.nar(\.(xz|bz2|zst|gz|br|lz4))?$`)
	sigRule   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}:[A-Za-z0-9+/]{86}==$`)
)

// DecodeBase32 decodes Nix's base32 (least significant bits first).
func DecodeBase32(s string, size int) ([]byte, error) {
	if len(s) != (size*8+4)/5 {
		return nil, ErrNarInfo
	}
	out := make([]byte, size)
	for n := 0; n < len(s); n++ {
		digit := strings.IndexByte(alphabet, s[len(s)-n-1])
		if digit < 0 {
			return nil, ErrNarInfo
		}
		b := n * 5
		i, j := b/8, b%8
		out[i] |= byte(digit << j)
		if carry := byte(digit >> (8 - j)); i+1 < size {
			out[i+1] |= carry
		} else if carry != 0 {
			return nil, ErrNarInfo
		}
	}
	return out, nil
}

// EncodeBase32 encodes bytes in Nix's base32.
func EncodeBase32(b []byte) string {
	length := (len(b)*8 + 4) / 5
	out := make([]byte, length)
	for n := length - 1; n >= 0; n-- {
		bit := n * 5
		i, j := bit/8, bit%8
		c := int(b[i]) >> j
		if i+1 < len(b) {
			c |= int(b[i+1]) << (8 - j)
		}
		out[length-n-1] = alphabet[c&0x1f]
	}
	return string(out)
}

// NarDigest returns the hex SHA-256 a NAR file path names.
func NarDigest(p string) (string, bool) {
	m := narPath.FindStringSubmatch(p)
	if m == nil {
		return "", false
	}
	raw, err := DecodeBase32(m[1], 32)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(raw), true
}

// NarInfoPath recognizes HASHPART.narinfo.
func NarInfoPath(p string) (string, bool) {
	hash, ok := strings.CutSuffix(p, ".narinfo")
	return hash, ok && hashPart.MatchString(hash)
}

// NarInfo is what a cache needs from one .narinfo.
type NarInfo struct {
	StorePath, HashPart, URL string
	FileSHA256               string // hex
	FileSize, NarSize        int64
	References               []string
	Signatures               []string
}

// ParseNarInfo reads and checks a .narinfo.
// ValidReference reports whether ref names a store path as a narinfo's
// References field does: its base name, hash and name.
func ValidReference(ref string) bool { return storePath.MatchString("/nix/store/" + ref) }

func ParseNarInfo(raw []byte) (NarInfo, error) {
	var n NarInfo
	if len(raw) == 0 || len(raw) > MaxNarInfoBytes || strings.ContainsAny(string(raw), "\x00\r") {
		return n, ErrNarInfo
	}
	seen := map[string]bool{}
	var fileHash string
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ": ")
		if !ok {
			if key, ok = strings.CutSuffix(line, ":"); !ok {
				return n, ErrNarInfo
			}
		}
		if key != "Sig" && seen[key] {
			return n, ErrNarInfo
		}
		seen[key] = true
		var err error
		switch key {
		case "StorePath":
			n.StorePath = value
		case "URL":
			n.URL = value
		case "FileHash":
			fileHash = value
		case "FileSize":
			n.FileSize, err = strconv.ParseInt(value, 10, 64)
		case "NarSize":
			n.NarSize, err = strconv.ParseInt(value, 10, 64)
		case "References":
			n.References = strings.Fields(value)
		case "Sig":
			if !sigRule.MatchString(value) {
				return n, ErrNarInfo
			}
			if _, err := base64.StdEncoding.DecodeString(value[strings.IndexByte(value, ':')+1:]); err != nil {
				return n, ErrNarInfo
			}
			n.Signatures = append(n.Signatures, value)
		}
		if err != nil {
			return n, ErrNarInfo
		}
	}
	m := storePath.FindStringSubmatch(n.StorePath)
	if m == nil || n.FileSize < 0 || n.NarSize < 0 || n.FileSize > MaxNarBytes {
		return n, ErrNarInfo
	}
	n.HashPart = m[1]
	digest, ok := NarDigest(n.URL)
	encoded, found := strings.CutPrefix(fileHash, "sha256:")
	if !ok || !found {
		return n, ErrNarInfo
	}
	named, err := DecodeBase32(encoded, 32)
	if err != nil || hex.EncodeToString(named) != digest {
		return n, ErrNarInfo
	}
	n.FileSHA256 = digest
	for _, ref := range n.References {
		if !storePath.MatchString("/nix/store/" + ref) {
			return n, ErrNarInfo
		}
	}
	return n, nil
}
