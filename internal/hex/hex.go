// SPDX-License-Identifier: BUSL-1.1

// Package hex parses Hex repository resources (ADR 0145): the signed,
// gzip-compressed protobuf registry files names, versions and
// packages/NAME that `mix hex.registry build` writes, and the tarball and
// public key paths beside them. Signatures are verified in internal/crypto.
package hex

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"
)

const (
	MaxRegistryBytes = 64 << 20
	MaxTarballBytes  = 256 << 20
	MaxPublicKey     = 16 << 10
)

var (
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// Kind classifies a repository path: "public_key", "names", "versions",
// "package" (packages/NAME) or "tarball" (tarballs/NAME-VERSION.tar).
func Kind(p string) (kind, name, version string, ok bool) {
	switch p {
	case "public_key", "names", "versions":
		return p, "", "", true
	}
	if n, found := strings.CutPrefix(p, "packages/"); found && nameRE.MatchString(n) {
		return "package", n, "", true
	}
	if f, found := strings.CutPrefix(p, "tarballs/"); found && strings.HasSuffix(f, ".tar") {
		base := strings.TrimSuffix(f, ".tar")
		for i := 1; i < len(base); i++ {
			if base[i] == '-' && nameRE.MatchString(base[:i]) && versionRE.MatchString(base[i+1:]) {
				return "tarball", base[:i], base[i+1:], true
			}
		}
	}
	return "", "", "", false
}

// TarballPath is a release's tarball path.
func TarballPath(name, version string) string { return "tarballs/" + name + "-" + version + ".tar" }

// Signed is a registry file's payload and signature.
type Signed struct{ Payload, Signature []byte }

// DecodeSigned reads a gzip-compressed Signed message.
func DecodeSigned(raw []byte) (Signed, error) {
	var s Signed
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return s, errors.New("the registry file is not gzip")
	}
	data, err := io.ReadAll(io.LimitReader(gz, MaxRegistryBytes+1))
	if err != nil || len(data) > MaxRegistryBytes {
		return s, errors.New("the registry file is unreadable or too large")
	}
	err = fields(data, func(n int, v []byte, _ uint64) error {
		switch n {
		case 1:
			s.Payload = v
		case 2:
			s.Signature = v
		}
		return nil
	})
	if err != nil || s.Payload == nil || len(s.Signature) == 0 {
		return s, errors.New("the registry file is not a signed Hex resource")
	}
	return s, nil
}

// Release is one version in a package resource.
type Release struct {
	Version       string
	OuterChecksum string
	Retired       bool
}

// Package is a packages/NAME resource.
type Package struct {
	Name, Repository string
	Releases         []Release
}

// ParsePackage reads a Package payload.
func ParsePackage(payload []byte) (Package, error) {
	var p Package
	err := fields(payload, func(n int, v []byte, _ uint64) error {
		switch n {
		case 1:
			var r Release
			if err := fields(v, func(n int, v []byte, _ uint64) error {
				switch n {
				case 1:
					r.Version = string(v)
				case 4:
					r.Retired = true
				case 5:
					r.OuterChecksum = hex.EncodeToString(v)
				}
				return nil
			}); err != nil {
				return err
			}
			if !versionRE.MatchString(r.Version) || len(r.OuterChecksum) != 64 {
				return errors.New("a release lacks a version or outer checksum")
			}
			p.Releases = append(p.Releases, r)
		case 2:
			p.Name = string(v)
		case 3:
			p.Repository = string(v)
		}
		return nil
	})
	if err == nil && (!nameRE.MatchString(p.Name) || p.Repository == "" || len(p.Releases) > 100000) {
		err = errors.New("the package resource is incomplete")
	}
	return p, err
}

// Versions is the versions resource: each package's versions.
type Versions struct {
	Repository string
	Packages   map[string][]string
}

// ParseVersions reads a Versions payload.
func ParseVersions(payload []byte) (Versions, error) {
	out := Versions{Packages: map[string][]string{}}
	err := fields(payload, func(n int, v []byte, _ uint64) error {
		switch n {
		case 1:
			name, versions := "", []string{}
			if err := fields(v, func(n int, v []byte, _ uint64) error {
				switch n {
				case 1:
					name = string(v)
				case 2:
					versions = append(versions, string(v))
				}
				return nil
			}); err != nil {
				return err
			}
			if !nameRE.MatchString(name) {
				return errors.New("invalid package name")
			}
			out.Packages[name] = versions
		case 2:
			out.Repository = string(v)
		}
		return nil
	})
	if err == nil && out.Repository == "" {
		err = errors.New("the versions resource names no repository")
	}
	return out, err
}

// Names is the names resource: the repository's package names.
type Names struct {
	Repository string
	Packages   []string
}

// ParseNames reads a Names payload.
func ParseNames(payload []byte) (Names, error) {
	var out Names
	err := fields(payload, func(n int, v []byte, _ uint64) error {
		switch n {
		case 1:
			name := ""
			if err := fields(v, func(n int, v []byte, _ uint64) error {
				if n == 1 {
					name = string(v)
				}
				return nil
			}); err != nil {
				return err
			}
			if !nameRE.MatchString(name) {
				return errors.New("invalid package name")
			}
			out.Packages = append(out.Packages, name)
		case 2:
			out.Repository = string(v)
		}
		return nil
	})
	if err == nil && out.Repository == "" {
		err = errors.New("the names resource names no repository")
	}
	return out, err
}

// fields walks a protobuf message, calling fn with each field number and
// its bytes (length-delimited) or varint value.
func fields(data []byte, fn func(n int, v []byte, varint uint64) error) error {
	for pos := 0; pos < len(data); {
		key, k := uvarint(data[pos:])
		if k <= 0 {
			return errors.New("truncated protobuf")
		}
		pos += k
		n, wire := int(key>>3), key&7
		if n < 1 || n > 1<<20 {
			return errors.New("invalid protobuf field")
		}
		switch wire {
		case 0:
			v, k := uvarint(data[pos:])
			if k <= 0 {
				return errors.New("truncated protobuf")
			}
			pos += k
			if err := fn(n, nil, v); err != nil {
				return err
			}
		case 1:
			if pos+8 > len(data) {
				return errors.New("truncated protobuf")
			}
			pos += 8
		case 2:
			size, k := uvarint(data[pos:])
			if k <= 0 || size > uint64(len(data)-pos-k) {
				return errors.New("truncated protobuf")
			}
			pos += k
			if err := fn(n, data[pos:pos+int(size)], 0); err != nil {
				return err
			}
			pos += int(size)
		case 5:
			if pos+4 > len(data) {
				return errors.New("truncated protobuf")
			}
			pos += 4
		default:
			return errors.New("unsupported protobuf wire type")
		}
	}
	return nil
}

func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

var (
	metaName    = regexp.MustCompile(`\{<<"name">>,\s*<<"([^"]{1,128})">>\}`)
	metaVersion = regexp.MustCompile(`\{<<"version">>,\s*<<"([^"]{1,128})">>\}`)
)

// InspectTarball checks a Hex package tarball (`mix hex.build` output):
// an uncompressed tar holding VERSION "3", CHECKSUM, metadata.config and
// contents.tar.gz, whose metadata names the package and version.
func InspectTarball(raw []byte) (name, version string, err error) {
	tr := tar.NewReader(bytes.NewReader(raw))
	seen := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || len(seen) > 8 {
			return "", "", errors.New("not a Hex package tarball")
		}
		switch h.Name {
		case "VERSION", "CHECKSUM", "metadata.config":
			data, err := io.ReadAll(io.LimitReader(tr, 1<<20+1))
			if err != nil || len(data) > 1<<20 {
				return "", "", errors.New("not a Hex package tarball")
			}
			seen[h.Name] = data
		case "contents.tar.gz":
			seen[h.Name] = nil
		default:
			return "", "", errors.New("unexpected member " + h.Name + " in a Hex package tarball")
		}
	}
	_, contents := seen["contents.tar.gz"]
	if strings.TrimSpace(string(seen["VERSION"])) != "3" || len(seen["CHECKSUM"]) == 0 || !contents {
		return "", "", errors.New("not a version 3 Hex package tarball")
	}
	n, v := metaName.FindSubmatch(seen["metadata.config"]), metaVersion.FindSubmatch(seen["metadata.config"])
	if n == nil || v == nil || !nameRE.Match(n[1]) || !versionRE.Match(v[1]) {
		return "", "", errors.New("the tarball's metadata names no valid package and version")
	}
	return string(n[1]), string(v[1]), nil
}
