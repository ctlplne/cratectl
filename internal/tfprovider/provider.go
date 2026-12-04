// SPDX-License-Identifier: BUSL-1.1

// Package tfprovider reads Terraform/OpenTofu provider release bundles:
// registry addresses, the publisher's SHA256SUMS, signature, key and protocol
// manifest, and bounded inert inspection of platform zips. It never runs a
// provider; signatures are checked by the caller through internal/crypto.
package tfprovider

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/tfmodule"
)

const (
	MaxBundleBytes   int64 = 1 << 30
	MaxZipBytes      int64 = 512 << 20
	maxExpandedBytes int64 = 1 << 30
	maxSmallFile     int64 = 64 << 10
	maxMembers             = 64
	maxZipEntries          = 64
	maxProtocols           = 8
	// Directory holds every published provider file, keyed by the lowercase
	// address: providers/NAMESPACE/TYPE/VERSION/FILE.
	Directory = "providers/"
	// KeyFile is the publisher's ASCII-armored public key in a bundle.
	KeyFile = "signing-key.asc"
)

var ErrBundle = errors.New("invalid or unsupported Terraform provider bundle")

var namespacePattern = regexp.MustCompile(`^[0-9a-z](?:[0-9a-z-]{0,62}[0-9a-z])?$`)
var typePattern = regexp.MustCompile(`^[0-9a-z](?:[0-9a-z-]{0,62}[0-9a-z])?$`)
var platformPattern = regexp.MustCompile(`^[0-9a-z]{1,32}$`)
var protocolPattern = regexp.MustCompile(`^[1-9][0-9]?\.[0-9]{1,2}$`)
var sumsLine = regexp.MustCompile(`^([0-9a-f]{64})  ([^\s/]+)$`)

// Address is a provider source address within one repository. Clients
// normalize namespaces and types to lowercase, and so does Address.
type Address struct {
	Namespace, Type string
}

func ParseAddress(namespace, kind string) (Address, bool) {
	namespace, kind = strings.ToLower(namespace), strings.ToLower(kind)
	if !namespacePattern.MatchString(namespace) || !typePattern.MatchString(kind) || strings.HasPrefix(kind, "terraform-") {
		return Address{}, false
	}
	return Address{Namespace: namespace, Type: kind}, true
}

func (a Address) Key() string { return a.Namespace + "/" + a.Type }

func ValidVersion(version string) bool { return tfmodule.ValidVersion(version) }

// ValidProtocol accepts a plugin protocol version such as 5.0 or 6.0.
func ValidProtocol(p string) bool { return protocolPattern.MatchString(p) }

// MaxProtocols bounds the protocol versions one release declares.
const MaxProtocols = maxProtocols

func ValidPlatform(os, arch string) bool {
	return platformPattern.MatchString(os) && platformPattern.MatchString(arch)
}

// Release names follow the HashiCorp release layout.
func base(a Address, version string) string { return "terraform-provider-" + a.Type + "_" + version }
func ZipName(a Address, version, os, arch string) string {
	return base(a, version) + "_" + os + "_" + arch + ".zip"
}
func SumsName(a Address, version string) string      { return base(a, version) + "_SHA256SUMS" }
func SignatureName(a Address, version string) string { return SumsName(a, version) + ".sig" }
func ManifestName(a Address, version string) string  { return base(a, version) + "_manifest.json" }
func FilePath(a Address, version, file string) string {
	return Directory + a.Key() + "/" + version + "/" + file
}

// ParseFilePath splits providers/NAMESPACE/TYPE/VERSION/FILE.
func ParseFilePath(p string) (Address, string, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 5 || parts[0]+"/" != Directory {
		return Address{}, "", "", false
	}
	a, ok := ParseAddress(parts[1], parts[2])
	if !ok || a.Namespace != parts[1] || a.Type != parts[2] || !ValidVersion(parts[3]) || !validFileName(parts[4]) {
		return Address{}, "", "", false
	}
	return a, parts[3], parts[4], true
}

func validFileName(name string) bool {
	return len(name) > 0 && len(name) <= 255 && !strings.ContainsAny(name, "/\\\x00") && name != "." && name != ".."
}

// Roles of the files of one provider version.
const (
	RoleZip       = "zip"
	RoleSums      = "shasums"
	RoleSignature = "signature"
	RoleKey       = "key"
	RoleManifest  = "manifest"
)

// Role classifies a bundle member; platform zips also return os and arch.
func Role(a Address, version, name string) (string, string, string, bool) {
	switch name {
	case SumsName(a, version):
		return RoleSums, "", "", true
	case SignatureName(a, version):
		return RoleSignature, "", "", true
	case ManifestName(a, version):
		return RoleManifest, "", "", true
	case KeyFile:
		return RoleKey, "", "", true
	}
	platform, ok := strings.CutPrefix(name, base(a, version)+"_")
	if !ok {
		return "", "", "", false
	}
	platform, ok = strings.CutSuffix(platform, ".zip")
	os, arch, split := strings.Cut(platform, "_")
	if !ok || !split || !ValidPlatform(os, arch) {
		return "", "", "", false
	}
	return RoleZip, os, arch, true
}

// Member is one staged bundle file.
type Member struct {
	Name, Role, OS, Arch, Digest string
	Size                         int64
}

// Bundle is a provider version whose files are staged and consistent with
// the publisher's SHA256SUMS. Sums, Signature and Key hold the small files.
type Bundle struct {
	Members              []Member
	Protocols            []string
	Sums, Signature, Key []byte
	SumsDigests          map[string]string
}

// Stage writes one member's exact bytes and returns their SHA-256 digest.
type Stage func(name string, r io.Reader, size int64) (string, error)

// ReadBundle streams an uncompressed tar of one provider version, staging
// each member through stage. It refuses unknown, duplicate, linked or
// oversized members and checks every platform zip, and the manifest when it
// is listed, against SHA256SUMS. The caller verifies the signature and
// inspects each staged zip with InspectZip.
func ReadBundle(ctx context.Context, r io.Reader, a Address, version string, stage Stage) (Bundle, error) {
	var b Bundle
	reader := tar.NewReader(io.LimitReader(r, MaxBundleBytes+1))
	seen := map[string]bool{}
	var manifest []byte
	for {
		if err := ctx.Err(); err != nil {
			return Bundle{}, err
		}
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Bundle{}, ErrBundle
		}
		if len(seen) == maxMembers || h.Typeflag != tar.TypeReg || h.Size < 1 || !validFileName(h.Name) || seen[h.Name] {
			return Bundle{}, ErrBundle
		}
		seen[h.Name] = true
		role, os, arch, ok := Role(a, version, h.Name)
		if !ok || role == RoleZip && h.Size > MaxZipBytes || role != RoleZip && h.Size > maxSmallFile {
			return Bundle{}, ErrBundle
		}
		var body io.Reader = reader
		var small bytes.Buffer
		if role != RoleZip {
			if _, err := io.CopyN(&small, reader, h.Size); err != nil {
				return Bundle{}, ErrBundle
			}
			body = bytes.NewReader(small.Bytes())
		}
		digest, err := stage(h.Name, body, h.Size)
		if err != nil {
			return Bundle{}, err
		}
		switch role {
		case RoleSums:
			b.Sums = small.Bytes()
		case RoleSignature:
			b.Signature = small.Bytes()
		case RoleKey:
			b.Key = small.Bytes()
		case RoleManifest:
			manifest = small.Bytes()
		}
		b.Members = append(b.Members, Member{Name: h.Name, Role: role, OS: os, Arch: arch, Digest: digest, Size: h.Size})
	}
	if b.Sums == nil || b.Signature == nil || b.Key == nil || manifest == nil {
		return Bundle{}, ErrBundle
	}
	sums, err := ParseSums(b.Sums)
	if err != nil {
		return Bundle{}, err
	}
	b.SumsDigests = sums
	zips := 0
	for _, m := range b.Members {
		listed, ok := sums[m.Name]
		switch {
		case m.Role == RoleZip && (!ok || listed != m.Digest):
			return Bundle{}, ErrBundle
		case m.Role == RoleManifest && ok && listed != m.Digest:
			return Bundle{}, ErrBundle
		}
		if m.Role == RoleZip {
			zips++
		}
	}
	for name := range sums {
		role, _, _, ok := Role(a, version, name)
		if !ok || (role != RoleZip && role != RoleManifest) || role == RoleZip && !seen[name] {
			return Bundle{}, ErrBundle
		}
	}
	if zips == 0 {
		return Bundle{}, ErrBundle
	}
	if b.Protocols, err = ParseManifest(manifest); err != nil {
		return Bundle{}, err
	}
	slices.SortFunc(b.Members, func(x, y Member) int { return strings.Compare(x.Name, y.Name) })
	return b, nil
}

// ParseSums reads a SHA256SUMS file: one "DIGEST  NAME" line per file.
func ParseSums(data []byte) (map[string]string, error) {
	sums := map[string]string{}
	text, ok := strings.CutSuffix(string(data), "\n")
	if !ok || text == "" {
		return nil, ErrBundle
	}
	for _, line := range strings.Split(text, "\n") {
		m := sumsLine.FindStringSubmatch(line)
		if m == nil || sums[m[2]] != "" || len(sums) == maxMembers {
			return nil, ErrBundle
		}
		sums[m[2]] = m[1]
	}
	return sums, nil
}

// ParseManifest reads the release manifest's plugin protocol versions.
func ParseManifest(data []byte) ([]string, error) {
	var m struct {
		Version  int `json:"version"`
		Metadata struct {
			ProtocolVersions []string `json:"protocol_versions"`
		} `json:"metadata"`
	}
	if json.Unmarshal(data, &m) != nil || m.Version != 1 || len(m.Metadata.ProtocolVersions) == 0 || len(m.Metadata.ProtocolVersions) > maxProtocols {
		return nil, ErrBundle
	}
	for _, p := range m.Metadata.ProtocolVersions {
		if !protocolPattern.MatchString(p) {
			return nil, ErrBundle
		}
	}
	return slices.Clone(m.Metadata.ProtocolVersions), nil
}

// InspectZip checks a platform zip without extracting it: a bounded set of
// regular files with contained, distinct names, including the provider
// executable terraform-provider-TYPE (optionally suffixed _vVERSION and .exe).
func InspectZip(r io.ReaderAt, size int64, a Address) (string, error) {
	archive, err := zip.NewReader(r, size)
	if err != nil || len(archive.File) == 0 || len(archive.File) > maxZipEntries {
		return "", ErrBundle
	}
	var expanded uint64
	names := map[string]bool{}
	executable := ""
	for _, f := range archive.File {
		name := f.Name
		mode := f.Mode()
		if !validMember(name) || names[strings.ToLower(name)] || mode&^0o777 != 0 && !mode.IsDir() || mode.IsDir() != strings.HasSuffix(name, "/") {
			return "", ErrBundle
		}
		names[strings.ToLower(name)] = true
		expanded += f.UncompressedSize64
		if expanded > uint64(maxExpandedBytes) {
			return "", ErrBundle
		}
		if mode.IsDir() || strings.Contains(name, "/") {
			continue
		}
		stem := strings.TrimSuffix(name, ".exe")
		prefix := "terraform-provider-" + a.Type
		if stem == prefix || strings.HasPrefix(stem, prefix+"_v") {
			if executable != "" {
				return "", ErrBundle
			}
			executable = name
		}
	}
	if executable == "" {
		return "", ErrBundle
	}
	return executable, nil
}

func validMember(name string) bool {
	trimmed := strings.TrimSuffix(name, "/")
	return trimmed != "" && len(name) <= 512 && path.Clean(trimmed) == trimmed && !path.IsAbs(trimmed) &&
		trimmed != ".." && !strings.HasPrefix(trimmed, "../") && !strings.ContainsAny(name, "\\\x00")
}
