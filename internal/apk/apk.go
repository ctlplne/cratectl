// SPDX-License-Identifier: BUSL-1.1

// Package apk reads Alpine v2 packages (concatenated gzip members: an
// optional signature, the control member holding .PKGINFO, and the data)
// without unpacking their data or running their scripts, and builds and
// checks APKINDEX.tar.gz repository indexes.
package apk

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const (
	// MaxPackageBytes bounds one uploaded package.
	MaxPackageBytes = 1 << 30
	// MaxControlBytes bounds a decompressed signature or control member.
	MaxControlBytes = 1 << 20
	maxPKGINFO      = 64 << 10
	// MaxIndexBytes bounds a signed or unsigned APKINDEX.tar.gz.
	MaxIndexBytes = 64 << 20
)

// ErrPackage reports a malformed or unsupported package or index.
var ErrPackage = errors.New("invalid Alpine package")

var (
	nameRule    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)
	versionRule = regexp.MustCompile(`^[0-9][A-Za-z0-9._~+-]{0,63}-r[0-9]{1,9}$`)
	archRule    = regexp.MustCompile(`^(noarch|x86_64|x86|aarch64|armhf|armv7|ppc64le|s390x|riscv64|loongarch64)$`)
	valueRule   = regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)
)

// ValidArch reports whether arch is an Alpine architecture (or noarch).
func ValidArch(arch string) bool { return archRule.MatchString(arch) }

// Package is what an index entry needs from one package.
type Package struct {
	Name, Version, Arch, Description, URL, License string
	Origin, Maintainer, Commit                     string
	BuildDate, InstalledSize, Size                 int64
	Depends, Provides, InstallIf, Replaces         []string
	ProviderPriority                               string
	Checksum                                       string // Q1 + base64(SHA-1 of the control member)
}

// FileName is NAME-VERSION.apk.
func (p Package) FileName() string { return p.Name + "-" + p.Version + ".apk" }

// Path is the package's repository path: ARCH/NAME-VERSION.apk.
func (p Package) Path() string { return p.Arch + "/" + p.FileName() }

// ParsePath splits a package path into architecture and file name.
func ParsePath(p string) (arch, file string, ok bool) {
	arch, file, ok = strings.Cut(p, "/")
	return arch, file, ok && ValidArch(arch) && strings.HasSuffix(file, ".apk") && !strings.Contains(file, "/") &&
		nameRule.MatchString(strings.TrimSuffix(file, ".apk"))
}

// countingReader counts bytes read from an underlying reader.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// member decompresses the gzip member starting at offset and returns its
// contents (at most limit bytes) and compressed length.
func member(r io.ReaderAt, offset, size, limit int64) ([]byte, int64, error) {
	counter := &countingReader{r: io.NewSectionReader(r, offset, size-offset)}
	buffered := bufio.NewReader(counter)
	z, err := gzip.NewReader(buffered)
	if err != nil {
		return nil, 0, ErrPackage
	}
	z.Multistream(false)
	data, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, 0, ErrPackage
	}
	return data, counter.n - int64(buffered.Buffered()), nil
}

// firstEntry reads the first tar entry of a member, tolerating the missing
// end-of-archive blocks abuild cuts from signature and control members.
func firstEntries(data []byte, want func(string) bool, limit int64) (string, []byte, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err != nil {
			return "", nil, ErrPackage
		}
		if want(h.Name) {
			if h.Size > limit {
				return "", nil, ErrPackage
			}
			body, err := io.ReadAll(io.LimitReader(tr, limit+1))
			if err != nil || int64(len(body)) > limit {
				return "", nil, ErrPackage
			}
			return h.Name, body, nil
		}
	}
}

func isSignature(name string) bool { return strings.HasPrefix(name, ".SIGN.") }

// Inspect reads a v2 package's signature and control members only.
func Inspect(r io.ReaderAt, size int64) (Package, error) {
	var p Package
	if size < 20 || size > MaxPackageBytes {
		return p, ErrPackage
	}
	first, length, err := member(r, 0, size, MaxControlBytes)
	if err != nil {
		return p, err
	}
	controlOffset, controlLength, control := int64(0), length, first
	tr := tar.NewReader(bytes.NewReader(first))
	if h, err := tr.Next(); err == nil && isSignature(h.Name) {
		controlOffset = length
		if control, controlLength, err = member(r, controlOffset, size, MaxControlBytes); err != nil {
			return p, err
		}
	}
	if controlOffset+controlLength >= size {
		return p, ErrPackage
	}
	_, info, err := firstEntries(control, func(n string) bool { return n == ".PKGINFO" }, maxPKGINFO)
	if err != nil {
		return p, err
	}
	raw := make([]byte, controlLength)
	if _, err := r.ReadAt(raw, controlOffset); err != nil {
		return p, ErrPackage
	}
	sum, err := hex.DecodeString(crypt.SHA1(raw))
	if err != nil {
		return p, ErrPackage
	}
	p.Checksum = "Q1" + base64.StdEncoding.EncodeToString(sum)
	p.Size = size
	if err := p.parseInfo(string(info)); err != nil {
		return p, err
	}
	return p, nil
}

func (p *Package) parseInfo(info string) error {
	for line := range strings.SplitSeq(info, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok || len(value) > 4096 || !valueRule.MatchString(value) {
			return ErrPackage
		}
		var err error
		switch key {
		case "pkgname":
			p.Name = value
		case "pkgver":
			p.Version = value
		case "pkgdesc":
			p.Description = value
		case "url":
			p.URL = value
		case "builddate":
			p.BuildDate, err = strconv.ParseInt(value, 10, 64)
		case "packager":
			p.Maintainer = value
		case "size":
			p.InstalledSize, err = strconv.ParseInt(value, 10, 64)
		case "arch":
			p.Arch = value
		case "origin":
			p.Origin = value
		case "commit":
			p.Commit = value
		case "license":
			p.License = value
		case "depend":
			p.Depends = append(p.Depends, value)
		case "provides":
			p.Provides = append(p.Provides, value)
		case "install_if":
			p.InstallIf = append(p.InstallIf, strings.Fields(value)...)
		case "replaces":
			p.Replaces = append(p.Replaces, value)
		case "provider_priority":
			p.ProviderPriority = value
		}
		if err != nil {
			return ErrPackage
		}
	}
	if !nameRule.MatchString(p.Name) || !versionRule.MatchString(p.Version) || !ValidArch(p.Arch) || p.InstalledSize < 0 {
		return ErrPackage
	}
	return nil
}

// Stanza renders the package's APKINDEX entry, ending with a blank line.
func (p Package) Stanza() string {
	var b strings.Builder
	field := func(key, value string) {
		if value != "" {
			b.WriteString(key + ":" + value + "\n")
		}
	}
	field("C", p.Checksum)
	field("P", p.Name)
	field("V", p.Version)
	field("A", p.Arch)
	field("S", strconv.FormatInt(p.Size, 10))
	field("I", strconv.FormatInt(p.InstalledSize, 10))
	field("T", p.Description)
	field("U", p.URL)
	field("L", p.License)
	field("o", p.Origin)
	if p.Maintainer != "Unknown" {
		field("m", p.Maintainer)
	}
	if p.BuildDate != 0 {
		field("t", strconv.FormatInt(p.BuildDate, 10))
	}
	field("c", p.Commit)
	field("k", p.ProviderPriority)
	field("D", strings.Join(p.Depends, " "))
	field("p", strings.Join(p.Provides, " "))
	field("i", strings.Join(p.InstallIf, " "))
	field("r", strings.Join(p.Replaces, " "))
	b.WriteString("\n")
	return b.String()
}

// UnsignedIndex builds a deterministic APKINDEX.tar.gz from entries.
func UnsignedIndex(stanzas []string) ([]byte, error) {
	body := strings.Join(stanzas, "")
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(z)
	if err = tw.WriteHeader(&tar.Header{Name: "APKINDEX", Mode: 0o644, Size: int64(len(body)), Format: tar.FormatUSTAR}); err != nil {
		return nil, err
	}
	if _, err = io.WriteString(tw, body); err != nil {
		return nil, err
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// SplitSigned separates a signed APKINDEX.tar.gz into the signature
// member and the unsigned index it signs. apk verifies the signature
// against its configured keys; cratectl checks only the structure.
func SplitSigned(data []byte) ([]byte, error) {
	if len(data) > MaxIndexBytes {
		return nil, ErrPackage
	}
	r := bytes.NewReader(data)
	signature, length, err := member(r, 0, int64(len(data)), MaxControlBytes)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(signature))
	h, err := tr.Next()
	if err != nil || !isSignature(h.Name) || h.Size < 1 || h.Size > 4096 {
		return nil, ErrPackage
	}
	if length >= int64(len(data)) {
		return nil, ErrPackage
	}
	return data[length:], nil
}

// MaxIndexText bounds a decompressed APKINDEX.
const MaxIndexText = 256 << 20

// IndexChecksums reads a signed APKINDEX.tar.gz's entries: package file
// name (NAME-VERSION.apk) mapped to its Q1 control checksum. apk verifies
// the index signature itself; a proxy uses the entries to admit packages.
func IndexChecksums(signed []byte) (map[string]string, error) {
	unsigned, err := SplitSigned(signed)
	if err != nil {
		return nil, err
	}
	z, err := gzip.NewReader(bytes.NewReader(unsigned))
	if err != nil {
		return nil, ErrPackage
	}
	tr := tar.NewReader(io.LimitReader(z, MaxIndexText+1<<20))
	var text []byte
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, ErrPackage
		}
		if h.Name == "APKINDEX" {
			if h.Size > MaxIndexText {
				return nil, ErrPackage
			}
			if text, err = io.ReadAll(io.LimitReader(tr, MaxIndexText)); err != nil {
				return nil, ErrPackage
			}
			break
		}
	}
	out := map[string]string{}
	var checksum, name, version string
	flush := func() {
		if checksum != "" && name != "" && version != "" {
			out[name+"-"+version+".apk"] = checksum
		}
		checksum, name, version = "", "", ""
	}
	for line := range strings.SplitSeq(string(text), "\n") {
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "C:"):
			checksum = line[2:]
		case strings.HasPrefix(line, "P:"):
			name = line[2:]
		case strings.HasPrefix(line, "V:"):
			version = line[2:]
		}
	}
	flush()
	return out, nil
}
