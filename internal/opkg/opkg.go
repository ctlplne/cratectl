// SPDX-License-Identifier: BUSL-1.1

// Package opkg reads opkg packages (.ipk: OpenWrt's gzip tar, or the
// classic ar archive, of debian-binary, control.tar.gz and data.tar.gz)
// without unpacking their data or running their scripts, and renders and
// reads Packages feed indexes.
package opkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MaxPackageBytes bounds one uploaded package.
	MaxPackageBytes = 1 << 30
	maxControlTar   = 4 << 20
	maxControl      = 64 << 10
	// MaxIndexBytes bounds a feed's Packages text.
	MaxIndexBytes = 256 << 20
	// MaxSignatureBytes bounds a usign Packages.sig.
	MaxSignatureBytes = 1024
)

// ErrPackage reports a malformed or unsupported package, index or signature.
var ErrPackage = errors.New("invalid opkg package")

var (
	nameRule    = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{0,127}$`)
	versionRule = regexp.MustCompile(`^[A-Za-z0-9.+~:_-]{1,128}$`)
	archRule    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	fieldRule   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
)

// Package is what a feed index needs from one package.
type Package struct {
	Name, Version, Arch string
	// Control is the control stanza without index-owned fields, ending in
	// one newline.
	Control string
}

// FileName is NAME_VERSION_ARCH.ipk, without the version's epoch.
func (p Package) FileName() string {
	version := p.Version
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	return p.Name + "_" + version + "_" + p.Arch + ".ipk"
}

// ValidFileName reports whether name is a plain .ipk file name.
func ValidFileName(name string) bool {
	return strings.HasSuffix(name, ".ipk") && len(name) <= 300 && !strings.ContainsAny(name, "/\\:") &&
		regexp.MustCompile(`^[a-z0-9][A-Za-z0-9.+~_-]*\.ipk$`).MatchString(name)
}

// Inspect reads a package's control file.
func Inspect(r io.ReaderAt, size int64) (Package, error) {
	var p Package
	if size < 64 || size > MaxPackageBytes {
		return p, ErrPackage
	}
	controlTar, err := controlMember(r, size)
	if err != nil {
		return p, err
	}
	z, err := gzip.NewReader(bytes.NewReader(controlTar))
	if err != nil {
		return p, ErrPackage
	}
	tr := tar.NewReader(io.LimitReader(z, maxControlTar))
	for {
		h, err := tr.Next()
		if err != nil {
			return p, ErrPackage
		}
		if strings.TrimPrefix(h.Name, "./") != "control" {
			continue
		}
		if h.Size > maxControl {
			return p, ErrPackage
		}
		raw, err := io.ReadAll(io.LimitReader(tr, maxControl+1))
		if err != nil || len(raw) > maxControl {
			return p, ErrPackage
		}
		return parseControl(string(raw))
	}
}

// controlMember returns control.tar.gz from either container form.
func controlMember(r io.ReaderAt, size int64) ([]byte, error) {
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, ErrPackage
	}
	if string(magic[:]) == "!<arch>\n" {
		offset := int64(8)
		for offset+60 <= size {
			var header [60]byte
			if _, err := r.ReadAt(header[:], offset); err != nil {
				return nil, ErrPackage
			}
			name := strings.TrimRight(strings.TrimSpace(string(header[:16])), "/")
			length, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
			if err != nil || length < 0 || offset+60+length > size {
				return nil, ErrPackage
			}
			if name == "control.tar.gz" {
				if length > maxControlTar {
					return nil, ErrPackage
				}
				out := make([]byte, length)
				if _, err := r.ReadAt(out, offset+60); err != nil {
					return nil, ErrPackage
				}
				return out, nil
			}
			offset += 60 + length + length%2
		}
		return nil, ErrPackage
	}
	z, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, ErrPackage
	}
	tr := tar.NewReader(z)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, ErrPackage
		}
		if strings.TrimPrefix(h.Name, "./") == "control.tar.gz" {
			if h.Size > maxControlTar {
				return nil, ErrPackage
			}
			out, err := io.ReadAll(io.LimitReader(tr, maxControlTar+1))
			if err != nil || int64(len(out)) > maxControlTar {
				return nil, ErrPackage
			}
			return out, nil
		}
	}
}

// indexFields are written by the feed, never taken from a package.
var indexFields = map[string]bool{"filename": true, "size": true, "sha256sum": true, "md5sum": true, "status": true, "installed-time": true}

func parseControl(raw string) (Package, error) {
	var p Package
	if strings.ContainsAny(raw, "\x00\r") {
		return p, ErrPackage
	}
	var b strings.Builder
	keep := false
	for line := range strings.SplitSeq(strings.TrimRight(raw, "\n"), "\n") {
		if line == "" {
			return p, ErrPackage
		}
		if line[0] == ' ' || line[0] == '\t' {
			if keep {
				b.WriteString(line + "\n")
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || !fieldRule.MatchString(key) {
			return p, ErrPackage
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(key) {
		case "package":
			p.Name = value
		case "version":
			p.Version = value
		case "architecture":
			p.Arch = value
		}
		keep = !indexFields[strings.ToLower(key)]
		if keep {
			b.WriteString(line + "\n")
		}
	}
	if !nameRule.MatchString(p.Name) || !versionRule.MatchString(p.Version) || !archRule.MatchString(p.Arch) {
		return p, ErrPackage
	}
	p.Control = b.String()
	return p, nil
}

// Entry renders a feed index entry for a stored package.
func (p Package) Entry(size int64, sha256 string) string {
	return p.Control + "Filename: " + p.FileName() + "\nSize: " + strconv.FormatInt(size, 10) + "\nSHA256sum: " + sha256 + "\n\n"
}

// Gzip compresses deterministically.
func Gzip(b []byte) ([]byte, error) {
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err = z.Write(b); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ValidSignature checks a usign signature file's structure: an untrusted
// comment and a base64 Ed25519 signature record. opkg verifies it.
func ValidSignature(raw []byte) bool {
	text := string(raw)
	if len(raw) == 0 || len(raw) > MaxSignatureBytes {
		return false
	}
	comment, rest, ok := strings.Cut(text, "\n")
	if !ok || !strings.HasPrefix(comment, "untrusted comment: ") {
		return false
	}
	signature := strings.TrimRight(rest, "\n")
	return regexp.MustCompile(`^[A-Za-z0-9+/]{98}==$|^[A-Za-z0-9+/]{99}=$|^[A-Za-z0-9+/]{100}$`).MatchString(signature)
}

// IndexDigests reads an upstream Packages text's entries: file name mapped
// to its SHA256sum.
func IndexDigests(text []byte) (map[string]string, error) {
	if len(text) > MaxIndexBytes {
		return nil, ErrPackage
	}
	out := map[string]string{}
	var file, sum string
	flush := func() {
		if file != "" && sum != "" {
			out[file] = sum
		}
		file, sum = "", ""
	}
	for line := range strings.SplitSeq(string(text), "\n") {
		if line == "" {
			flush()
			continue
		}
		if key, value, ok := strings.Cut(line, ": "); ok {
			switch key {
			case "Filename":
				file = value
			case "SHA256sum":
				sum = value
			}
		}
	}
	flush()
	return out, nil
}
