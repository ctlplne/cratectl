// SPDX-License-Identifier: BUSL-1.1

// Package rpm reads the headers of RPM packages, without reading or
// executing their payload or scriptlets, and renders the repodata documents
// (repomd.xml, primary, filelists and other) dnf and yum consume.
package rpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	// MaxPackageBytes bounds one uploaded package.
	MaxPackageBytes = 2 << 30
	// MaxHeaderBytes bounds the signature and main headers together.
	MaxHeaderBytes  = 32 << 20
	maxIndexEntries = 1 << 16
	// MaxChangelogs is how many recent changelog entries other.xml keeps.
	MaxChangelogs = 10
)

// ErrPackage reports a malformed or unsupported RPM.
var ErrPackage = errors.New("invalid RPM package")

const (
	tagName            = 1000
	tagVersion         = 1001
	tagRelease         = 1002
	tagEpoch           = 1003
	tagSummary         = 1004
	tagDescription     = 1005
	tagBuildTime       = 1006
	tagBuildHost       = 1007
	tagSize            = 1009
	tagVendor          = 1011
	tagLicense         = 1014
	tagPackager        = 1015
	tagGroup           = 1016
	tagURL             = 1020
	tagArch            = 1022
	tagOldFileNames    = 1027
	tagFileModes       = 1030
	tagFileFlags       = 1037
	tagSourceRPM       = 1044
	tagArchiveSize     = 1046
	tagProvideName     = 1047
	tagRequireFlags    = 1048
	tagRequireName     = 1049
	tagRequireVersion  = 1050
	tagConflictFlags   = 1053
	tagConflictName    = 1054
	tagConflictVersion = 1055
	tagChangelogTime   = 1080
	tagChangelogName   = 1081
	tagChangelogText   = 1082
	tagObsoleteName    = 1090
	tagSourcePackage   = 1106
	tagProvideFlags    = 1112
	tagProvideVersion  = 1113
	tagObsoleteFlags   = 1114
	tagObsoleteVersion = 1115
	tagDirIndexes      = 1116
	tagBaseNames       = 1117
	tagDirNames        = 1118
	tagLongSize        = 5009
	tagRecommendName   = 5046
	tagRecommendVer    = 5047
	tagRecommendFlags  = 5048
	tagSuggestName     = 5049
	tagSuggestVer      = 5050
	tagSuggestFlags    = 5051
	tagSupplementName  = 5052
	tagSupplementVer   = 5053
	tagSupplementFlags = 5054
	tagEnhanceName     = 5055
	tagEnhanceVer      = 5056
	tagEnhanceFlags    = 5057
	sigPayloadSize     = 1007
	sigLongArchiveSize = 271
)

const (
	typeChar = iota + 1
	typeInt8
	typeInt16
	typeInt32
	typeInt64
	typeString
	typeBin
	typeStringArray
	typeI18N
)

type entry struct {
	kind, offset, count uint32
}

type header struct {
	entries map[uint32]entry
	store   []byte
}

func (h header) strings(tag uint32) []string {
	e, ok := h.entries[tag]
	if !ok || (e.kind != typeString && e.kind != typeStringArray && e.kind != typeI18N) {
		return nil
	}
	out := []string{}
	pos := int(e.offset)
	for n := uint32(0); n < e.count && pos < len(h.store); n++ {
		end := pos
		for end < len(h.store) && h.store[end] != 0 {
			end++
		}
		if end >= len(h.store) {
			return nil
		}
		out = append(out, string(h.store[pos:end]))
		pos = end + 1
		if e.kind == typeString {
			break
		}
	}
	return out
}

func (h header) string(tag uint32) string {
	if s := h.strings(tag); len(s) > 0 {
		return s[0]
	}
	return ""
}

func (h header) ints(tag uint32) []int64 {
	e, ok := h.entries[tag]
	if !ok {
		return nil
	}
	width := map[uint32]int{typeChar: 1, typeInt8: 1, typeInt16: 2, typeInt32: 4, typeInt64: 8}[e.kind]
	if width == 0 || int(e.offset)+width*int(e.count) > len(h.store) {
		return nil
	}
	out := make([]int64, e.count)
	for n := range out {
		b := h.store[int(e.offset)+width*n:]
		switch width {
		case 1:
			out[n] = int64(b[0])
		case 2:
			out[n] = int64(binary.BigEndian.Uint16(b))
		case 4:
			out[n] = int64(binary.BigEndian.Uint32(b))
		case 8:
			out[n] = int64(binary.BigEndian.Uint64(b))
		}
	}
	return out
}

func (h header) int(tag uint32) (int64, bool) {
	if v := h.ints(tag); len(v) > 0 {
		return v[0], true
	}
	return 0, false
}

// readHeader reads one header structure at offset and returns it with its
// length in bytes.
func readHeader(r io.ReaderAt, offset, limit int64) (header, int64, error) {
	var intro [16]byte
	if _, err := r.ReadAt(intro[:], offset); err != nil {
		return header{}, 0, ErrPackage
	}
	if intro[0] != 0x8e || intro[1] != 0xad || intro[2] != 0xe8 || intro[3] != 0x01 {
		return header{}, 0, ErrPackage
	}
	count := binary.BigEndian.Uint32(intro[8:])
	size := binary.BigEndian.Uint32(intro[12:])
	length := 16 + 16*int64(count) + int64(size)
	if count == 0 || count > maxIndexEntries || length > limit {
		return header{}, 0, ErrPackage
	}
	raw := make([]byte, length-16)
	if _, err := r.ReadAt(raw, offset+16); err != nil {
		return header{}, 0, ErrPackage
	}
	h := header{entries: make(map[uint32]entry, count), store: raw[16*count:]}
	for n := uint32(0); n < count; n++ {
		b := raw[16*n:]
		tag := binary.BigEndian.Uint32(b)
		e := entry{kind: binary.BigEndian.Uint32(b[4:]), offset: binary.BigEndian.Uint32(b[8:]), count: binary.BigEndian.Uint32(b[12:])}
		if e.offset > size || e.count > size+1 {
			return header{}, 0, ErrPackage
		}
		h.entries[tag] = e
	}
	return h, length, nil
}

// Dependency is one provides/requires/... entry.
type Dependency struct {
	Name, Flags, Epoch, Version, Release string
	Pre                                  bool
}

// File is one packaged path.
type File struct {
	Path string
	Type string // "", "dir" or "ghost"
}

// Changelog is one changelog entry.
type Changelog struct {
	Author string
	Date   int64
	Text   string
}

// Package is what repodata needs from one RPM header.
type Package struct {
	Name, Arch, Epoch, Version, Release      string
	Summary, Description, Packager, URL      string
	License, Vendor, Group, BuildHost        string
	SourceRPM                                string
	BuildTime, InstalledSize, ArchiveSize    int64
	HeaderStart, HeaderEnd                   int64
	Provides, Requires, Conflicts, Obsoletes []Dependency
	Recommends, Suggests                     []Dependency
	Supplements, Enhances                    []Dependency
	Files                                    []File
	Changelogs                               []Changelog
}

var nameRule = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+~^-]{0,255}$`)
var versionRule = regexp.MustCompile(`^[A-Za-z0-9._+~^]{1,128}$`)

// FileName is the canonical file name: NAME-VERSION-RELEASE.ARCH.rpm.
func (p Package) FileName() string {
	return p.Name + "-" + p.Version + "-" + p.Release + "." + p.Arch + ".rpm"
}

// Location is the repository path of the package.
func (p Package) Location() string {
	return "Packages/" + strings.ToLower(p.Name[:1]) + "/" + p.FileName()
}

// NEVRA identifies the package version.
func (p Package) NEVRA() string {
	return p.Name + "-" + p.Epoch + ":" + p.Version + "-" + p.Release + "." + p.Arch
}

// ValidLocation reports whether path is a canonical package location.
func ValidLocation(path string) bool {
	parts := strings.Split(path, "/")
	return len(parts) == 3 && parts[0] == "Packages" && len(parts[1]) == 1 && strings.HasSuffix(parts[2], ".rpm") &&
		nameRule.MatchString(strings.TrimSuffix(parts[2], ".rpm")) && strings.ToLower(parts[2][:1]) == parts[1]
}

// Inspect reads an RPM's lead and headers. It reads at most MaxHeaderBytes
// and never the payload.
func Inspect(r io.ReaderAt, size int64) (Package, error) {
	var p Package
	if size < 96+16 || size > MaxPackageBytes {
		return p, ErrPackage
	}
	var lead [96]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return p, ErrPackage
	}
	if lead[0] != 0xed || lead[1] != 0xab || lead[2] != 0xee || lead[3] != 0xdb || lead[4] < 3 {
		return p, ErrPackage
	}
	sig, sigLength, err := readHeader(r, 96, min(size-96, MaxHeaderBytes))
	if err != nil {
		return p, err
	}
	start := 96 + sigLength
	if pad := start % 8; pad != 0 {
		start += 8 - pad
	}
	h, length, err := readHeader(r, start, min(size-start, MaxHeaderBytes-sigLength))
	if err != nil {
		return p, err
	}
	if _, source := h.entries[tagSourcePackage]; source {
		return p, fmt.Errorf("%w: source packages are not served", ErrPackage)
	}
	p.HeaderStart, p.HeaderEnd = start, start+length
	p.Name, p.Version, p.Release, p.Arch = h.string(tagName), h.string(tagVersion), h.string(tagRelease), h.string(tagArch)
	if !nameRule.MatchString(p.Name) || !versionRule.MatchString(p.Version) || !versionRule.MatchString(p.Release) || !nameRule.MatchString(p.Arch) {
		return p, fmt.Errorf("%w: name, version, release or architecture", ErrPackage)
	}
	p.Epoch = "0"
	if e, ok := h.int(tagEpoch); ok {
		p.Epoch = fmt.Sprint(e)
	}
	p.Summary, p.Description = h.string(tagSummary), h.string(tagDescription)
	p.Packager, p.URL, p.License, p.Vendor = h.string(tagPackager), h.string(tagURL), h.string(tagLicense), h.string(tagVendor)
	p.Group, p.BuildHost, p.SourceRPM = h.string(tagGroup), h.string(tagBuildHost), h.string(tagSourceRPM)
	p.BuildTime, _ = h.int(tagBuildTime)
	if v, ok := h.int(tagLongSize); ok {
		p.InstalledSize = v
	} else {
		p.InstalledSize, _ = h.int(tagSize)
	}
	if v, ok := sig.int(sigLongArchiveSize); ok {
		p.ArchiveSize = v
	} else if v, ok := sig.int(sigPayloadSize); ok {
		p.ArchiveSize = v
	} else {
		p.ArchiveSize, _ = h.int(tagArchiveSize)
	}
	p.Provides = dependencies(h, tagProvideName, tagProvideFlags, tagProvideVersion, false)
	p.Requires = dependencies(h, tagRequireName, tagRequireFlags, tagRequireVersion, true)
	p.Conflicts = dependencies(h, tagConflictName, tagConflictFlags, tagConflictVersion, false)
	p.Obsoletes = dependencies(h, tagObsoleteName, tagObsoleteFlags, tagObsoleteVersion, false)
	p.Recommends = dependencies(h, tagRecommendName, tagRecommendFlags, tagRecommendVer, false)
	p.Suggests = dependencies(h, tagSuggestName, tagSuggestFlags, tagSuggestVer, false)
	p.Supplements = dependencies(h, tagSupplementName, tagSupplementFlags, tagSupplementVer, false)
	p.Enhances = dependencies(h, tagEnhanceName, tagEnhanceFlags, tagEnhanceVer, false)
	p.Files = files(h)
	p.Changelogs = changelogs(h)
	return p, nil
}

const (
	senseLess    = 1 << 1
	senseGreater = 1 << 2
	senseEqual   = 1 << 3
	sensePrereq  = 1 << 6
	senseScripts = 1<<9 | 1<<10
	senseRPMLib  = 1 << 24
)

func dependencies(h header, nameTag, flagTag, versionTag uint32, requires bool) []Dependency {
	names, versions, flags := h.strings(nameTag), h.strings(versionTag), h.ints(flagTag)
	out := []Dependency{}
	seen := map[Dependency]bool{}
	for n, name := range names {
		var flag int64
		if n < len(flags) {
			flag = flags[n]
		}
		if requires && (strings.HasPrefix(name, "rpmlib(") || flag&senseRPMLib != 0) {
			continue
		}
		d := Dependency{Name: name}
		if n < len(versions) && versions[n] != "" {
			d.Flags = map[int64]string{senseEqual: "EQ", senseLess: "LT", senseGreater: "GT", senseLess | senseEqual: "LE", senseGreater | senseEqual: "GE"}[flag&(senseLess|senseGreater|senseEqual)]
			d.Epoch, d.Version, d.Release = splitEVR(versions[n])
		}
		if requires && flag&(sensePrereq|senseScripts) != 0 {
			d.Pre = true
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func splitEVR(s string) (epoch, version, release string) {
	epoch = "0"
	if i := strings.IndexByte(s, ':'); i >= 0 {
		epoch, s = s[:i], s[i+1:]
	}
	version = s
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		version, release = s[:i], s[i+1:]
	}
	return epoch, version, release
}

func files(h header) []File {
	var paths []string
	bases, dirs, indexes := h.strings(tagBaseNames), h.strings(tagDirNames), h.ints(tagDirIndexes)
	if len(bases) > 0 && len(indexes) == len(bases) {
		for n, base := range bases {
			if indexes[n] < 0 || int(indexes[n]) >= len(dirs) {
				return nil
			}
			paths = append(paths, dirs[indexes[n]]+base)
		}
	} else {
		paths = h.strings(tagOldFileNames)
	}
	modes, flags := h.ints(tagFileModes), h.ints(tagFileFlags)
	out := make([]File, 0, len(paths))
	for n, path := range paths {
		f := File{Path: path}
		if n < len(flags) && flags[n]&(1<<6) != 0 {
			f.Type = "ghost"
		} else if n < len(modes) && modes[n]&0o170000 == 0o040000 {
			f.Type = "dir"
		}
		out = append(out, f)
	}
	return out
}

func changelogs(h header) []Changelog {
	times, names, texts := h.ints(tagChangelogTime), h.strings(tagChangelogName), h.strings(tagChangelogText)
	n := min(len(times), len(names), len(texts))
	out := []Changelog{}
	// Headers list changelogs newest first; other.xml lists the most
	// recent MaxChangelogs oldest first.
	for i := min(n, MaxChangelogs) - 1; i >= 0; i-- {
		out = append(out, Changelog{Author: names[i], Date: times[i], Text: texts[i]})
	}
	return out
}
