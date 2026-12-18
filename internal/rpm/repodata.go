// SPDX-License-Identifier: BUSL-1.1
package rpm

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Fragments are one package's entries in primary, filelists and other.xml,
// rendered once at publication.
type Fragments struct {
	Primary   string `json:"primary"`
	Filelists string `json:"filelists"`
	Other     string `json:"other"`
}

var fileTime = regexp.MustCompile(`(?m)^  <time file="([0-9]{1,12})" build="[0-9]{1,20}"/>$`)

// FileTime is the publication time a package's primary fragment records,
// from which a repository's revision is derived.
func (f Fragments) FileTime() (int64, bool) {
	m := fileTime.FindAllStringSubmatch(f.Primary, 2)
	if len(m) != 1 {
		return 0, false
	}
	t, err := strconv.ParseInt(m[0][1], 10, 64)
	return t, err == nil && t > 0
}

func clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0xFFFE || r == 0xFFFF {
			return -1
		}
		return r
	}, s)
}

var textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#13;")
var attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "\n", "&#10;", "\r", "&#13;", "\t", "&#9;")

func text(s string) string { return textEscaper.Replace(clean(s)) }
func attr(s string) string { return attrEscaper.Replace(clean(s)) }

func (p Package) versionElement() string {
	return `<version epoch="` + attr(p.Epoch) + `" ver="` + attr(p.Version) + `" rel="` + attr(p.Release) + `"/>`
}

func primaryFile(path string) bool {
	return strings.Contains(path, "bin/") || strings.HasPrefix(path, "/etc/") || path == "/usr/lib/sendmail"
}

func fileElement(indent string, f File) string {
	kind := ""
	if f.Type != "" {
		kind = ` type="` + f.Type + `"`
	}
	return indent + "<file" + kind + ">" + text(f.Path) + "</file>\n"
}

func dependencyBlock(b *strings.Builder, name string, deps []Dependency) {
	if len(deps) == 0 {
		return
	}
	b.WriteString("    <rpm:" + name + ">\n")
	for _, d := range deps {
		b.WriteString(`      <rpm:entry name="` + attr(d.Name) + `"`)
		if d.Flags != "" {
			b.WriteString(` flags="` + d.Flags + `" epoch="` + attr(d.Epoch) + `" ver="` + attr(d.Version) + `"`)
			if d.Release != "" {
				b.WriteString(` rel="` + attr(d.Release) + `"`)
			}
		}
		if d.Pre {
			b.WriteString(` pre="1"`)
		}
		b.WriteString("/>\n")
	}
	b.WriteString("    </rpm:" + name + ">\n")
}

// Render renders the package's repodata fragments. checksum is the SHA-256
// of the package file, size its length and fileTime when it was published.
func (p Package) Render(checksum string, size, fileTime int64) Fragments {
	var b strings.Builder
	b.WriteString("<package type=\"rpm\">\n")
	b.WriteString("  <name>" + text(p.Name) + "</name>\n  <arch>" + text(p.Arch) + "</arch>\n  " + p.versionElement() + "\n")
	b.WriteString(`  <checksum type="sha256" pkgid="YES">` + checksum + "</checksum>\n")
	b.WriteString("  <summary>" + text(p.Summary) + "</summary>\n  <description>" + text(p.Description) + "</description>\n")
	b.WriteString("  <packager>" + text(p.Packager) + "</packager>\n  <url>" + text(p.URL) + "</url>\n")
	b.WriteString(`  <time file="` + strconv.FormatInt(fileTime, 10) + `" build="` + strconv.FormatInt(p.BuildTime, 10) + "\"/>\n")
	b.WriteString(`  <size package="` + strconv.FormatInt(size, 10) + `" installed="` + strconv.FormatInt(p.InstalledSize, 10) + `" archive="` + strconv.FormatInt(p.ArchiveSize, 10) + "\"/>\n")
	b.WriteString(`  <location href="` + attr(p.Location()) + "\"/>\n  <format>\n")
	b.WriteString("    <rpm:license>" + text(p.License) + "</rpm:license>\n    <rpm:vendor>" + text(p.Vendor) + "</rpm:vendor>\n")
	b.WriteString("    <rpm:group>" + text(p.Group) + "</rpm:group>\n    <rpm:buildhost>" + text(p.BuildHost) + "</rpm:buildhost>\n")
	b.WriteString("    <rpm:sourcerpm>" + text(p.SourceRPM) + "</rpm:sourcerpm>\n")
	b.WriteString(`    <rpm:header-range start="` + strconv.FormatInt(p.HeaderStart, 10) + `" end="` + strconv.FormatInt(p.HeaderEnd, 10) + "\"/>\n")
	dependencyBlock(&b, "provides", p.Provides)
	dependencyBlock(&b, "requires", p.Requires)
	dependencyBlock(&b, "conflicts", p.Conflicts)
	dependencyBlock(&b, "obsoletes", p.Obsoletes)
	dependencyBlock(&b, "suggests", p.Suggests)
	dependencyBlock(&b, "enhances", p.Enhances)
	dependencyBlock(&b, "recommends", p.Recommends)
	dependencyBlock(&b, "supplements", p.Supplements)
	for _, f := range p.Files {
		if primaryFile(f.Path) {
			b.WriteString(fileElement("    ", f))
		}
	}
	b.WriteString("  </format>\n</package>\n")
	var out Fragments
	out.Primary = b.String()
	opening := `<package pkgid="` + checksum + `" name="` + attr(p.Name) + `" arch="` + attr(p.Arch) + "\">\n  " + p.versionElement() + "\n"
	b.Reset()
	b.WriteString(opening)
	for _, f := range p.Files {
		b.WriteString(fileElement("  ", f))
	}
	b.WriteString("</package>\n")
	out.Filelists = b.String()
	b.Reset()
	b.WriteString(opening)
	for _, c := range p.Changelogs {
		b.WriteString(`  <changelog author="` + attr(c.Author) + `" date="` + strconv.FormatInt(c.Date, 10) + `">` + text(c.Text) + "</changelog>\n")
	}
	b.WriteString("</package>\n")
	out.Other = b.String()
	return out
}

// Documents assembles primary, filelists and other.xml from fragments.
func Documents(fragments []Fragments) (primary, filelists, other []byte) {
	count := strconv.Itoa(len(fragments))
	var p, f, o bytes.Buffer
	p.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="` + count + "\">\n")
	f.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="` + count + "\">\n")
	o.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<otherdata xmlns="http://linux.duke.edu/metadata/other" packages="` + count + "\">\n")
	for _, fr := range fragments {
		p.WriteString(fr.Primary)
		f.WriteString(fr.Filelists)
		o.WriteString(fr.Other)
	}
	p.WriteString("</metadata>")
	f.WriteString("</filelists>")
	o.WriteString("</otherdata>")
	return p.Bytes(), f.Bytes(), o.Bytes()
}

// Gzip compresses deterministically: no name or modification time.
func Gzip(b []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(b); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Data is one repomd.xml entry.
type Data struct {
	Type, Checksum, OpenChecksum string
	Size, OpenSize               int64
}

// Href is where repomd.xml points for a data entry: content-addressed, so a
// cached repomd.xml never names changed bytes.
func (d Data) Href() string { return "repodata/" + d.Checksum + "-" + d.Type + ".xml.gz" }

// Repomd renders repomd.xml.
func Repomd(revision int64, data []Data) []byte {
	var b strings.Builder
	rev := strconv.FormatInt(revision, 10)
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">` + "\n")
	b.WriteString("  <revision>" + rev + "</revision>\n")
	for _, d := range data {
		b.WriteString(`  <data type="` + d.Type + "\">\n")
		b.WriteString(`    <checksum type="sha256">` + d.Checksum + "</checksum>\n")
		b.WriteString(`    <open-checksum type="sha256">` + d.OpenChecksum + "</open-checksum>\n")
		b.WriteString(`    <location href="` + d.Href() + "\"/>\n")
		b.WriteString("    <timestamp>" + rev + "</timestamp>\n")
		b.WriteString("    <size>" + strconv.FormatInt(d.Size, 10) + "</size>\n")
		b.WriteString("    <open-size>" + strconv.FormatInt(d.OpenSize, 10) + "</open-size>\n")
		b.WriteString("  </data>\n")
	}
	b.WriteString("</repomd>\n")
	return []byte(b.String())
}

// MaxRepomdBytes bounds an upstream repomd.xml.
const MaxRepomdBytes = 1 << 20

// RepomdData is one data entry an upstream repomd.xml names.
type RepomdData struct {
	Type, Href, ChecksumType, Checksum string
}

// ParseRepomd reads an upstream repomd.xml's data entries.
func ParseRepomd(raw []byte) ([]RepomdData, error) {
	if len(raw) > MaxRepomdBytes {
		return nil, ErrPackage
	}
	var doc struct {
		XMLName xml.Name `xml:"repomd"`
		Data    []struct {
			Type     string `xml:"type,attr"`
			Checksum struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"checksum"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.Strict = true
	if err := decoder.Decode(&doc); err != nil || len(doc.Data) == 0 || len(doc.Data) > 256 {
		return nil, ErrPackage
	}
	out := make([]RepomdData, 0, len(doc.Data))
	for _, d := range doc.Data {
		out = append(out, RepomdData{Type: d.Type, Href: d.Location.Href, ChecksumType: d.Checksum.Type, Checksum: strings.TrimSpace(d.Checksum.Value)})
	}
	return out, nil
}
