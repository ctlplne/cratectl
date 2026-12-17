// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/ulikunitz/xz"
)

// Shapes of an upstream repository location, from its p2.index.
const (
	ShapeJar       = "jar"       // simple, with artifacts.jar and content.jar
	ShapeXZ        = "xz"        // simple, with artifacts.xml.xz and content.xml.xz
	ShapeComposite = "composite" // composite, with compositeArtifacts.jar and compositeContent.jar
)

// MaxLocationDepth bounds how deep composite children may nest.
const MaxLocationDepth = 6

// Bounds on a proxied p2.index and composite index.
const (
	MaxIndexFileBytes = 4096
	MaxCompositeBytes = 1 << 20
)

// ProxyLimit bounds a proxied file of a kind.
func ProxyLimit(kind string) int64 {
	switch kind {
	case "index":
		return MaxIndexFileBytes
	case "composite-artifacts", "composite-content":
		return MaxCompositeBytes
	case "artifacts", "content", "artifacts-xz", "content-xz":
		return MaxIndexBytes
	}
	return MaxArtifactBytes
}

var segmentRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$`)

// ProxyKind classifies a proxy path: a location (a composite child, "" for
// the repository root) and, within it, a kind as Kind returns, or
// "artifacts-xz", "content-xz", "composite-artifacts" or "composite-content".
func ProxyKind(p string) (location, kind, id, version string, ok bool) {
	dir, file := "", p
	if i := strings.LastIndexByte(p, '/'); i == 0 {
		return "", "", "", "", false
	} else if i > 0 {
		dir, file = p[:i], p[i+1:]
	}
	switch file {
	case "p2.index":
		kind = "index"
	case "artifacts.jar":
		kind = "artifacts"
	case "content.jar":
		kind = "content"
	case "artifacts.xml.xz":
		kind = "artifacts-xz"
	case "content.xml.xz":
		kind = "content-xz"
	case "compositeArtifacts.jar":
		kind = "composite-artifacts"
	case "compositeContent.jar":
		kind = "composite-content"
	}
	if kind != "" {
		location = dir
	} else {
		parent, leaf := "", dir
		if i := strings.LastIndexByte(dir, '/'); i >= 0 {
			parent, leaf = dir[:i], dir[i+1:]
		}
		if kind, id, version, ok = Kind(leaf + "/" + file); !ok || kind == "index" || kind == "artifacts" || kind == "content" {
			return "", "", "", "", false
		}
		location = parent
	}
	if !validLocation(location) {
		return "", "", "", "", false
	}
	return location, kind, id, version, true
}

func validLocation(location string) bool {
	if location == "" {
		return true
	}
	segments := strings.Split(location, "/")
	if len(segments) > MaxLocationDepth {
		return false
	}
	// No location may also be a file: an index, or an artifact inside an
	// artifact directory.
	for i, s := range segments {
		if !segmentRE.MatchString(s) || s == "." || s == ".." || s == "p2.index" || strings.HasSuffix(s, ".jar") || strings.HasSuffix(s, ".xz") {
			return false
		}
		if i > 0 && (segments[i-1] == "plugins" || segments[i-1] == "features" || segments[i-1] == "binary") {
			return false
		}
	}
	return true
}

// Join returns the path of file within location.
func Join(location, file string) string {
	if location == "" {
		return file
	}
	return location + "/" + file
}

// Layout is an upstream location's shape and, for a simple location,
// whether its artifact index is artifacts.xml.xz rather than artifacts.jar.
type Layout struct {
	Shape       string
	ArtifactsXZ bool
}

// ArtifactsFile is the upstream artifact index of a simple location.
func (l Layout) ArtifactsFile() string {
	if l.ArtifactsXZ {
		return "artifacts.xml.xz"
	}
	return "artifacts.jar"
}

// ParseIndex reads an upstream p2.index: the first factory it names for
// metadata and for artifacts.
func ParseIndex(raw []byte) (Layout, error) {
	if len(raw) > MaxIndexFileBytes {
		return Layout{}, errors.New("p2.index is too large")
	}
	first := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Layout{}, errors.New("p2.index has an unreadable line")
		}
		head, _, _ := strings.Cut(value, ",")
		first[key] = strings.TrimSpace(head)
	}
	if first["version"] != "1" {
		return Layout{}, errors.New("p2.index is not version 1")
	}
	metadata, artifacts := first["metadata.repository.factory.order"], first["artifact.repository.factory.order"]
	switch {
	case metadata == "compositeContent.xml" && artifacts == "compositeArtifacts.xml":
		return Layout{Shape: ShapeComposite}, nil
	case (metadata == "content.xml" || metadata == "content.xml.xz") && (artifacts == "artifacts.xml" || artifacts == "artifacts.xml.xz"):
		shape := ShapeJar
		if metadata == "content.xml.xz" {
			shape = ShapeXZ
		}
		return Layout{Shape: shape, ArtifactsXZ: artifacts == "artifacts.xml.xz"}, nil
	}
	return Layout{}, errors.New("p2.index names factories cratectl does not proxy")
}

// Index is the p2.index cratectl serves for a location of a shape.
func Index(shape string) string {
	switch shape {
	case ShapeComposite:
		return CompositeIndex
	case ShapeXZ:
		// cratectl serves the artifact index of every simple location as
		// a governed artifacts.jar (see GovernedArtifacts).
		return "version=1\nmetadata.repository.factory.order=content.xml.xz,\\!\nartifact.repository.factory.order=artifacts.xml,\\!\n"
	}
	return "version=1\nmetadata.repository.factory.order=content.xml,\\!\nartifact.repository.factory.order=artifacts.xml,\\!\n"
}

// DecodeXZ expands one xz stream, refusing trailing data and output past
// limit. The decoder's dictionary grows only with its output.
func DecodeXZ(raw []byte, limit int64) ([]byte, error) {
	input := bytes.NewReader(raw)
	reader, err := xz.ReaderConfig{SingleStream: true}.NewReader(input)
	if err != nil {
		return nil, errors.New("not an xz stream")
	}
	out, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(out)) > limit || input.Len() != 0 {
		return nil, errors.New("the xz stream is unreadable or too large")
	}
	return out, nil
}

// ParseArtifactsXZ reads artifacts.xml.xz as ParseArtifacts reads
// artifacts.jar.
func ParseArtifactsXZ(raw []byte) ([]Artifact, error) {
	data, err := DecodeXZ(raw, MaxIndexBytes)
	if err != nil {
		return nil, err
	}
	return parseArtifactsXML(data)
}

// CheckContentXZ checks that content.xml.xz holds a p2 metadata repository.
func CheckContentXZ(raw []byte) error {
	data, err := DecodeXZ(raw, MaxIndexBytes)
	if err != nil {
		return err
	}
	return checkContentXML(data)
}

// ParseComposite reads compositeArtifacts.jar or compositeContent.jar: the
// repository name and its children's locations as written.
func ParseComposite(file string, raw []byte) (name string, children []string, err error) {
	member, kind := "compositeArtifacts.xml", "org.eclipse.equinox.internal.p2.artifact.repository.CompositeArtifactRepository"
	if file == "compositeContent.jar" {
		member, kind = "compositeContent.xml", "org.eclipse.equinox.internal.p2.metadata.repository.CompositeMetadataRepository"
	} else if file != "compositeArtifacts.jar" {
		return "", nil, errors.New("not a composite index")
	}
	data, err := zipMember(raw, member, MaxCompositeBytes)
	if err != nil {
		return "", nil, err
	}
	var doc struct {
		XMLName  xml.Name `xml:"repository"`
		Name     string   `xml:"name,attr"`
		Type     string   `xml:"type,attr"`
		Children []struct {
			Location string `xml:"location,attr"`
		} `xml:"children>child"`
	}
	if xml.Unmarshal(data, &doc) != nil || doc.Type != kind {
		return "", nil, errors.New(member + " is not a p2 composite repository")
	}
	if len(doc.Children) > 256 {
		return "", nil, errors.New(member + " names too many children")
	}
	for _, c := range doc.Children {
		children = append(children, c.Location)
	}
	return doc.Name, children, nil
}

// Child resolves a composite child's location against its composite's
// location. Only relative children that stay inside the repository root,
// below MaxLocationDepth, are proxied; absolute URLs and children that leave
// the root or refer back to an enclosing location are not.
func Child(location, child string) (resolved, relative string, ok bool) {
	child = strings.TrimSpace(child)
	if child == "" || strings.Contains(child, ":") || strings.HasPrefix(child, "/") || strings.ContainsAny(child, "\\?#%") {
		return "", "", false
	}
	relative = path.Clean(strings.TrimSuffix(child, "/"))
	resolved = path.Join(location, relative)
	if resolved == "." || resolved == ".." || strings.HasPrefix(resolved, "../") || resolved == location ||
		strings.HasPrefix(location+"/", resolved+"/") || !validLocation(resolved) {
		return "", "", false
	}
	return resolved, relative, true
}

// redirecting names the artifact repository properties that send clients
// to other servers: mirror lists and download statistics.
var redirecting = []string{"p2.mirrorsURL", "p2.mirrorsBaseURL", "p2.statsURI"}

// ArtifactsXML returns the artifact repository XML of an artifacts.jar or
// artifacts.xml.xz.
func ArtifactsXML(kind string, raw []byte) ([]byte, error) {
	if kind == "artifacts-xz" {
		return DecodeXZ(raw, MaxIndexBytes)
	}
	return zipMember(raw, "artifacts.xml", MaxIndexBytes)
}

// GovernedArtifacts returns an artifacts.jar of the artifact repository XML
// with the properties that would send clients to mirrors or statistics
// servers renamed, so every download is made through cratectl. It refuses
// XML in which such a property survives.
func GovernedArtifacts(data []byte) ([]byte, error) {
	for _, name := range redirecting {
		for _, quote := range []string{"'", `"`} {
			data = bytes.ReplaceAll(data, []byte("name="+quote+name+quote), []byte("name="+quote+"cratectl.upstream."+name+quote))
		}
	}
	var doc struct {
		XMLName    xml.Name `xml:"repository"`
		Properties []struct {
			Name string `xml:"name,attr"`
		} `xml:"properties>property"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("artifacts.xml is not a p2 artifact repository")
	}
	for _, p := range doc.Properties {
		for _, name := range redirecting {
			if strings.TrimSpace(p.Name) == name {
				return nil, errors.New("artifacts.xml names " + name + " in a form cratectl cannot govern")
			}
		}
	}
	if _, err := parseArtifactsXML(data); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	w, err := z.CreateHeader(&zip.FileHeader{Name: "artifacts.xml", Method: zip.Deflate})
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ParseArtifactsXML reads artifact repository XML as ParseArtifacts reads
// artifacts.jar.
func ParseArtifactsXML(data []byte) ([]Artifact, error) {
	return parseArtifactsXML(data)
}
