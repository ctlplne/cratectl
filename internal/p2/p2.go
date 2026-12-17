// SPDX-License-Identifier: BUSL-1.1

// Package p2 reads Eclipse p2 repository files (ADR 0149): the artifacts
// and content indexes as jars, the p2.index factory order, and bundle and
// feature jars, so a hosted repository binds every artifact its index
// lists to stored bytes with that SHA-256.
package p2

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
)

const (
	MaxIndexBytes    = 64 << 20
	MaxArtifactBytes = 1 << 30
)

var (
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,255}$`)
	versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}(\.[A-Za-z0-9_-]+)?$`)
)

// Kind classifies a repository path: "index" (p2.index), "artifacts"
// (artifacts.jar), "content" (content.jar), or an artifact: "plugin",
// "feature" or "binary".
func Kind(p string) (kind, id, version string, ok bool) {
	switch p {
	case "p2.index":
		return "index", "", "", true
	case "artifacts.jar":
		return "artifacts", "", "", true
	case "content.jar":
		return "content", "", "", true
	}
	for prefix, k := range map[string]string{"plugins/": "plugin", "features/": "feature", "binary/": "binary"} {
		name, found := strings.CutPrefix(p, prefix)
		if !found || strings.Contains(name, "/") {
			continue
		}
		if k != "binary" {
			var jar bool
			if name, jar = strings.CutSuffix(name, ".jar"); !jar {
				return "", "", "", false
			}
		}
		i := strings.LastIndexByte(name, '_')
		if i > 0 && idRE.MatchString(name[:i]) && versionRE.MatchString(name[i+1:]) {
			return k, name[:i], name[i+1:], true
		}
	}
	return "", "", "", false
}

// ArtifactPath is where a listed artifact lives under the default mapping.
func ArtifactPath(classifier, id, version string) (string, bool) {
	switch classifier {
	case "osgi.bundle":
		return "plugins/" + id + "_" + version + ".jar", true
	case "org.eclipse.update.feature":
		return "features/" + id + "_" + version + ".jar", true
	case "binary":
		return "binary/" + id + "_" + version, true
	}
	return "", false
}

// Artifact is one entry of the artifacts index.
type Artifact struct {
	Path   string
	SHA256 string
	Size   int64
}

func zipMember(raw []byte, name string, limit int64) ([]byte, error) {
	r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, errors.New("not a jar")
	}
	for _, f := range r.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			data, err := io.ReadAll(io.LimitReader(rc, limit+1))
			if err != nil || int64(len(data)) > limit {
				return nil, errors.New(name + " is unreadable or too large")
			}
			return data, nil
		}
	}
	return nil, errors.New("the jar holds no " + name)
}

// ParseArtifacts reads artifacts.jar: every artifact with its path under
// the default mapping, SHA-256 and size. Each must carry both.
func ParseArtifacts(raw []byte) ([]Artifact, error) {
	data, err := zipMember(raw, "artifacts.xml", MaxIndexBytes)
	if err != nil {
		return nil, err
	}
	return parseArtifactsXML(data)
}

func parseArtifactsXML(data []byte) ([]Artifact, error) {
	var doc struct {
		XMLName   xml.Name `xml:"repository"`
		Artifacts []struct {
			Classifier string `xml:"classifier,attr"`
			ID         string `xml:"id,attr"`
			Version    string `xml:"version,attr"`
			Properties []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:"value,attr"`
			} `xml:"properties>property"`
		} `xml:"artifacts>artifact"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("artifacts.xml is not a p2 artifact repository")
	}
	out := []Artifact{}
	for _, a := range doc.Artifacts {
		path, ok := ArtifactPath(a.Classifier, a.ID, a.Version)
		if !ok || !idRE.MatchString(a.ID) || !versionRE.MatchString(a.Version) {
			return nil, errors.New("artifacts.xml lists an artifact cratectl cannot place: " + a.Classifier + " " + a.ID)
		}
		entry := Artifact{Path: path, Size: -1}
		for _, p := range a.Properties {
			switch p.Name {
			case "download.checksum.sha-256":
				entry.SHA256 = strings.ToLower(p.Value)
			case "download.size":
				var n int64
				for _, c := range p.Value {
					if c < '0' || c > '9' || n > MaxArtifactBytes {
						n = -1
						break
					}
					n = n*10 + int64(c-'0')
				}
				entry.Size = n
			}
		}
		if len(entry.SHA256) != 64 || entry.Size < 0 {
			return nil, errors.New("artifacts.xml lists " + path + " without download.checksum.sha-256 and download.size")
		}
		out = append(out, entry)
	}
	if len(out) > 100000 {
		return nil, errors.New("artifacts.xml lists too many artifacts")
	}
	return out, nil
}

// CheckContent checks that content.jar holds a p2 metadata repository.
func CheckContent(raw []byte) error {
	data, err := zipMember(raw, "content.xml", MaxIndexBytes)
	if err != nil {
		return err
	}
	return checkContentXML(data)
}

func checkContentXML(data []byte) error {
	var doc struct {
		XMLName xml.Name `xml:"repository"`
		Units   []struct {
			ID string `xml:"id,attr"`
		} `xml:"units>unit"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return errors.New("content.xml is not a p2 metadata repository")
	}
	return nil
}

// CheckIndex accepts a p2.index that points clients only at the jar
// indexes cratectl verifies, never at unverified .xz copies.
func CheckIndex(raw []byte) error {
	if len(raw) > 4096 {
		return errors.New("p2.index is too large")
	}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		switch {
		case !ok:
			return errors.New("p2.index has an unreadable line")
		case key == "version" && value == "1":
		case key == "artifact.repository.factory.order" && (value == `artifacts.xml,\!` || value == "artifacts.xml"):
		case key == "metadata.repository.factory.order" && (value == `content.xml,\!` || value == "content.xml"):
		default:
			return errors.New("p2.index may name only artifacts.xml and content.xml; build without xz compression")
		}
		seen[key] = true
	}
	if !seen["artifact.repository.factory.order"] || !seen["metadata.repository.factory.order"] {
		return errors.New("p2.index must name the artifact and metadata factories")
	}
	return nil
}

// InspectArtifact checks that a plugin or feature jar names the id and
// version of its path.
func InspectArtifact(kind, id, version string, raw []byte) error {
	switch kind {
	case "plugin":
		manifest, err := zipMember(raw, "META-INF/MANIFEST.MF", 1<<20)
		if err != nil {
			return err
		}
		headers := map[string]string{}
		var last string
		for _, line := range strings.Split(strings.ReplaceAll(string(manifest), "\r\n", "\n"), "\n") {
			if strings.HasPrefix(line, " ") && last != "" {
				headers[last] += strings.TrimPrefix(line, " ")
				continue
			}
			if k, v, ok := strings.Cut(line, ": "); ok {
				last = k
				headers[k] = v
			}
		}
		name, _, _ := strings.Cut(headers["Bundle-SymbolicName"], ";")
		if strings.TrimSpace(name) != id || strings.TrimSpace(headers["Bundle-Version"]) != version {
			return errors.New("the bundle's manifest names another id or version than its path")
		}
	case "feature":
		data, err := zipMember(raw, "feature.xml", 4<<20)
		if err != nil {
			return err
		}
		var f struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		}
		if xml.Unmarshal(data, &f) != nil || f.ID != id || f.Version != version {
			return errors.New("the feature names another id or version than its path")
		}
	}
	return nil
}

// Composite returns a deterministic composite repository index as a jar:
// compositeArtifacts.jar or compositeContent.jar naming the children (ADR
// 0149), and the p2.index that points clients at it.
func Composite(file, name string, children []string) ([]byte, error) {
	kind, instruction := "org.eclipse.equinox.internal.p2.artifact.repository.CompositeArtifactRepository", "compositeArtifactRepository"
	member := "compositeArtifacts.xml"
	if file == "compositeContent.jar" {
		kind, instruction, member = "org.eclipse.equinox.internal.p2.metadata.repository.CompositeMetadataRepository", "compositeMetadataRepository", "compositeContent.xml"
	} else if file != "compositeArtifacts.jar" {
		return nil, errors.New("not a composite index")
	}
	var x bytes.Buffer
	x.WriteString("<?xml version='1.0' encoding='UTF-8'?>\n<?" + instruction + " version='1.0.0'?>\n<repository name='")
	xml.EscapeText(&x, []byte(name))
	x.WriteString("' type='" + kind + "' version='1.0.0'>\n  <properties size='1'>\n    <property name='p2.atomic.composite.loading' value='false'/>\n  </properties>\n")
	x.WriteString("  <children size='" + itoa(len(children)) + "'>\n")
	for _, c := range children {
		x.WriteString("    <child location='")
		xml.EscapeText(&x, []byte(c))
		x.WriteString("'/>\n")
	}
	x.WriteString("  </children>\n</repository>\n")
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	w, err := z.CreateHeader(&zip.FileHeader{Name: member, Method: zip.Deflate})
	if err != nil {
		return nil, err
	}
	w.Write(x.Bytes())
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// CompositeIndex is a composite repository's p2.index.
const CompositeIndex = "version=1\nmetadata.repository.factory.order=compositeContent.xml,\\!\nartifact.repository.factory.order=compositeArtifacts.xml,\\!\n"

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
