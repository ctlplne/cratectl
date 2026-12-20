// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
)

// FilterArtifacts returns an artifacts.jar of the artifact repository XML
// without the artifacts whose paths drop holds (ADR 0208). Every other byte
// is kept, and the artifacts element's size counts the artifacts left.
func FilterArtifacts(raw []byte, drop map[string]bool) ([]byte, error) {
	data, err := zipMember(raw, "artifacts.xml", MaxIndexBytes)
	if err != nil {
		return nil, err
	}
	filtered, err := cut(data, "artifacts", "artifact", func(start xml.StartElement, d *xml.Decoder) (bool, error) {
		var a struct {
			Classifier string `xml:"classifier,attr"`
			ID         string `xml:"id,attr"`
			Version    string `xml:"version,attr"`
		}
		if err := d.DecodeElement(&a, &start); err != nil {
			return false, err
		}
		path, ok := ArtifactPath(a.Classifier, a.ID, a.Version)
		return ok && drop[path], nil
	})
	if err != nil {
		return nil, errors.New("artifacts.xml is not a p2 artifact repository")
	}
	return jar("artifacts.xml", filtered)
}

// FilterContent returns a content.jar of the metadata repository XML without
// the installable units that name an artifact whose path drop holds. Every
// other byte is kept, and the units element's size counts the units left.
func FilterContent(raw []byte, drop map[string]bool) ([]byte, error) {
	data, err := zipMember(raw, "content.xml", MaxIndexBytes)
	if err != nil {
		return nil, err
	}
	filtered, err := cut(data, "units", "unit", func(start xml.StartElement, d *xml.Decoder) (bool, error) {
		var unit struct {
			Artifacts []struct {
				Classifier string `xml:"classifier,attr"`
				ID         string `xml:"id,attr"`
				Version    string `xml:"version,attr"`
			} `xml:"artifacts>artifact"`
		}
		if err := d.DecodeElement(&unit, &start); err != nil {
			return false, err
		}
		for _, a := range unit.Artifacts {
			if path, ok := ArtifactPath(a.Classifier, a.ID, a.Version); ok && drop[path] {
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, errors.New("content.xml is not a p2 metadata repository")
	}
	return jar("content.xml", filtered)
}

var sizeAttribute = regexp.MustCompile(`\bsize\s*=\s*(['"])[0-9]+(['"])`)

// cut removes, by their byte ranges, the elements named element directly
// inside the container element directly inside the document's root for
// which remove says so, and sets the container's size attribute to the
// number left. remove consumes the element it is given.
func cut(data []byte, container, element string, remove func(xml.StartElement, *xml.Decoder) (bool, error)) ([]byte, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	type span struct{ start, end int64 }
	var drop []span
	var tag span
	depth, kept, found, inside := 0, 0, false, false
	for {
		offset := d.InputOffset()
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 2 && t.Name.Local == container:
				if found {
					return nil, errors.New("more than one " + container)
				}
				found, inside, tag = true, true, span{offset, d.InputOffset()}
			case depth == 3 && inside && t.Name.Local == element:
				gone, err := remove(t, d)
				if err != nil {
					return nil, err
				}
				depth--
				if gone {
					drop = append(drop, span{offset, d.InputOffset()})
				} else {
					kept++
				}
			}
		case xml.EndElement:
			if depth == 2 {
				inside = false
			}
			depth--
		}
	}
	if !found {
		return nil, errors.New("no " + container)
	}
	var out bytes.Buffer
	out.Write(data[:tag.start])
	opening := data[tag.start:tag.end]
	if sizeAttribute.Match(opening) {
		opening = sizeAttribute.ReplaceAll(opening, []byte("size=${1}"+strconv.Itoa(kept)+"${2}"))
	}
	out.Write(opening)
	next := tag.end
	for _, s := range drop {
		out.Write(data[next:s.start])
		next = s.end
	}
	out.Write(data[next:])
	return out.Bytes(), nil
}

// jar returns a jar holding one member.
func jar(name string, data []byte) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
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
