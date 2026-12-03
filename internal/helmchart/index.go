// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"bytes"
	"context"
	"errors"
	"io"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// MaxIndexBytes bounds an upstream index.yaml. The YAML node tree is several
// times the document size, so the bound is also the parser memory bound.
const MaxIndexBytes = 8 << 20

// MaxIndexEntries bounds how many chart versions one upstream index carries.
const MaxIndexEntries = 20000

const IndexFile = "index.yaml"

// RemoteEntry is one chart version an upstream repository index advertises.
// URLs are untrusted until the caller resolves them against its own source.
type RemoteEntry struct {
	Chart   Chart
	URLs    []string
	Digest  string
	Created string
}

type remoteEntry struct {
	Chart   `yaml:",inline"`
	URLs    []string `yaml:"urls"`
	Digest  string   `yaml:"digest"`
	Created string   `yaml:"created"`
}

// ParseIndex decodes one upstream index.yaml document without aliases, anchors
// or merge keys. The document shape must be a chart repository index; an
// individual version whose metadata is outside the bounds is skipped and
// counted, because it can never be served, while a malformed document fails.
func ParseIndex(ctx context.Context, data []byte, limit int) ([]RemoteEntry, int, error) {
	if len(data) == 0 || len(data) > MaxIndexBytes || !utf8.Valid(data) || limit < 1 {
		return nil, 0, ErrChart
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode || !plainTree(&document, 0) {
		return nil, 0, ErrChart
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, 0, ErrChart
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	var apiVersion string
	var entries *yaml.Node
	root := document.Content[0]
	for index := 0; index+1 < len(root.Content); index += 2 {
		switch root.Content[index].Value {
		case "apiVersion":
			if root.Content[index+1].Kind != yaml.ScalarNode {
				return nil, 0, ErrChart
			}
			apiVersion = root.Content[index+1].Value
		case "entries":
			entries = root.Content[index+1]
		}
	}
	if apiVersion != "v1" || entries == nil || (entries.Kind != yaml.MappingNode && !(entries.Kind == yaml.ScalarNode && entries.Tag == "!!null")) {
		return nil, 0, ErrChart
	}
	var output []RemoteEntry
	skipped := 0
	seen := map[Coordinate]bool{}
	for index := 0; index+1 < len(entries.Content); index += 2 {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		name, versions := entries.Content[index].Value, entries.Content[index+1]
		if versions.Kind != yaml.SequenceNode {
			return nil, 0, ErrChart
		}
		for _, node := range versions.Content {
			var entry remoteEntry
			if node.Kind != yaml.MappingNode {
				return nil, 0, ErrChart
			}
			coordinate := Coordinate{Name: name}
			if err := node.Decode(&entry); err == nil {
				coordinate.Version = entry.Version
			}
			if coordinate.Version == "" || !entry.Chart.ValidFor(coordinate) || !sha256Hex.MatchString(entry.Digest) ||
				len(entry.URLs) == 0 || len(entry.URLs) > 8 || !boundedLine(entry.Created, 64, false) || seen[coordinate] {
				skipped++
				continue
			}
			for _, link := range entry.URLs {
				if !boundedLine(link, 2048, true) {
					coordinate = Coordinate{}
				}
			}
			if coordinate == (Coordinate{}) {
				skipped++
				continue
			}
			if len(output) == min(limit, MaxIndexEntries) {
				return nil, 0, ErrChart
			}
			seen[coordinate] = true
			output = append(output, RemoteEntry{Chart: entry.Chart, URLs: entry.URLs, Digest: entry.Digest, Created: entry.Created})
		}
	}
	return output, skipped, nil
}
