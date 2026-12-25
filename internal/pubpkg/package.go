// SPDX-License-Identifier: BUSL-1.1

// Package pubpkg reads Dart/Flutter pub packages: names, versions and bounded
// inspection of a package archive and its pubspec.yaml. It never runs Dart
// code or package hooks; members are checked as inert files.
package pubpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"
)

const (
	MaxArchiveBytes  int64 = 100 << 20
	maxExpandedBytes int64 = 256 << 20
	maxMembers             = 20000
	MaxPubspecBytes        = 128 << 10
	// ArchiveDirectory holds every published archive:
	// packages/NAME/versions/VERSION.tar.gz.
	ArchiveDirectory = "packages/"
)

var ErrPackage = errors.New("invalid or unsupported pub package")

var namePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)

// reserved holds Dart reserved words, which pub refuses as package names.
var reserved = map[string]bool{}

func init() {
	for _, word := range strings.Fields(`assert break case catch class const continue default do else enum extends false final finally
		for if in is new null rethrow return super switch this throw true try var void while with`) {
		reserved[word] = true
	}
}

func ValidName(name string) bool { return namePattern.MatchString(name) && !reserved[name] }

// ValidVersion accepts a canonical semantic version, as pub writes it.
func ValidVersion(version string) bool {
	if len(version) > 128 {
		return false
	}
	v, err := semver.StrictNewVersion(version)
	return err == nil && v.Original() == version && v.String() == version
}

func ArchivePath(name, version string) string {
	return ArchiveDirectory + name + "/versions/" + version + ".tar.gz"
}

// ParseArchivePath reverses ArchivePath for a canonical stored path.
func ParseArchivePath(p string) (string, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0]+"/" != ArchiveDirectory || parts[2] != "versions" || !strings.HasSuffix(parts[3], ".tar.gz") {
		return "", "", false
	}
	version := strings.TrimSuffix(parts[3], ".tar.gz")
	return parts[1], version, ValidName(parts[1]) && ValidVersion(version)
}

// Pubspec is the package's pubspec.yaml: the identity it declares and the
// whole document as JSON, which the repository API returns to clients.
type Pubspec struct {
	Name      string
	Version   string
	PublishTo string
	Document  []byte
}

// Inspect reads a gzip-compressed tar package archive within bounds. Members
// must be regular files or directories with contained, case-distinct names,
// and the root must hold pubspec.yaml, which declares a valid name and
// version.
func Inspect(ctx context.Context, archive io.Reader, size int64) (Pubspec, error) {
	if size < 32 || size > MaxArchiveBytes {
		return Pubspec{}, ErrPackage
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return Pubspec{}, ErrPackage
	}
	expanded := &boundedReader{reader: z, limit: maxExpandedBytes}
	reader := tar.NewReader(expanded)
	seen := map[string]bool{}
	var spec []byte
	for members := 0; ; members++ {
		if err := ctx.Err(); err != nil {
			return Pubspec{}, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || members >= maxMembers {
			return Pubspec{}, ErrPackage
		}
		name := strings.TrimPrefix(header.Name, "./")
		if header.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if name == "" || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		folded := strings.ToLower(name)
		if strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") ||
			!utf8.ValidString(name) || seen[folded] {
			return Pubspec{}, ErrPackage
		}
		seen[folded] = true
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			if name == "pubspec.yaml" {
				if header.Size < 1 || header.Size > MaxPubspecBytes {
					return Pubspec{}, ErrPackage
				}
				if spec, err = io.ReadAll(io.LimitReader(reader, MaxPubspecBytes+1)); err != nil || int64(len(spec)) != header.Size {
					return Pubspec{}, ErrPackage
				}
				continue
			}
		default:
			return Pubspec{}, ErrPackage
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			return Pubspec{}, ErrPackage
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return Pubspec{}, ErrPackage
	}
	if z.Close() != nil || spec == nil {
		return Pubspec{}, ErrPackage
	}
	return ParsePubspec(spec)
}

// ParsePubspec decodes one YAML document without aliases, anchors, merge
// keys or non-string keys into JSON. It requires a valid name and version.
func ParsePubspec(data []byte) (Pubspec, error) {
	if len(data) == 0 || len(data) > MaxPubspecBytes || !utf8.Valid(data) {
		return Pubspec{}, ErrPackage
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode || !plainTree(&document, 0) {
		return Pubspec{}, ErrPackage
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Pubspec{}, ErrPackage
	}
	var value map[string]any
	if err := document.Content[0].Decode(&value); err != nil {
		return Pubspec{}, ErrPackage
	}
	name, _ := value["name"].(string)
	version, _ := value["version"].(string)
	publishTo, publishToSet := value["publish_to"]
	target, _ := publishTo.(string)
	if !ValidName(name) || !ValidVersion(version) || publishToSet && (target == "" || target == "none") {
		return Pubspec{}, ErrPackage
	}
	encoded, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		return Pubspec{}, ErrPackage
	}
	return Pubspec{Name: name, Version: version, PublishTo: target, Document: encoded}, nil
}

// ParsePubspecJSON checks a stored pubspec document: a JSON object that
// declares a valid name and version.
func ParsePubspecJSON(data []byte) (Pubspec, error) {
	var value map[string]any
	if len(data) == 0 || len(data) > 4*MaxPubspecBytes || json.Unmarshal(data, &value) != nil {
		return Pubspec{}, ErrPackage
	}
	name, _ := value["name"].(string)
	version, _ := value["version"].(string)
	target, _ := value["publish_to"].(string)
	if !ValidName(name) || !ValidVersion(version) {
		return Pubspec{}, ErrPackage
	}
	return Pubspec{Name: name, Version: version, PublishTo: target, Document: data}, nil
}

func plainTree(node *yaml.Node, depth int) bool {
	if depth > 32 || node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" {
				return false
			}
		}
	}
	for _, child := range node.Content {
		if !plainTree(child, depth+1) {
			return false
		}
	}
	return true
}

type boundedReader struct {
	reader io.Reader
	read   int64
	limit  int64
}

func (r *boundedReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	if r.read > r.limit {
		return n, ErrPackage
	}
	return n, err
}
