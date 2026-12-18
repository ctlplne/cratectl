// SPDX-License-Identifier: BUSL-1.1

// Package helmchart reads the one Chart.yaml in a bounded Helm chart archive.
// It never renders templates, evaluates values, runs hooks or follows links.
package helmchart

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"
)

const MaxArchiveBytes int64 = 32 << 20
const maxExpandedBytes int64 = 128 << 20
const MaxChartFileBytes = 256 << 10
const ChartDirectory = "charts/"

var ErrChart = errors.New("invalid or unsupported Helm chart archive")

var chartName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,98}[a-z0-9])?$`)
var dependencyName = chartName
var annotationKey = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._/-]{0,252}[A-Za-z0-9])?$`)

type Coordinate struct {
	Name, Version string
}

func ValidName(value string) bool {
	return chartName.MatchString(value) && !strings.Contains(value, "..")
}

// ParseVersion reads a chart version: strict SemVer 2, optionally with the
// leading v that stock Helm accepts and widely used charts carry (for example
// cert-manager's v1.19.6). Other loose forms, such as 1.2 or v1, are refused.
func ParseVersion(value string) (*semver.Version, bool) {
	if len(value) == 0 || len(value) > 128 {
		return nil, false
	}
	version, err := semver.StrictNewVersion(strings.TrimPrefix(value, "v"))
	return version, err == nil
}

func validVersion(value string) bool {
	_, ok := ParseVersion(value)
	return ok
}

func (c Coordinate) Path() string {
	return ChartDirectory + c.Name + "-" + c.Version + ".tgz"
}

// ParsePath reads charts/NAME-VERSION.tgz. A chart name may contain hyphens
// and a SemVer version may too, so the split is the first hyphen that leaves a
// valid name and a valid version (ParseVersion); ValidFor then binds it to
// Chart.yaml.
func ParsePath(value string) (Coordinate, bool) {
	file, prefix := strings.CutPrefix(value, ChartDirectory)
	file, suffix := strings.CutSuffix(file, ".tgz")
	if !prefix || !suffix || len(file) > 230 || strings.Contains(file, "/") {
		return Coordinate{}, false
	}
	for index := strings.IndexByte(file, '-'); index > 0; {
		name, version := file[:index], file[index+1:]
		if ValidName(name) && validVersion(version) {
			return Coordinate{Name: name, Version: version}, true
		}
		next := strings.IndexByte(file[index+1:], '-')
		if next < 0 {
			break
		}
		index += next + 1
	}
	return Coordinate{}, false
}

type Maintainer struct {
	Name  string `json:"name" yaml:"name"`
	Email string `json:"email,omitempty" yaml:"email"`
	URL   string `json:"url,omitempty" yaml:"url"`
}

type Dependency struct {
	Name       string   `json:"name" yaml:"name"`
	Version    string   `json:"version,omitempty" yaml:"version"`
	Repository string   `json:"repository,omitempty" yaml:"repository"`
	Condition  string   `json:"condition,omitempty" yaml:"condition"`
	Tags       []string `json:"tags,omitempty" yaml:"tags"`
	Alias      string   `json:"alias,omitempty" yaml:"alias"`
}

// Chart is the bounded subset of Chart.yaml a chart repository index carries.
type Chart struct {
	APIVersion   string            `json:"apiVersion" yaml:"apiVersion"`
	Name         string            `json:"name" yaml:"name"`
	Version      string            `json:"version" yaml:"version"`
	KubeVersion  string            `json:"kubeVersion,omitempty" yaml:"kubeVersion"`
	Description  string            `json:"description,omitempty" yaml:"description"`
	Type         string            `json:"type,omitempty" yaml:"type"`
	Keywords     []string          `json:"keywords,omitempty" yaml:"keywords"`
	Home         string            `json:"home,omitempty" yaml:"home"`
	Sources      []string          `json:"sources,omitempty" yaml:"sources"`
	Dependencies []Dependency      `json:"dependencies,omitempty" yaml:"dependencies"`
	Maintainers  []Maintainer      `json:"maintainers,omitempty" yaml:"maintainers"`
	Icon         string            `json:"icon,omitempty" yaml:"icon"`
	AppVersion   string            `json:"appVersion,omitempty" yaml:"appVersion"`
	Deprecated   bool              `json:"deprecated,omitempty" yaml:"deprecated"`
	Annotations  map[string]string `json:"annotations,omitempty" yaml:"annotations"`
}

func boundedText(value string, limit int, required bool) bool {
	if value == "" {
		return !required
	}
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\t'
	})
}

func boundedLine(value string, limit int, required bool) bool {
	return boundedText(value, limit, required) && !strings.ContainsAny(value, "\n\t")
}

func validLink(value string) bool {
	if value == "" {
		return true
	}
	if !boundedLine(value, 2048, true) {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}

func validDependencyRepository(value string) bool {
	if value == "" {
		return true
	}
	if !boundedLine(value, 2048, true) {
		return false
	}
	if strings.HasPrefix(value, "@") || strings.HasPrefix(value, "alias:") {
		return len(value) > 1
	}
	u, err := url.Parse(value)
	return err == nil && u.User == nil && (u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "oci" || u.Scheme == "file")
}

func boundedList(values []string, count, limit int) bool {
	if len(values) > count {
		return false
	}
	for _, value := range values {
		if !boundedLine(value, limit, true) {
			return false
		}
	}
	return true
}

// ValidFor binds metadata to the exact chart coordinate. Every carried field
// is bounded so the index stays a bounded projection of reviewed archives.
func (c Chart) ValidFor(coordinate Coordinate) bool {
	if c.Name != coordinate.Name || c.Version != coordinate.Version || !ValidName(c.Name) || !validVersion(c.Version) ||
		(c.APIVersion != "v1" && c.APIVersion != "v2") || (c.Type != "" && c.Type != "application" && c.Type != "library") ||
		(c.APIVersion == "v1" && (c.Type != "" || len(c.Dependencies) != 0)) ||
		!boundedLine(c.KubeVersion, 256, false) || !boundedText(c.Description, 8192, false) ||
		!boundedLine(c.AppVersion, 128, false) || !validLink(c.Home) || !validLink(c.Icon) ||
		!boundedList(c.Keywords, 64, 128) || len(c.Sources) > 32 || len(c.Dependencies) > 64 || len(c.Maintainers) > 64 ||
		len(c.Annotations) > 64 {
		return false
	}
	for _, source := range c.Sources {
		if source == "" || !validLink(source) {
			return false
		}
	}
	aliases := map[string]bool{}
	for _, dependency := range c.Dependencies {
		effective := dependency.Name
		if dependency.Alias != "" {
			effective = dependency.Alias
		}
		if !dependencyName.MatchString(dependency.Name) || (dependency.Alias != "" && !dependencyName.MatchString(dependency.Alias)) ||
			aliases[effective] || !boundedLine(dependency.Version, 256, false) || !validDependencyRepository(dependency.Repository) ||
			!boundedLine(dependency.Condition, 512, false) || !boundedList(dependency.Tags, 32, 128) {
			return false
		}
		aliases[effective] = true
	}
	for _, maintainer := range c.Maintainers {
		if !boundedLine(maintainer.Name, 256, true) || !boundedLine(maintainer.Email, 256, false) || !validLink(maintainer.URL) {
			return false
		}
	}
	for key, value := range c.Annotations {
		if !annotationKey.MatchString(key) || !boundedText(value, 4096, false) {
			return false
		}
	}
	return true
}

type cancellationReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancellationReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(data)
}

// ChartCoordinate reads the coordinate a packaged chart declares: the name
// and version in its root directory's Chart.yaml, which must name that
// directory. It serves uploads that do not name a coordinate (ChartMuseum's
// POST /api/charts); Inspect then checks the whole archive against it.
func ChartCoordinate(ctx context.Context, source io.ReaderAt, size int64) (Coordinate, error) {
	if source == nil || size < 18 || size > MaxArchiveBytes {
		return Coordinate{}, ErrChart
	}
	gz, err := gzip.NewReader(bufio.NewReader(cancellationReader{ctx, io.NewSectionReader(source, 0, size)}))
	if err != nil {
		return Coordinate{}, ErrChart
	}
	defer gz.Close()
	gz.Multistream(false)
	archive := tar.NewReader(&io.LimitedReader{R: cancellationReader{ctx, gz}, N: maxExpandedBytes + 1})
	root := ""
	for count := 0; count < 10000; count++ {
		member, err := archive.Next()
		if err != nil {
			if ctx.Err() != nil {
				return Coordinate{}, ctx.Err()
			}
			return Coordinate{}, ErrChart
		}
		name := strings.TrimSuffix(strings.TrimPrefix(member.Name, "./"), "/")
		first, _, _ := strings.Cut(name, "/")
		if root == "" {
			root = first
		}
		if first != root || !ValidName(root) {
			return Coordinate{}, ErrChart
		}
		if name != root+"/Chart.yaml" {
			continue
		}
		if (member.Typeflag != tar.TypeReg && member.Typeflag != tar.TypeRegA) || member.Size < 1 || member.Size > MaxChartFileBytes {
			return Coordinate{}, ErrChart
		}
		manifest, err := io.ReadAll(io.LimitReader(archive, MaxChartFileBytes+1))
		if err != nil || int64(len(manifest)) != member.Size {
			return Coordinate{}, ErrChart
		}
		chart, err := ParseManifest(manifest)
		if err != nil || chart.Name != root || !validVersion(chart.Version) {
			return Coordinate{}, ErrChart
		}
		return Coordinate{Name: root, Version: chart.Version}, nil
	}
	return Coordinate{}, ErrChart
}

// Inspect reads one exact Chart.yaml from a single-root gzip tar archive and
// rejects links, devices, sparse members, duplicate or escaping names and
// trailing data. The returned metadata must describe the requested coordinate.
func Inspect(ctx context.Context, source io.ReaderAt, size int64, coordinate Coordinate) (Chart, error) {
	if source == nil || size < 18 || size > MaxArchiveBytes || !ValidName(coordinate.Name) || !validVersion(coordinate.Version) {
		return Chart{}, ErrChart
	}
	input := bufio.NewReader(cancellationReader{ctx, io.NewSectionReader(source, 0, size)})
	gz, err := gzip.NewReader(input)
	if err != nil {
		return Chart{}, ErrChart
	}
	defer gz.Close()
	gz.Multistream(false)
	payload := &io.LimitedReader{R: cancellationReader{ctx, gz}, N: maxExpandedBytes + 1}
	archive := tar.NewReader(payload)
	seen := make(map[string]bool)
	root := coordinate.Name
	var manifest []byte
	for count := 0; ; count++ {
		member, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || count >= 10000 {
			if ctx.Err() != nil {
				return Chart{}, ctx.Err()
			}
			return Chart{}, ErrChart
		}
		name := strings.TrimSuffix(strings.TrimPrefix(member.Name, "./"), "/")
		if (name != root && !strings.HasPrefix(name, root+"/")) || len(name) > 1024 || !utf8.ValidString(name) ||
			strings.ContainsAny(name, "\\:") || strings.ContainsFunc(name, unicode.IsControl) || path.Clean(name) != name ||
			strings.Count(name, "/") >= 64 {
			return Chart{}, ErrChart
		}
		directory := member.Typeflag == tar.TypeDir
		if _, exists := seen[name]; exists || (directory && member.Size != 0) || (name == root && !directory) ||
			(!directory && member.Typeflag != tar.TypeReg && member.Typeflag != tar.TypeRegA) {
			return Chart{}, ErrChart
		}
		for key := range member.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return Chart{}, ErrChart
			}
		}
		seen[name] = directory
		if name == root+"/Chart.yaml" {
			if directory || member.Size < 1 || member.Size > MaxChartFileBytes {
				return Chart{}, ErrChart
			}
			manifest, err = io.ReadAll(archive)
			if err != nil || int64(len(manifest)) != member.Size {
				return Chart{}, ErrChart
			}
		}
	}
	if manifest == nil {
		return Chart{}, ErrChart
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if directory, found := seen[parent]; found && !directory {
				return Chart{}, ErrChart
			}
		}
	}
	var padding [4096]byte
	for {
		n, err := payload.Read(padding[:])
		for _, value := range padding[:n] {
			if value != 0 {
				return Chart{}, ErrChart
			}
		}
		if errors.Is(err, io.EOF) && payload.N > 0 {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return Chart{}, ctx.Err()
			}
			return Chart{}, ErrChart
		}
	}
	if _, err := input.ReadByte(); !errors.Is(err, io.EOF) {
		return Chart{}, ErrChart
	}
	chart, err := ParseManifest(manifest)
	if err != nil || !chart.ValidFor(coordinate) {
		return Chart{}, ErrChart
	}
	return chart, nil
}

// ParseManifest decodes one YAML document without aliases or merge keys.
// Unknown fields are ignored because Chart.yaml is extensible, but every
// carried field must have the documented scalar or list shape.
func ParseManifest(data []byte) (Chart, error) {
	if len(data) == 0 || len(data) > MaxChartFileBytes || !utf8.Valid(data) {
		return Chart{}, ErrChart
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode || !plainTree(&document, 0) {
		return Chart{}, ErrChart
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Chart{}, ErrChart
	}
	var chart Chart
	if err := document.Content[0].Decode(&chart); err != nil {
		return Chart{}, ErrChart
	}
	return chart, nil
}

func plainTree(node *yaml.Node, depth int) bool {
	if depth > 16 || node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == "<<" && node.Content[index].Tag == "!!merge" {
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

// DigestDirectory holds group archive locators. A group index points each
// version at sha256/DIGEST/NAME-VERSION.tgz so a download binds the exact
// bytes the index advertised, whichever member owns the chart name.
const DigestDirectory = "sha256/"

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (c Coordinate) PinnedPath(digest string) string {
	return DigestDirectory + digest + "/" + c.Name + "-" + c.Version + ".tgz"
}

func ParsePinnedPath(value string) (Coordinate, string, bool) {
	rest, prefixed := strings.CutPrefix(value, DigestDirectory)
	digest, file, split := strings.Cut(rest, "/")
	coordinate, valid := ParsePath(ChartDirectory + file)
	return coordinate, digest, prefixed && split && valid && sha256Hex.MatchString(digest)
}
