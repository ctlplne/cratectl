// SPDX-License-Identifier: BUSL-1.1

// Package rubygem reads RubyGems packages: names, versions, requirements and
// the specification inside a .gem archive. It never runs a gemspec, an
// extension build or an install hook; the YAML specification is decoded as
// plain data with only the RubyGems object tags it is known to carry.
package rubygem

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"go.yaml.in/yaml/v3"
)

const MaxGemBytes int64 = 64 << 20
const maxExpandedBytes int64 = 256 << 20
const maxMembers = 20000
const maxSpecBytes = 1 << 20
const maxChecksumBytes = 64 << 10

// GemDirectory holds every published archive as gems/FULL_NAME.gem.
const GemDirectory = "gems/"

var ErrPackage = errors.New("invalid or unsupported RubyGems package")

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
var versionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+){0,15}$`)
var platformPattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,31}(?:-[a-z0-9_.]{1,32}){0,3}$`)
var letter = regexp.MustCompile(`[A-Za-z]`)

func ValidName(name string) bool {
	return namePattern.MatchString(name) && letter.MatchString(name)
}

func ValidVersion(version string) bool {
	return len(version) <= 64 && versionPattern.MatchString(version)
}

// Prerelease reports whether RubyGems treats the version as a prerelease.
func Prerelease(version string) bool { return letter.MatchString(version) }

// CompareVersions orders versions as Gem::Version does: segments compare
// numerically or lexically, a string segment sorts before a number, and
// trailing zero segments are ignored.
func CompareVersions(a, b string) int {
	left, right := canonicalSegments(a), canonicalSegments(b)
	for index := 0; index < max(len(left), len(right)); index++ {
		l, r := segment(left, index), segment(right, index)
		ln, lnum := l.(int)
		rn, rnum := r.(int)
		switch {
		case lnum && rnum:
			if ln != rn {
				return cmpInt(ln, rn)
			}
		case lnum:
			return 1
		case rnum:
			return -1
		default:
			if c := strings.Compare(l.(string), r.(string)); c != 0 {
				return c
			}
		}
	}
	return 0
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	return 1
}

func segment(segments []any, index int) any {
	if index < len(segments) {
		return segments[index]
	}
	return 0
}

var segmentPattern = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

func canonicalSegments(version string) []any {
	var segments []any
	for _, part := range segmentPattern.FindAllString(version, -1) {
		if number, err := strconv.Atoi(part); err == nil {
			segments = append(segments, number)
		} else {
			segments = append(segments, part)
		}
	}
	for len(segments) > 0 {
		if number, ok := segments[len(segments)-1].(int); !ok || number != 0 {
			break
		}
		segments = segments[:len(segments)-1]
	}
	return segments
}

// Constraint is one operator and version of a Gem::Requirement.
type Constraint struct {
	Op      string `json:"op"`
	Version string `json:"version"`
}

// Requirement is a Gem::Requirement; an empty requirement means ">= 0".
type Requirement []Constraint

func DefaultRequirement() Requirement { return Requirement{{Op: ">=", Version: "0"}} }

func (r Requirement) IsDefault() bool {
	return len(r) == 0 || len(r) == 1 && r[0].Op == ">=" && r[0].Version == "0"
}

// String renders the requirement as RubyGems prints it: ", " separated.
func (r Requirement) String() string { return r.join(", ") }

func (r Requirement) join(separator string) string {
	if len(r) == 0 {
		r = DefaultRequirement()
	}
	parts := make([]string, len(r))
	for index, constraint := range r {
		parts[index] = constraint.Op + " " + constraint.Version
	}
	return strings.Join(parts, separator)
}

var operators = []string{"=", "!=", ">", "<", ">=", "<=", "~>"}

func (r Requirement) valid() bool {
	if len(r) > 16 {
		return false
	}
	for _, constraint := range r {
		if !slices.Contains(operators, constraint.Op) || !ValidVersion(constraint.Version) {
			return false
		}
	}
	return true
}

type Dependency struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Requirement Requirement `json:"requirement"`
}

// Spec is the part of a Gem::Specification the registry serves. Platform is
// empty for pure Ruby gems.
type Spec struct {
	Name                    string            `json:"name"`
	Version                 string            `json:"version"`
	Platform                string            `json:"platform,omitempty"`
	Summary                 string            `json:"summary"`
	Description             string            `json:"description,omitempty"`
	Authors                 []string          `json:"authors"`
	Email                   []string          `json:"email,omitempty"`
	Homepage                string            `json:"homepage,omitempty"`
	Licenses                []string          `json:"licenses"`
	Metadata                map[string]string `json:"metadata,omitempty"`
	Date                    time.Time         `json:"date"`
	Dependencies            []Dependency      `json:"dependencies"`
	RequiredRubyVersion     Requirement       `json:"required_ruby_version"`
	RequiredRubyGemsVersion Requirement       `json:"required_rubygems_version"`
	RubyGemsVersion         string            `json:"rubygems_version"`
	SpecificationVersion    int               `json:"specification_version"`
}

// NameTuple identifies one release as RubyGems indexes do.
type NameTuple struct {
	Name, Version, Platform string
}

func (t NameTuple) PlatformName() string {
	if t.Platform == "" {
		return "ruby"
	}
	return t.Platform
}

// FullName is NAME-VERSION, or NAME-VERSION-PLATFORM for a platform gem.
func (t NameTuple) FullName() string {
	if t.Platform == "" {
		return t.Name + "-" + t.Version
	}
	return t.Name + "-" + t.Version + "-" + t.Platform
}

func (s Spec) Tuple() NameTuple {
	return NameTuple{Name: s.Name, Version: s.Version, Platform: s.Platform}
}
func (s Spec) PlatformName() string { return s.Tuple().PlatformName() }
func (s Spec) FullName() string     { return s.Tuple().FullName() }

// GemPath is the repository path of the archive.
func (s Spec) GemPath() string { return GemDirectory + s.FullName() + ".gem" }

func (s Spec) metadataKeys() []string { return slices.Sorted(maps.Keys(s.Metadata)) }

func (s Spec) RuntimeDependencies() []Dependency {
	var runtime []Dependency
	for _, dependency := range s.Dependencies {
		if dependency.Type == "runtime" {
			runtime = append(runtime, dependency)
		}
	}
	return runtime
}

// Valid checks a stored specification against the same rules as inspection.
func (s Spec) Valid() bool {
	if !ValidName(s.Name) || !ValidVersion(s.Version) || s.Platform != "" && (s.Platform == "ruby" || !platformPattern.MatchString(s.Platform)) ||
		s.SpecificationVersion < 1 || s.SpecificationVersion > 4 || !textField(s.Summary, 4096) || !textField(s.Description, 65536) ||
		!textField(s.Homepage, 2048) || len(s.RubyGemsVersion) > 64 || !versionPattern.MatchString(s.RubyGemsVersion) ||
		!s.RequiredRubyVersion.valid() || !s.RequiredRubyGemsVersion.valid() || len(s.Dependencies) > 256 || len(s.Metadata) > 64 ||
		!textList(s.Authors, 256, 512) || !textList(s.Email, 64, 512) || !textList(s.Licenses, 64, 128) || s.Date.IsZero() {
		return false
	}
	for key, value := range s.Metadata {
		if !textField(key, 128) || key == "" || !textField(value, 1024) {
			return false
		}
	}
	for _, dependency := range s.Dependencies {
		if !ValidName(dependency.Name) || dependency.Type != "runtime" && dependency.Type != "development" || !dependency.Requirement.valid() {
			return false
		}
	}
	return true
}

func textField(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func textList(values []string, count, limit int) bool {
	if len(values) > count {
		return false
	}
	for _, value := range values {
		if !textField(value, limit) {
			return false
		}
	}
	return true
}

// CompactInfoLine renders one version in the compact index info/NAME format.
// checksum is the sha256 hex of the .gem archive.
func (s Spec) CompactInfoLine(checksum string) string {
	var line strings.Builder
	line.WriteString(s.Version)
	if s.Platform != "" {
		line.WriteString("-" + s.Platform)
	}
	line.WriteString(" ")
	for index, dependency := range s.RuntimeDependencies() {
		if index > 0 {
			line.WriteString(",")
		}
		line.WriteString(dependency.Name + ":" + dependency.Requirement.join("&"))
	}
	line.WriteString("|checksum:" + checksum)
	if !s.RequiredRubyVersion.IsDefault() {
		line.WriteString(",ruby:" + s.RequiredRubyVersion.join("&"))
	}
	if !s.RequiredRubyGemsVersion.IsDefault() {
		line.WriteString(",rubygems:" + s.RequiredRubyGemsVersion.join("&"))
	}
	line.WriteString("\n")
	return line.String()
}

var allowedMembers = []string{"metadata.gz", "data.tar.gz", "checksums.yaml.gz", "metadata.gz.sig", "data.tar.gz.sig", "checksums.yaml.gz.sig"}

// Inspect reads a .gem archive within bounds. The outer tar must hold only the
// standard members; metadata.gz is decoded as plain YAML; data.tar.gz is read
// to its end so gzip and tar framing, sizes and member names are checked; any
// recorded SHA256 checksums must match. Nothing in the archive is executed.
func Inspect(ctx context.Context, archive io.Reader, size int64) (Spec, error) {
	spec, _, err := InspectSigned(ctx, archive, size)
	return spec, err
}

// Signed is what a gem carries for signature verification (ADR 0218): the
// gemspec's cert_chain in PEM, root first, the SHA-256 of each member other
// than a signature, and each signature by the member it signs.
type Signed struct {
	CertChain  []string
	Digests    map[string][]byte
	Signatures map[string][]byte
}

// IsSigned reports whether the gem carries any signature or chain.
func (s Signed) IsSigned() bool { return len(s.Signatures) > 0 || len(s.CertChain) > 0 }

// InspectSigned is Inspect that also returns what verifying the gem's
// signatures needs.
func InspectSigned(ctx context.Context, archive io.Reader, size int64) (Spec, Signed, error) {
	spec, signed, err := inspectGem(ctx, archive, size)
	if err != nil {
		return Spec{}, Signed{}, err
	}
	return spec, signed, nil
}

func inspectGem(ctx context.Context, archive io.Reader, size int64) (Spec, Signed, error) {
	signed := Signed{Digests: map[string][]byte{}, Signatures: map[string][]byte{}}
	if size < 512 || size > MaxGemBytes {
		return Spec{}, signed, ErrPackage
	}
	reader := tar.NewReader(io.LimitReader(archive, size))
	seen := map[string]bool{}
	sums := map[string]string{}
	var metadata, checksums []byte
	for {
		if err := ctx.Err(); err != nil {
			return Spec{}, signed, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || header.Typeflag != tar.TypeReg || !slices.Contains(allowedMembers, header.Name) || seen[header.Name] || header.Size > MaxGemBytes {
			return Spec{}, signed, ErrPackage
		}
		seen[header.Name] = true
		hash := crypt.SHA256()
		member := io.TeeReader(reader, hash)
		switch header.Name {
		case "metadata.gz":
			metadata, err = gunzip(member, maxSpecBytes)
		case "checksums.yaml.gz":
			checksums, err = gunzip(member, maxChecksumBytes)
		case "data.tar.gz":
			err = checkData(ctx, member)
		default:
			var signature []byte
			signature, err = io.ReadAll(io.LimitReader(member, 64<<10+1))
			if err == nil && (header.Size > 64<<10 || len(signature) > 64<<10) {
				err = ErrPackage
			}
			signed.Signatures[strings.TrimSuffix(header.Name, ".sig")] = signature
		}
		if err != nil {
			return Spec{}, signed, errors.Join(ErrPackage, err)
		}
		if _, err := io.Copy(hash, reader); err != nil {
			return Spec{}, signed, ErrPackage
		}
		sum := hash.Sum(nil)
		sums[header.Name] = hex.EncodeToString(sum)
		if !strings.HasSuffix(header.Name, ".sig") {
			signed.Digests[header.Name] = sum
		}
	}
	if metadata == nil || !seen["data.tar.gz"] {
		return Spec{}, signed, ErrPackage
	}
	if checksums != nil && !checksumsMatch(checksums, sums) {
		return Spec{}, signed, ErrPackage
	}
	spec, chain, err := parseSpec(metadata)
	if err != nil || len(chain) > maxCertChain {
		return Spec{}, signed, ErrPackage
	}
	signed.CertChain = chain
	return spec, signed, nil
}

func gunzip(r io.Reader, limit int64) ([]byte, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrPackage
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(z, 1)); err != nil {
		return nil, err
	}
	return data, z.Close()
}

// checkData reads the inner data archive. Member names must stay inside the
// gem; links, devices and other special entries are refused.
func checkData(ctx context.Context, r io.Reader) error {
	z, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	expanded := &countingReader{reader: z, limit: maxExpandedBytes}
	inner := tar.NewReader(expanded)
	names := map[string]bool{}
	for members := 0; ; members++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := inner.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || members >= maxMembers {
			return ErrPackage
		}
		name := strings.TrimPrefix(header.Name, "./")
		if header.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if name == "" || strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") ||
			!utf8.ValidString(name) || names[name] {
			return ErrPackage
		}
		names[name] = true
		switch header.Typeflag {
		case tar.TypeReg, tar.TypeDir:
		default:
			return ErrPackage
		}
		if _, err := io.Copy(io.Discard, inner); err != nil {
			return ErrPackage
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return err
	}
	return z.Close()
}

type countingReader struct {
	reader io.Reader
	read   int64
	limit  int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	if r.read > r.limit {
		return n, ErrPackage
	}
	return n, err
}

// checksumsMatch requires every SHA256 entry recorded for a present member to
// equal the member's digest. Other algorithms are left to the client.
func checksumsMatch(data []byte, sums map[string]string) bool {
	root, ok := plainDocument(data, map[string]bool{})
	if !ok || root.Kind != yaml.MappingNode {
		return false
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != "SHA256" {
			continue
		}
		entries := root.Content[index+1]
		if entries.Kind != yaml.MappingNode {
			return false
		}
		for entry := 0; entry+1 < len(entries.Content); entry += 2 {
			name, value := entries.Content[entry].Value, entries.Content[entry+1].Value
			if digest, present := sums[name]; present && digest != strings.ToLower(value) {
				return false
			}
		}
	}
	return true
}

var specTags = map[string]bool{
	"!ruby/object:Gem::Specification": true, "!ruby/object:Gem::Version": true,
	"!ruby/object:Gem::Requirement": true, "!ruby/object:Gem::Dependency": true,
}

// plainDocument decodes one YAML document without aliases, anchors or merge
// keys, allowing only core tags and the listed local tags.
func plainDocument(data []byte, tags map[string]bool) (*yaml.Node, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return nil, false
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	nodes := 0
	if !plainTree(document.Content[0], tags, 0, &nodes) {
		return nil, false
	}
	return document.Content[0], true
}

func plainTree(node *yaml.Node, tags map[string]bool, depth int, nodes *int) bool {
	*nodes++
	if depth > 16 || *nodes > 100000 || node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	switch node.Tag {
	case "!!str", "!!int", "!!bool", "!!null", "!!seq", "!!map", "!!timestamp", "!!float":
	default:
		if !tags[node.Tag] {
			return false
		}
	}
	for _, child := range node.Content {
		if !plainTree(child, tags, depth+1, nodes) {
			return false
		}
	}
	return true
}

type yamlVersion struct {
	Version string `yaml:"version"`
}

type yamlRequirement struct {
	Requirements [][2]yaml.Node `yaml:"requirements"`
}

type yamlDependency struct {
	Name        string          `yaml:"name"`
	Requirement yamlRequirement `yaml:"requirement"`
	Type        string          `yaml:"type"`
}

type yamlSpec struct {
	Name                    string            `yaml:"name"`
	Version                 yamlVersion       `yaml:"version"`
	Platform                yaml.Node         `yaml:"platform"`
	Authors                 []string          `yaml:"authors"`
	Email                   yaml.Node         `yaml:"email"`
	Date                    string            `yaml:"date"`
	Dependencies            []yamlDependency  `yaml:"dependencies"`
	Description             string            `yaml:"description"`
	Homepage                string            `yaml:"homepage"`
	Licenses                []string          `yaml:"licenses"`
	Metadata                map[string]string `yaml:"metadata"`
	RequiredRubyVersion     yamlRequirement   `yaml:"required_ruby_version"`
	RequiredRubyGemsVersion yamlRequirement   `yaml:"required_rubygems_version"`
	RubyGemsVersion         string            `yaml:"rubygems_version"`
	SpecificationVersion    int               `yaml:"specification_version"`
	Summary                 string            `yaml:"summary"`
	CertChain               []string          `yaml:"cert_chain"`
}

var datePattern = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[ T].*)?$`)

// maxCertChain bounds a gemspec's cert_chain, as signature verification
// does.
const maxCertChain = 8

// ParseSpec decodes the YAML specification from metadata.gz.
func ParseSpec(data []byte) (Spec, error) {
	spec, _, err := parseSpec(data)
	return spec, err
}

// parseSpec decodes the specification and its cert_chain.
func parseSpec(data []byte) (Spec, []string, error) {
	spec, raw, err := decodeSpec(data)
	if err != nil {
		return Spec{}, nil, err
	}
	return spec, raw.CertChain, nil
}

func decodeSpec(data []byte) (Spec, yamlSpec, error) {
	root, ok := plainDocument(data, specTags)
	if !ok || root.Kind != yaml.MappingNode || root.Tag != "!ruby/object:Gem::Specification" {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	var raw yamlSpec
	if err := root.Decode(&raw); err != nil {
		return Spec{}, yamlSpec{}, errors.Join(ErrPackage, err)
	}
	spec := Spec{Name: raw.Name, Version: raw.Version.Version, Authors: raw.Authors, Description: raw.Description, Homepage: raw.Homepage,
		Licenses: raw.Licenses, Metadata: raw.Metadata, RubyGemsVersion: raw.RubyGemsVersion, SpecificationVersion: raw.SpecificationVersion,
		Summary: raw.Summary}
	if spec.Authors == nil {
		spec.Authors = []string{}
	}
	if spec.Licenses == nil {
		spec.Licenses = []string{}
	}
	switch {
	case raw.Platform.Kind == 0 || raw.Platform.Kind == yaml.ScalarNode && raw.Platform.Tag == "!!null":
	case raw.Platform.Kind == yaml.ScalarNode && raw.Platform.Tag == "!!str":
		if raw.Platform.Value != "ruby" {
			spec.Platform = raw.Platform.Value
		}
	default:
		return Spec{}, yamlSpec{}, ErrPackage
	}
	switch {
	case raw.Email.Kind == 0 || raw.Email.Tag == "!!null":
	case raw.Email.Kind == yaml.ScalarNode:
		spec.Email = []string{raw.Email.Value}
	case raw.Email.Kind == yaml.SequenceNode:
		if err := raw.Email.Decode(&spec.Email); err != nil {
			return Spec{}, yamlSpec{}, ErrPackage
		}
	default:
		return Spec{}, yamlSpec{}, ErrPackage
	}
	match := datePattern.FindStringSubmatch(raw.Date)
	if match == nil {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	date, err := time.Parse("2006-01-02", match[1]+"-"+match[2]+"-"+match[3])
	if err != nil {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	spec.Date = date
	if spec.RequiredRubyVersion, ok = requirement(raw.RequiredRubyVersion); !ok {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	if spec.RequiredRubyGemsVersion, ok = requirement(raw.RequiredRubyGemsVersion); !ok {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	spec.Dependencies = []Dependency{}
	for _, dependency := range raw.Dependencies {
		parsed, ok := requirement(dependency.Requirement)
		if !ok || !strings.HasPrefix(dependency.Type, ":") {
			return Spec{}, yamlSpec{}, ErrPackage
		}
		spec.Dependencies = append(spec.Dependencies, Dependency{Name: dependency.Name, Type: strings.TrimPrefix(dependency.Type, ":"), Requirement: parsed})
	}
	if !spec.Valid() {
		return Spec{}, yamlSpec{}, ErrPackage
	}
	return spec, raw, nil
}

func requirement(raw yamlRequirement) (Requirement, bool) {
	out := Requirement{}
	for _, pair := range raw.Requirements {
		var version yamlVersion
		if pair[0].Kind != yaml.ScalarNode || pair[1].Tag != "!ruby/object:Gem::Version" || pair[1].Decode(&version) != nil {
			return nil, false
		}
		out = append(out, Constraint{Op: pair[0].Value, Version: version.Version})
	}
	if len(out) == 0 {
		out = DefaultRequirement()
	}
	return out, out.valid()
}
