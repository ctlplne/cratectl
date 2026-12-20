// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"bufio"
	"bytes"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds for an upstream compact index: one info/NAME file, the versions it
// may carry, the versions index and one of its lines.
const (
	MaxInfoBytes         = 8 << 20
	MaxInfoVersions      = 10000
	MaxVersionsBytes     = 64 << 20
	maxVersionsLineBytes = 1 << 20
	maxInfoDependencies  = 256
)

var checksumPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// InfoEntry is one release in an upstream info/NAME file: its version and
// platform, runtime dependencies, Ruby and RubyGems requirements and the
// SHA-256 of its .gem archive.
type InfoEntry struct {
	Version          string       `json:"version"`
	Platform         string       `json:"platform,omitempty"`
	Dependencies     []Dependency `json:"dependencies"`
	RequiredRuby     Requirement  `json:"required_ruby_version"`
	RequiredRubyGems Requirement  `json:"required_rubygems_version"`
	Checksum         string       `json:"checksum"`
	// CreatedAt is when the upstream says it published the release, as
	// rubygems.org states it in each info line (RFC 3339). It does not take
	// part in resolution and is passed on as stated.
	CreatedAt string `json:"created_at,omitempty"`
}

// validCreatedAt checks an info line's created_at: an RFC 3339 time.
func validCreatedAt(value string) bool {
	_, err := time.Parse(time.RFC3339, value)
	return err == nil && len(value) <= 40
}

// Tuple identifies the release the entry describes.
func (e InfoEntry) Tuple(name string) NameTuple {
	return NameTuple{Name: name, Version: e.Version, Platform: e.Platform}
}

// Spec is the part of a specification the entry carries, enough to render
// compact index and dependency API answers.
func (e InfoEntry) Spec(name string) Spec {
	return Spec{Name: name, Version: e.Version, Platform: e.Platform, Dependencies: slices.Clone(e.Dependencies),
		RequiredRubyVersion: slices.Clone(e.RequiredRuby), RequiredRubyGemsVersion: slices.Clone(e.RequiredRubyGems)}
}

// Valid checks a stored entry against the parsing rules.
func (e InfoEntry) Valid() bool {
	if !ValidVersion(e.Version) || e.Platform != "" && (e.Platform == "ruby" || !platformPattern.MatchString(e.Platform)) ||
		!checksumPattern.MatchString(e.Checksum) || !e.RequiredRuby.valid() || !e.RequiredRubyGems.valid() ||
		len(e.Dependencies) > maxInfoDependencies || e.CreatedAt != "" && !validCreatedAt(e.CreatedAt) {
		return false
	}
	for _, dependency := range e.Dependencies {
		if !ValidName(dependency.Name) || dependency.Type != "runtime" || !dependency.Requirement.valid() || len(dependency.Requirement) == 0 {
			return false
		}
	}
	return true
}

// Binds reports whether an inspected archive is the release the entry
// advertised: the same identity, runtime dependencies and Ruby and RubyGems
// requirements. Constraint order within a requirement does not matter.
func (e InfoEntry) Binds(spec Spec, name string) bool {
	if spec.Name != name || spec.Version != e.Version || spec.Platform != e.Platform ||
		canonicalRequirement(spec.RequiredRubyVersion) != canonicalRequirement(e.RequiredRuby) ||
		canonicalRequirement(spec.RequiredRubyGemsVersion) != canonicalRequirement(e.RequiredRubyGems) {
		return false
	}
	return canonicalDependencies(spec.RuntimeDependencies()) == canonicalDependencies(e.Dependencies)
}

func canonicalRequirement(r Requirement) string {
	if r.IsDefault() {
		return ">= 0"
	}
	parts := make([]string, len(r))
	for index, constraint := range r {
		parts[index] = constraint.Op + " " + constraint.Version
	}
	slices.Sort(parts)
	return strings.Join(parts, "&")
}

func canonicalDependencies(dependencies []Dependency) string {
	parts := make([]string, len(dependencies))
	for index, dependency := range dependencies {
		parts[index] = dependency.Name + ":" + canonicalRequirement(dependency.Requirement)
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

// ParseInfo decodes an upstream info/NAME file. Lines before "---" are a
// preamble; each later line is one release. A line that is malformed, names
// a release twice or lacks a SHA-256 checksum is skipped, so it is never
// advertised. A file that is not UTF-8 text, or holds more than limit
// releases, is refused.
func ParseInfo(data []byte, limit int) ([]InfoEntry, error) {
	if len(data) > MaxInfoBytes || limit < 1 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrPackage
	}
	lines := strings.Split(string(data), "\n")
	if header := slices.Index(lines, "---"); header >= 0 {
		lines = lines[header+1:]
	}
	seen := map[string]bool{}
	var out []InfoEntry
	for _, line := range lines {
		if line == "" {
			continue
		}
		if len(out) == min(limit, MaxInfoVersions) {
			return nil, ErrPackage
		}
		entry, ok := parseInfoLine(line)
		key := entry.Version + "-" + entry.Platform
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, entry)
	}
	return out, nil
}

func parseInfoLine(line string) (InfoEntry, bool) {
	release, attributes, found := strings.Cut(line, "|")
	if !found {
		return InfoEntry{}, false
	}
	identity, dependencies, _ := strings.Cut(release, " ")
	version, platform, _ := strings.Cut(identity, "-")
	entry := InfoEntry{Version: version, Platform: platform, Dependencies: []Dependency{}}
	if dependencies != "" {
		for item := range strings.SplitSeq(dependencies, ",") {
			name, requirement, found := strings.Cut(item, ":")
			parsed, ok := parseRequirement(requirement)
			if !found || !ok || !ValidName(name) {
				return InfoEntry{}, false
			}
			entry.Dependencies = append(entry.Dependencies, Dependency{Name: name, Type: "runtime", Requirement: parsed})
		}
	}
	keys := map[string]bool{}
	for item := range strings.SplitSeq(attributes, ",") {
		key, value, found := strings.Cut(item, ":")
		if !found || keys[key] {
			return InfoEntry{}, false
		}
		keys[key] = true
		switch key {
		case "checksum":
			entry.Checksum = value
		case "ruby", "rubygems":
			parsed, ok := parseRequirement(value)
			if !ok {
				return InfoEntry{}, false
			}
			if key == "ruby" {
				entry.RequiredRuby = parsed
			} else {
				entry.RequiredRubyGems = parsed
			}
		case "created_at":
			// rubygems.org states each release's publication time.
			if !validCreatedAt(value) {
				return InfoEntry{}, false
			}
			entry.CreatedAt = value
		default:
			// An unknown attribute could change resolution, so the release
			// is not advertised.
			return InfoEntry{}, false
		}
	}
	if entry.RequiredRuby.IsDefault() {
		entry.RequiredRuby = nil
	}
	if entry.RequiredRubyGems.IsDefault() {
		entry.RequiredRubyGems = nil
	}
	return entry, entry.Valid()
}

// parseRequirement reads constraints joined by "&", each an operator, a space
// and a version.
func parseRequirement(value string) (Requirement, bool) {
	var out Requirement
	for part := range strings.SplitSeq(value, "&") {
		op, version, found := strings.Cut(strings.TrimSpace(part), " ")
		if !found {
			return nil, false
		}
		out = append(out, Constraint{Op: op, Version: version})
	}
	return out, len(out) > 0 && out.valid()
}

// InfoFile renders a compact index info/NAME file for entries in order. The
// preamble line before "---" makes it differ from the upstream file, so a
// client never takes an upstream checksum in the versions index as proof
// that its cached copy of this file is current.
func InfoFile(name, preamble string, entries []InfoEntry) string {
	var body strings.Builder
	body.WriteString(preamble + "\n---\n")
	for _, entry := range entries {
		line := entry.Spec(name).CompactInfoLine(entry.Checksum)
		if entry.CreatedAt != "" {
			line = strings.TrimSuffix(line, "\n") + ",created_at:" + entry.CreatedAt + "\n"
		}
		body.WriteString(line)
	}
	return body.String()
}

// CheckVersionsIndex reads an upstream versions index to its end without
// keeping it. It must be UTF-8 text with a "---" header line, bounded lines
// and, after the header, lines of a name, a version list and an MD5 info
// checksum separated by single spaces. It returns the number of gem lines.
func CheckVersionsIndex(r io.Reader) (int, error) {
	scanner := bufio.NewScanner(io.LimitReader(r, MaxVersionsBytes+1))
	scanner.Buffer(make([]byte, 0, 64<<10), maxVersionsLineBytes)
	// Split on LF only, so a CR stays in the line and is refused.
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if index := bytes.IndexByte(data, '\n'); index >= 0 {
			return index + 1, data[:index], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	var total int64
	header, count := false, 0
	for scanner.Scan() {
		line := scanner.Bytes()
		total += int64(len(line)) + 1
		if total > MaxVersionsBytes+1 || !utf8.Valid(line) || bytes.IndexByte(line, 0) >= 0 || bytes.IndexByte(line, '\r') >= 0 {
			return 0, ErrPackage
		}
		if !header {
			header = string(line) == "---"
			continue
		}
		fields := strings.Split(string(line), " ")
		if len(line) == 0 {
			continue
		}
		if len(fields) != 3 || fields[0] == "" || fields[1] == "" || len(fields[2]) != 32 {
			return 0, ErrPackage
		}
		count++
	}
	if scanner.Err() != nil || !header {
		return 0, ErrPackage
	}
	return count, nil
}

// FilterVersionsIndex copies the lines of a checked versions index whose gem
// name keep accepts to out, and with header also the lines up to and
// including its "---" separator. It reads one bounded line at a time.
func FilterVersionsIndex(r io.Reader, out io.Writer, header bool, keep func(name string) bool) error {
	scanner := bufio.NewScanner(io.LimitReader(r, MaxVersionsBytes+1))
	scanner.Buffer(make([]byte, 0, 64<<10), maxVersionsLineBytes)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if index := bytes.IndexByte(data, '\n'); index >= 0 {
			return index + 1, data[:index], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	body := false
	for scanner.Scan() {
		line := scanner.Bytes()
		if !body {
			body = string(line) == "---"
			if header {
				if _, err := out.Write(append(line, '\n')); err != nil {
					return err
				}
			}
			continue
		}
		name, _, ok := bytes.Cut(line, []byte{' '})
		if !ok || !keep(string(name)) {
			continue
		}
		if _, err := out.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil || !body {
		return ErrPackage
	}
	return nil
}

// WithholdVersionsIndex copies a checked versions index to out without the
// releases withheld names for each gem, keyed VERSION or VERSION-PLATFORM:
// they leave each line of that gem, and a line left with no releases is
// dropped. Yank markers (-VERSION) and every other line pass unchanged. It
// reads one bounded line at a time.
func WithholdVersionsIndex(r io.Reader, out io.Writer, withheld map[string]map[string]bool) error {
	scanner := bufio.NewScanner(io.LimitReader(r, MaxVersionsBytes+1))
	scanner.Buffer(make([]byte, 0, 64<<10), maxVersionsLineBytes)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if index := bytes.IndexByte(data, '\n'); index >= 0 {
			return index + 1, data[:index], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	body := false
	for scanner.Scan() {
		line := scanner.Bytes()
		if !body {
			body = string(line) == "---"
		} else if fields := strings.Split(string(line), " "); len(fields) == 3 && withheld[fields[0]] != nil {
			kept := []string{}
			for _, release := range strings.Split(fields[1], ",") {
				if !withheld[fields[0]][release] {
					kept = append(kept, release)
				}
			}
			if len(kept) == 0 {
				continue
			}
			line = []byte(fields[0] + " " + strings.Join(kept, ",") + " " + fields[2])
		}
		if _, err := out.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil || !body {
		return ErrPackage
	}
	return nil
}

// ArchiveCandidates reads a .gem file name the way RubyGems builds it,
// NAME-VERSION or NAME-VERSION-PLATFORM. Names may contain '-', so every
// split whose remainder starts with a valid version is a candidate.
func ArchiveCandidates(file string) []NameTuple {
	full, ok := strings.CutSuffix(file, ".gem")
	if !ok || strings.Contains(full, "/") || len(full) > 300 {
		return nil
	}
	var out []NameTuple
	for index := 0; index < len(full) && len(out) < 4; index++ {
		if full[index] != '-' {
			continue
		}
		name, rest := full[:index], full[index+1:]
		version, platform, _ := strings.Cut(rest, "-")
		if !ValidName(name) || !ValidVersion(version) || platform != "" && (platform == "ruby" || !platformPattern.MatchString(platform)) {
			continue
		}
		out = append(out, NameTuple{Name: name, Version: version, Platform: platform})
	}
	return out
}

// PinnedPath locates a proxied archive by the SHA-256 its info line
// advertised: sha256/DIGEST/NAME/FULL_NAME.gem.
func PinnedPath(tuple NameTuple, digest string) string {
	return "sha256/" + digest + "/" + tuple.Name + "/" + tuple.FullName() + ".gem"
}

// ParsePinnedPath reverses PinnedPath for a canonical locator.
func ParsePinnedPath(p string) (NameTuple, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0] != "sha256" || !checksumPattern.MatchString(parts[1]) || !ValidName(parts[2]) {
		return NameTuple{}, "", false
	}
	rest, ok := strings.CutPrefix(parts[3], parts[2]+"-")
	if !ok {
		return NameTuple{}, "", false
	}
	rest, ok = strings.CutSuffix(rest, ".gem")
	version, platform, _ := strings.Cut(rest, "-")
	tuple := NameTuple{Name: parts[2], Version: version, Platform: platform}
	if !ok || !ValidVersion(version) || platform != "" && (platform == "ruby" || !platformPattern.MatchString(platform)) ||
		PinnedPath(tuple, parts[1]) != p {
		return NameTuple{}, "", false
	}
	return tuple, parts[1], true
}
