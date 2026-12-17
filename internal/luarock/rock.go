// SPDX-License-Identifier: BUSL-1.1

// Package luarock reads LuaRocks packages without running Lua: rock names
// and versions, the literal package and version of a rockspec, bounded
// inspection of a source rock, and the Lua text of a repository manifest.
package luarock

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxRockspecBytes       = 128 << 10
	MaxRockBytes     int64 = 64 << 20
	maxExpandedBytes       = 256 << 20
	maxRockEntries         = 20000
)

var ErrRock = errors.New("invalid or unsupported LuaRocks package")

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.+-]{0,63}$`)
var versionPattern = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9a-z]+){0,7}|scm|dev)-[0-9]{1,6}$`)

func ValidName(name string) bool { return namePattern.MatchString(name) }
func ValidVersion(version string) bool {
	return len(version) <= 64 && versionPattern.MatchString(version)
}

// Arches a repository serves: the rockspec, the source rock, and binary
// rocks: ArchAll for pure Lua, or a platform such as linux-x86_64.
const (
	ArchRockspec = "rockspec"
	ArchSource   = "src"
	ArchAll      = "all"
)

var binaryArch = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}-[a-z0-9_]{1,16}$`)

// ValidBinaryArch reports the arch of a binary rock: "all" for pure Lua, or
// a LuaRocks platform PLATFORM-PROCESSOR such as macosx-aarch64.
func ValidBinaryArch(arch string) bool { return arch == ArchAll || binaryArch.MatchString(arch) }

// FileName is the repository file of one rock version and arch.
func FileName(name, version, arch string) string {
	if arch == ArchRockspec {
		return name + "-" + version + ".rockspec"
	}
	return name + "-" + version + "." + arch + ".rock"
}

// ParseFileName splits NAME-VERSION-REVISION.rockspec, .src.rock or a binary
// rock's .ARCH.rock. Names may contain dashes, so the version is the last two
// dash-separated fields; an arch holds no dot.
func ParseFileName(file string) (string, string, string, bool) {
	stem, arch := "", ""
	switch {
	case strings.HasSuffix(file, ".rockspec"):
		stem, arch = strings.TrimSuffix(file, ".rockspec"), ArchRockspec
	case strings.HasSuffix(file, ".rock"):
		rest := strings.TrimSuffix(file, ".rock")
		dot := strings.LastIndexByte(rest, '.')
		if dot < 1 {
			return "", "", "", false
		}
		stem, arch = rest[:dot], rest[dot+1:]
		if arch != ArchSource && !ValidBinaryArch(arch) {
			return "", "", "", false
		}
	default:
		return "", "", "", false
	}
	revision := strings.LastIndexByte(stem, '-')
	if revision < 1 {
		return "", "", "", false
	}
	cut := strings.LastIndexByte(stem[:revision], '-')
	if cut < 1 {
		return "", "", "", false
	}
	name, version := stem[:cut], stem[cut+1:]
	return name, version, arch, ValidName(name) && ValidVersion(version)
}

// Rockspec is the identity a rockspec declares.
type Rockspec struct {
	Package, Version string
}

// ParseRockspec reads the literal top-level package and version assignments
// of a rockspec without executing it. Each must appear exactly once at the
// top level as NAME = "literal", not concatenated, escaped or computed, and
// neither name may be assigned or declared any other way.
func ParseRockspec(data []byte) (Rockspec, error) {
	if len(data) == 0 || len(data) > MaxRockspecBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Rockspec{}, ErrRock
	}
	tokens, err := lex(string(data))
	if err != nil {
		return Rockspec{}, err
	}
	values := map[string][]string{}
	depth := 0
	for n, t := range tokens {
		switch t.kind {
		case tokenPunct:
			switch t.text {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
				if depth < 0 {
					return Rockspec{}, ErrRock
				}
			}
		case tokenName:
			if depth == 0 && controlFlow[t.text] {
				// Rockspecs are declarative; control flow could hide an assignment.
				return Rockspec{}, ErrRock
			}
			if t.text != "package" && t.text != "version" {
				continue
			}
			previous := token{}
			if n > 0 {
				previous = tokens[n-1]
			}
			if previous.kind == tokenPunct && (previous.text == "." || previous.text == ":") {
				continue
			}
			if depth != 0 {
				if previous.kind == tokenPunct && (previous.text == "{" || previous.text == ",") && n+1 < len(tokens) && tokens[n+1].text == "=" {
					continue // a field in a table constructor, such as dependencies.
				}
				return Rockspec{}, ErrRock
			}
			if n+3 > len(tokens) || tokens[n+1].text != "=" || tokens[n+2].kind != tokenString ||
				n+3 < len(tokens) && (tokens[n+3].text == ".." || tokens[n+3].text == "," || tokens[n+3].text == "[" || tokens[n+3].text == "(" || tokens[n+3].text == ":") ||
				previous.kind == tokenName && previous.text == "local" {
				return Rockspec{}, ErrRock
			}
			values[t.text] = append(values[t.text], tokens[n+2].text)
		}
	}
	if depth != 0 || len(values["package"]) != 1 || len(values["version"]) != 1 {
		return Rockspec{}, ErrRock
	}
	spec := Rockspec{Package: strings.ToLower(values["package"][0]), Version: values["version"][0]}
	if !ValidName(spec.Package) || !ValidVersion(spec.Version) {
		return Rockspec{}, ErrRock
	}
	return spec, nil
}

var controlFlow = map[string]bool{"if": true, "function": true, "for": true, "while": true, "repeat": true, "do": true, "goto": true, "return": true}

type tokenKind int

const (
	tokenName tokenKind = iota + 1
	tokenString
	tokenNumber
	tokenPunct
)

type token struct {
	kind tokenKind
	text string
}

// lex splits Lua source into names, string literals, numbers and
// punctuation. Escaped short strings are refused: the identity fields never
// need them, and refusing keeps the decoded value unambiguous.
func lex(src string) ([]token, error) {
	var out []token
	sc := scanner{src: src}
	for {
		if len(out) > 100000 {
			return nil, ErrRock
		}
		t, ok, err := sc.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return out, nil
		}
		out = append(out, t)
	}
}

// scanner reads one token at a time, so a large manifest is parsed without
// holding every token.
type scanner struct {
	src string
	i   int
}

// next returns the next token, or false at the end of the source.
func (sc *scanner) next() (token, bool, error) {
	src := sc.src
	for sc.i < len(src) {
		i := sc.i
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			sc.i++
		case strings.HasPrefix(src[i:], "--"):
			i += 2
			if level, ok := longBracket(src[i:]); ok {
				end := strings.Index(src[i+level+2:], "]"+strings.Repeat("=", level)+"]")
				if end < 0 {
					return token{}, false, ErrRock
				}
				sc.i = i + level + 2 + end + level + 2
				continue
			}
			for i < len(src) && src[i] != '\n' {
				i++
			}
			sc.i = i
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\\' || src[j] == '\n' {
					return token{}, false, ErrRock
				}
				j++
			}
			if j >= len(src) {
				return token{}, false, ErrRock
			}
			sc.i = j + 1
			return token{tokenString, src[i+1 : j]}, true, nil
		case c == '[':
			if level, ok := longBracket(src[i:]); ok {
				body := src[i+level+2:]
				end := strings.Index(body, "]"+strings.Repeat("=", level)+"]")
				if end < 0 {
					return token{}, false, ErrRock
				}
				sc.i = i + level + 2 + end + level + 2
				return token{tokenString, strings.TrimPrefix(body[:end], "\n")}, true, nil
			}
			sc.i++
			return token{tokenPunct, "["}, true, nil
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			sc.i = j
			return token{tokenName, src[i:j]}, true, nil
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] == '.' || src[j] == '_') {
				j++
			}
			sc.i = j
			return token{tokenNumber, src[i:j]}, true, nil
		case strings.HasPrefix(src[i:], ".."):
			text := ".."
			if strings.HasPrefix(src[i:], "...") {
				text = "..."
			}
			sc.i += len(text)
			return token{tokenPunct, text}, true, nil
		case strings.ContainsRune("=~<>", rune(c)) && i+1 < len(src) && src[i+1] == '=', c == ':' && i+1 < len(src) && src[i+1] == ':':
			sc.i += 2
			return token{tokenPunct, src[i : i+2]}, true, nil
		case strings.ContainsRune("{}()],;.:+-*/%^#&|<>=~", rune(c)):
			sc.i++
			return token{tokenPunct, string(c)}, true, nil
		default:
			return token{}, false, ErrRock
		}
	}
	return token{}, false, nil
}

// longBracket reports the level of a long bracket opening [[ or [==[.
func longBracket(s string) (int, bool) {
	if !strings.HasPrefix(s, "[") {
		return 0, false
	}
	level := 0
	for level+1 < len(s) && s[level+1] == '=' {
		level++
	}
	return level, level+1 < len(s) && s[level+1] == '['
}

// InspectSourceRock checks a source or binary rock as a zip without
// extracting it: a bounded set of regular files and directories with
// contained, distinct names, holding exactly the given rockspec at its root.
// luarocks pack copies the installed rockspec unchanged into a binary rock.
func InspectSourceRock(r io.ReaderAt, size int64, name, version string, rockspec []byte) error {
	if size < 22 || size > MaxRockBytes {
		return ErrRock
	}
	archive, err := zip.NewReader(r, size)
	if err != nil || len(archive.File) == 0 || len(archive.File) > maxRockEntries {
		return ErrRock
	}
	var expanded uint64
	names := map[string]bool{}
	found := false
	for _, f := range archive.File {
		entry := f.Name
		mode := f.Mode()
		trimmed := strings.TrimSuffix(entry, "/")
		if trimmed == "" || len(entry) > 1024 || path.Clean(trimmed) != trimmed || path.IsAbs(trimmed) || trimmed == ".." ||
			strings.HasPrefix(trimmed, "../") || strings.ContainsAny(entry, "\\\x00") || !utf8.ValidString(entry) ||
			names[strings.ToLower(trimmed)] || mode&^0o777 != 0 && !mode.IsDir() || mode.IsDir() != strings.HasSuffix(entry, "/") {
			return ErrRock
		}
		names[strings.ToLower(trimmed)] = true
		expanded += f.UncompressedSize64
		if expanded > maxExpandedBytes {
			return ErrRock
		}
		if entry != FileName(name, version, ArchRockspec) {
			continue
		}
		if f.UncompressedSize64 > MaxRockspecBytes {
			return ErrRock
		}
		opened, err := f.Open()
		if err != nil {
			return ErrRock
		}
		body, err := io.ReadAll(io.LimitReader(opened, MaxRockspecBytes+1))
		opened.Close()
		if err != nil || !bytes.Equal(body, rockspec) {
			return ErrRock
		}
		found = true
	}
	if !found {
		return ErrRock
	}
	return nil
}

// RootRockspecs lists the rockspec file names at the root of a source rock,
// so a server can find which version a rock claims before inspecting it.
func RootRockspecs(r io.ReaderAt, size int64) ([]string, error) {
	if size < 22 || size > MaxRockBytes {
		return nil, ErrRock
	}
	archive, err := zip.NewReader(r, size)
	if err != nil || len(archive.File) > maxRockEntries {
		return nil, ErrRock
	}
	var out []string
	for _, f := range archive.File {
		if _, _, arch, ok := ParseFileName(f.Name); ok && arch == ArchRockspec && !strings.Contains(f.Name, "/") {
			out = append(out, f.Name)
		}
	}
	return out, nil
}

// Manifest renders a repository manifest as Lua text: every name maps each
// version to the arches present for it. Names and versions are validated, so
// quoting never needs an escape; the function still refuses anything else.
func Manifest(rocks map[string]map[string][]string) (string, error) {
	var b strings.Builder
	b.WriteString("commands = {}\nmodules = {}\nrepository = {\n")
	names := make([]string, 0, len(rocks))
	for name := range rocks {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !ValidName(name) {
			return "", ErrRock
		}
		b.WriteString("   [" + strconv.Quote(name) + "] = {\n")
		versions := make([]string, 0, len(rocks[name]))
		for version := range rocks[name] {
			versions = append(versions, version)
		}
		slices.Sort(versions)
		for _, version := range versions {
			if !ValidVersion(version) {
				return "", ErrRock
			}
			b.WriteString("      [" + strconv.Quote(version) + "] = {\n")
			arches := slices.Clone(rocks[name][version])
			slices.Sort(arches)
			for _, arch := range slices.Compact(arches) {
				if arch != ArchRockspec && arch != ArchSource && !ValidBinaryArch(arch) {
					return "", ErrRock
				}
				b.WriteString("         {\n            arch = " + strconv.Quote(arch) + "\n         },\n")
			}
			b.WriteString("      },\n")
		}
		b.WriteString("   },\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}
