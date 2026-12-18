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

// ParseRockspec reads the package and version a rockspec declares without
// executing it. Each must be assigned exactly once, at the top level, from a
// constant expression: string or integer literals; top-level locals assigned
// once from constant expressions and never assigned or declared again;
// concatenation with ..; and ("FORMAT"):format(...) or string.format(...)
// with %s, %d and %%. Top-level control flow is allowed when it assigns
// neither name nor anything they depend on; goto, labels and a top-level
// return are refused, as are escaped strings. An identity that is computed
// at all is refused when the rockspec redefines string or names functions
// that could change assignment or string formatting (load, rawset,
// setmetatable, debug, _ENV and the like).
func ParseRockspec(data []byte) (Rockspec, error) {
	if len(data) == 0 || len(data) > MaxRockspecBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Rockspec{}, ErrRock
	}
	tokens, err := lex(string(data))
	if err != nil {
		return Rockspec{}, err
	}
	r := rockspecReader{tokens: tokens, locals: map[string]constValue{}, declared: map[string]int{}, poisoned: map[string]bool{},
		assigned: map[string][]constValue{}}
	return r.read()
}

// constValue is a constant string and the names it was computed from.
type constValue struct {
	text string
	deps []string
}

type rockspecReader struct {
	tokens   []token
	locals   map[string]constValue
	declared map[string]int
	poisoned map[string]bool
	assigned map[string][]constValue
	risky    bool
}

// riskyNames could change what an assignment or a format call does at run
// time without assigning the names this reader tracks.
var riskyNames = map[string]bool{"load": true, "loadstring": true, "loadfile": true, "dofile": true, "require": true, "rawset": true,
	"rawget": true, "setmetatable": true, "getmetatable": true, "setfenv": true, "getfenv": true, "debug": true, "_ENV": true, "_G": true}

func (r *rockspecReader) at(n int) token {
	if n < 0 || n >= len(r.tokens) {
		return token{}
	}
	return r.tokens[n]
}

func (r *rockspecReader) read() (Rockspec, error) {
	bracket, block := 0, 0
	for n := 0; n < len(r.tokens); n++ {
		t, prev, next := r.at(n), r.at(n-1), r.at(n+1)
		if t.kind == tokenPunct {
			switch t.text {
			case "{", "(", "[":
				bracket++
			case "}", ")", "]":
				if bracket--; bracket < 0 {
					return Rockspec{}, ErrRock
				}
			case "::":
				return Rockspec{}, ErrRock
			}
			continue
		}
		if t.kind != tokenName {
			continue
		}
		field := prev.kind == tokenPunct && (prev.text == "." || prev.text == ":")
		if riskyNames[t.text] {
			r.risky = true
		}
		switch t.text {
		case "goto":
			return Rockspec{}, ErrRock
		case "return":
			if block == 0 && bracket == 0 {
				return Rockspec{}, ErrRock
			}
		case "function", "if", "do", "repeat":
			block++
		case "end", "until":
			if block--; block < 0 {
				return Rockspec{}, ErrRock
			}
		}
		// string.format = ..., string["format"] = ... and the like redefine
		// what format calls do.
		if t.text == "string" && !field && (next.text == "[" || next.text == "." && r.at(n+3).text == "=") {
			r.poisoned["string"] = true
		}
		if t.text == "local" {
			if next.kind == tokenName && next.text == "function" {
				if name := r.at(n + 2); name.kind == tokenName {
					r.declare(name.text)
				}
				continue
			}
			var names []string
			m := n + 1
			for r.at(m).kind == tokenName {
				names = append(names, r.at(m).text)
				if r.at(m+1).text != "," {
					m++
					break
				}
				m += 2
			}
			for _, name := range names {
				if name == "package" || name == "version" {
					return Rockspec{}, ErrRock
				}
				r.declare(name)
			}
			if len(names) == 1 && r.at(m).text == "=" && block == 0 && bracket == 0 && r.declared[names[0]] == 1 {
				if v, end, ok := r.expr(m+1, false); ok {
					r.locals[names[0]] = v
					n = end - 1
					continue
				}
			}
			for _, name := range names {
				r.poisoned[name] = true
			}
			n = m - 1
			continue
		}
		if field {
			continue
		}
		// Part of a multiple assignment or a for-loop's names.
		if bracket == 0 && (next.text == "," || prev.text == ",") {
			if t.text == "package" || t.text == "version" {
				return Rockspec{}, ErrRock
			}
			r.poisoned[t.text] = true
			continue
		}
		if next.kind != tokenPunct || next.text != "=" {
			continue
		}
		if bracket > 0 && prev.kind == tokenPunct && (prev.text == "{" || prev.text == ",") {
			continue // a field in a table constructor, such as dependencies.
		}
		if t.text != "package" && t.text != "version" {
			r.poisoned[t.text] = true
			continue
		}
		if block != 0 || bracket != 0 {
			return Rockspec{}, ErrRock
		}
		v, end, ok := r.expr(n+2, false)
		if !ok {
			return Rockspec{}, ErrRock
		}
		r.assigned[t.text] = append(r.assigned[t.text], v)
		n = end - 1
	}
	if bracket != 0 || block != 0 || len(r.assigned["package"]) != 1 || len(r.assigned["version"]) != 1 {
		return Rockspec{}, ErrRock
	}
	for _, v := range []constValue{r.assigned["package"][0], r.assigned["version"][0]} {
		if len(v.deps) > 0 && r.risky {
			return Rockspec{}, ErrRock
		}
		for _, dep := range v.deps {
			if r.poisoned[dep] || dep == "string" && r.declared[dep] != 0 || dep != "string" && r.declared[dep] != 1 {
				return Rockspec{}, ErrRock
			}
		}
	}
	spec := Rockspec{Package: strings.ToLower(r.assigned["package"][0].text), Version: r.assigned["version"][0].text}
	if !ValidName(spec.Package) || !ValidVersion(spec.Version) {
		return Rockspec{}, ErrRock
	}
	return spec, nil
}

// declare records a local declaration; a second one shadows the first.
func (r *rockspecReader) declare(name string) {
	if r.declared[name]++; r.declared[name] > 1 {
		r.poisoned[name] = true
	}
}

// expr reads a constant expression of terms joined by .. starting at n. At
// the top level it must end the statement; inside parentheses it must end
// at a comma or the closing parenthesis.
func (r *rockspecReader) expr(n int, inside bool) (constValue, int, bool) {
	var out constValue
	for {
		v, end, ok := r.term(n)
		if !ok || len(out.text)+len(v.text) > MaxRockspecBytes {
			return constValue{}, n, false
		}
		out.text += v.text
		out.deps = append(out.deps, v.deps...)
		n = end
		if next := r.at(n); next.kind == tokenPunct && next.text == ".." {
			n++
			continue
		}
		break
	}
	next := r.at(n)
	if inside {
		return out, n, next.kind == tokenPunct && (next.text == "," || next.text == ")")
	}
	ends := next.kind == 0 || next.kind == tokenName && next.text != "and" && next.text != "or" || next.kind == tokenPunct && next.text == ";"
	return out, n, ends
}

// term reads one constant: a literal, a constant local or name, or a
// format call.
func (r *rockspecReader) term(n int) (constValue, int, bool) {
	t := r.at(n)
	switch {
	case t.kind == tokenString:
		return constValue{text: t.text}, n + 1, true
	case t.kind == tokenNumber:
		if len(t.text) > 9 || strings.Trim(t.text, "0123456789") != "" {
			return constValue{}, n, false
		}
		return constValue{text: t.text}, n + 1, true
	case t.kind == tokenName && t.text == "string" && r.at(n+1).text == "." && r.at(n+2).text == "format" && r.at(n+3).text == "(":
		args, end, ok := r.args(n + 4)
		if !ok || len(args) == 0 {
			return constValue{}, n, false
		}
		v, ok := format(args[0], args[1:])
		v.deps = append(v.deps, "string")
		return v, end, ok
	case t.kind == tokenName && r.at(n+1).text == ":":
		receiver, ok := r.value(t.text)
		if !ok || r.at(n+2).text != "format" || r.at(n+3).text != "(" {
			return constValue{}, n, false
		}
		args, end, ok := r.args(n + 4)
		if !ok {
			return constValue{}, n, false
		}
		v, ok := format(receiver, args)
		v.deps = append(v.deps, "string")
		return v, end, ok
	case t.kind == tokenName:
		v, ok := r.value(t.text)
		return v, n + 1, ok
	case t.kind == tokenPunct && t.text == "(":
		// Only ("FORMAT"):format(...); bare parentheses are refused.
		inner, end, ok := r.expr(n+1, true)
		if !ok || r.at(end).text != ")" || r.at(end+1).text != ":" || r.at(end+2).text != "format" || r.at(end+3).text != "(" {
			return constValue{}, n, false
		}
		args, after, ok := r.args(end + 4)
		if !ok {
			return constValue{}, n, false
		}
		v, ok := format(inner, args)
		v.deps = append(v.deps, "string")
		return v, after, ok
	}
	return constValue{}, n, false
}

// value is a constant local, or package or version once assigned.
func (r *rockspecReader) value(name string) (constValue, bool) {
	if v, ok := r.locals[name]; ok {
		return constValue{text: v.text, deps: append(slices.Clone(v.deps), name)}, true
	}
	if (name == "package" || name == "version") && len(r.assigned[name]) == 1 {
		v := r.assigned[name][0]
		return constValue{text: v.text, deps: slices.Clone(v.deps)}, true
	}
	return constValue{}, false
}

// args reads constant arguments after an opening parenthesis at n-1.
func (r *rockspecReader) args(n int) ([]constValue, int, bool) {
	var out []constValue
	if r.at(n).text == ")" {
		return out, n + 1, true
	}
	for len(out) < 16 {
		v, end, ok := r.expr(n, true)
		if !ok {
			return nil, n, false
		}
		out = append(out, v)
		switch r.at(end).text {
		case ")":
			return out, end + 1, true
		case ",":
			n = end + 1
		default:
			return nil, n, false
		}
	}
	return nil, n, false
}

// format applies Lua's string.format for %s, %d and %% only, with exactly
// as many arguments as specifiers.
func format(pattern constValue, args []constValue) (constValue, bool) {
	var b strings.Builder
	out := constValue{deps: slices.Clone(pattern.deps)}
	used := 0
	for i := 0; i < len(pattern.text); i++ {
		c := pattern.text[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i++; i >= len(pattern.text) {
			return constValue{}, false
		}
		switch pattern.text[i] {
		case '%':
			b.WriteByte('%')
		case 's', 'd':
			if used >= len(args) {
				return constValue{}, false
			}
			arg := args[used]
			if pattern.text[i] == 'd' && (arg.text == "" || len(arg.text) > 9 || strings.Trim(arg.text, "0123456789") != "") {
				return constValue{}, false
			}
			b.WriteString(arg.text)
			out.deps = append(out.deps, arg.deps...)
			used++
		default:
			return constValue{}, false
		}
		if b.Len() > MaxRockspecBytes {
			return constValue{}, false
		}
	}
	if used != len(args) {
		return constValue{}, false
	}
	out.text = b.String()
	return out, true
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
