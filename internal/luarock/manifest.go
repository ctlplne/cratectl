// SPDX-License-Identifier: BUSL-1.1
package luarock

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

const (
	// MaxManifestBytes bounds a remote manifest read by a proxy.
	MaxManifestBytes = 32 << 20
	maxManifestDepth = 8
	// maxManifestFields bounds the fields kept from the repository table, so
	// parser memory stays bounded whatever the manifest holds.
	maxManifestFields = 1 << 20
)

// ParseManifest reads the rock versions a LuaRocks manifest offers without
// executing it. The manifest must be a sequence of top-level NAME = TABLE
// assignments of literal tables, strings, numbers and booleans; anything
// computed is refused. A version is returned only when its repository entry
// lists both a rockspec and a source rock and its name and version are
// valid; versions offering only binary rocks are skipped. More than limit
// returned versions is an error.
func ParseManifest(data []byte, limit int) (map[string][]string, error) {
	rocks, _, err := ParseManifestBinaries(data, limit)
	return rocks, err
}

// ParseManifestBinaries is ParseManifest that also returns, for each version
// it keeps, the sorted binary rock arches its entry lists. Versions and
// binary arches together are bounded by limit.
func ParseManifestBinaries(data []byte, limit int) (map[string][]string, map[string]map[string][]string, error) {
	if len(data) == 0 || len(data) > MaxManifestBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, nil, ErrRock
	}
	p := manifestParser{sc: scanner{src: string(data)}}
	if err := p.advance(); err != nil {
		return nil, nil, err
	}
	rocks := map[string][]string{}
	binaries := map[string]map[string][]string{}
	repositories := 0
	for p.ok {
		if p.tok.kind != tokenName || controlFlow[p.tok.text] || p.tok.text == "local" {
			return nil, nil, ErrRock
		}
		name := p.tok.text
		if err := p.advance(); err != nil {
			return nil, nil, err
		}
		if !p.is("=") {
			return nil, nil, ErrRock
		}
		if err := p.advance(); err != nil {
			return nil, nil, err
		}
		v, err := p.value(0, name == "repository")
		if err != nil {
			return nil, nil, err
		}
		if name != "repository" {
			continue
		}
		if repositories++; repositories > 1 || v.table == nil {
			return nil, nil, ErrRock
		}
		count := 0
		for _, rock := range v.table {
			if rock.key.kind != tokenString && rock.key.kind != tokenName || rock.value.table == nil || !ValidName(rock.key.text) {
				continue
			}
			for _, version := range rock.value.table {
				if version.key.kind != tokenString || version.value.table == nil || !ValidVersion(version.key.text) {
					continue
				}
				arches := map[string]bool{}
				for _, entry := range version.value.table {
					for _, field := range entry.value.table {
						if field.key.kind == tokenName && field.key.text == "arch" && field.value.literal.kind == tokenString {
							arches[field.value.literal.text] = true
						}
					}
				}
				if !arches[ArchRockspec] || !arches[ArchSource] {
					continue
				}
				if count++; count > limit {
					return nil, nil, ErrRock
				}
				rocks[rock.key.text] = append(rocks[rock.key.text], version.key.text)
				var binary []string
				for arch := range arches {
					if ValidBinaryArch(arch) {
						binary = append(binary, arch)
					}
				}
				if len(binary) == 0 {
					continue
				}
				if count += len(binary); count > limit {
					return nil, nil, ErrRock
				}
				slices.Sort(binary)
				if binaries[rock.key.text] == nil {
					binaries[rock.key.text] = map[string][]string{}
				}
				binaries[rock.key.text][version.key.text] = binary
			}
		}
	}
	if repositories != 1 {
		return nil, nil, ErrRock
	}
	return rocks, binaries, nil
}

// manifestValue is a literal or a table of fields; positional fields have
// a zero key.
type manifestValue struct {
	literal token
	table   []manifestField
}

type manifestField struct {
	key   token
	value manifestValue
}

type manifestParser struct {
	sc     scanner
	tok    token
	ok     bool
	fields int
}

func (p *manifestParser) advance() error {
	t, ok, err := p.sc.next()
	p.tok, p.ok = t, ok
	return err
}

func (p *manifestParser) is(punct string) bool {
	return p.ok && p.tok.kind == tokenPunct && p.tok.text == punct
}

// value reads one literal value or table constructor; a table is kept only
// when keep is set.
func (p *manifestParser) value(depth int, keep bool) (manifestValue, error) {
	if !p.ok {
		return manifestValue{}, ErrRock
	}
	switch {
	case p.tok.kind == tokenString || p.tok.kind == tokenNumber,
		p.tok.kind == tokenName && (p.tok.text == "true" || p.tok.text == "false"):
		v := manifestValue{literal: p.tok}
		return v, p.advance()
	case p.is("{"):
		if depth == maxManifestDepth {
			return manifestValue{}, ErrRock
		}
		if err := p.advance(); err != nil {
			return manifestValue{}, err
		}
		v := manifestValue{table: []manifestField{}}
		for !p.is("}") {
			field, err := p.field(depth+1, keep)
			if err != nil {
				return manifestValue{}, err
			}
			if keep {
				if p.fields++; p.fields > maxManifestFields {
					return manifestValue{}, ErrRock
				}
				v.table = append(v.table, field)
			}
			if p.is(",") || p.is(";") {
				if err := p.advance(); err != nil {
					return manifestValue{}, err
				}
			} else if !p.is("}") {
				return manifestValue{}, ErrRock
			}
		}
		return v, p.advance()
	}
	return manifestValue{}, ErrRock
}

// field reads [STRING] = value, NAME = value or a positional value.
func (p *manifestParser) field(depth int, keep bool) (manifestField, error) {
	var key token
	switch {
	case p.is("["):
		if err := p.advance(); err != nil {
			return manifestField{}, err
		}
		if !p.ok || p.tok.kind != tokenString {
			return manifestField{}, ErrRock
		}
		key = p.tok
		if err := p.advance(); err != nil {
			return manifestField{}, err
		}
		if !p.is("]") {
			return manifestField{}, ErrRock
		}
		if err := p.advance(); err != nil {
			return manifestField{}, err
		}
	case p.ok && p.tok.kind == tokenName && p.tok.text != "true" && p.tok.text != "false":
		key = p.tok
		if err := p.advance(); err != nil {
			return manifestField{}, err
		}
	}
	if key.kind != 0 {
		if !p.is("=") {
			return manifestField{}, ErrRock
		}
		if err := p.advance(); err != nil {
			return manifestField{}, err
		}
	}
	v, err := p.value(depth, keep)
	return manifestField{key: key, value: v}, err
}
