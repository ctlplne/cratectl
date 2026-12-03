// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"encoding/binary"
	"time"
)

// marshal writes Ruby Marshal 4.8 data. It is an encoder only: the registry
// never loads Marshal data, it only produces the documents RubyGems clients
// expect (gemspecs, specs indexes and dependency API responses). Objects are
// never linked, so every value is written in full.
type marshal struct {
	out     []byte
	symbols map[string]int
}

func newMarshal() *marshal {
	return &marshal{out: []byte{4, 8}, symbols: map[string]int{}}
}

func (m *marshal) bytes() []byte { return m.out }

func (m *marshal) nil() { m.out = append(m.out, '0') }
func (m *marshal) bool(v bool) {
	if v {
		m.out = append(m.out, 'T')
	} else {
		m.out = append(m.out, 'F')
	}
}

// long writes Ruby's compact integer form.
func (m *marshal) long(v int) {
	switch {
	case v == 0:
		m.out = append(m.out, 0)
	case v > 0 && v < 123:
		m.out = append(m.out, byte(v+5))
	case v < 0 && v > -124:
		m.out = append(m.out, byte(int8(v-5)))
	default:
		var buffer [4]byte
		binary.LittleEndian.PutUint32(buffer[:], uint32(int32(v)))
		size := 4
		if v > 0 {
			for size > 1 && buffer[size-1] == 0 {
				size--
			}
			m.out = append(m.out, byte(size))
		} else {
			for size > 1 && buffer[size-1] == 0xff {
				size--
			}
			m.out = append(m.out, byte(int8(-size)))
		}
		m.out = append(m.out, buffer[:size]...)
	}
}

func (m *marshal) int(v int) {
	m.out = append(m.out, 'i')
	m.long(v)
}

func (m *marshal) symbol(name string) {
	if index, ok := m.symbols[name]; ok {
		m.out = append(m.out, ';')
		m.long(index)
		return
	}
	m.symbols[name] = len(m.symbols)
	m.out = append(m.out, ':')
	m.long(len(name))
	m.out = append(m.out, name...)
}

func (m *marshal) raw(b []byte) {
	m.long(len(b))
	m.out = append(m.out, b...)
}

// string writes a UTF-8 String (instance variable E set to true).
func (m *marshal) string(s string) {
	m.out = append(m.out, 'I', '"')
	m.raw([]byte(s))
	m.long(1)
	m.symbol("E")
	m.bool(true)
}

// stringOrNil writes nil for an empty value, as RubyGems leaves unset fields.
func (m *marshal) stringOrNil(s string) {
	if s == "" {
		m.nil()
		return
	}
	m.string(s)
}

func (m *marshal) array(n int) {
	m.out = append(m.out, '[')
	m.long(n)
}

func (m *marshal) hash(n int) {
	m.out = append(m.out, '{')
	m.long(n)
}

func (m *marshal) strings(values []string) {
	m.array(len(values))
	for _, value := range values {
		m.string(value)
	}
}

// version writes Gem::Version, whose marshal_dump is [version].
func (m *marshal) version(v string) {
	m.out = append(m.out, 'U')
	m.symbol("Gem::Version")
	m.array(1)
	m.string(v)
}

// requirement writes Gem::Requirement, whose marshal_dump is [[[op, version]...]].
func (m *marshal) requirement(r Requirement) {
	if len(r) == 0 {
		r = DefaultRequirement()
	}
	m.out = append(m.out, 'U')
	m.symbol("Gem::Requirement")
	m.array(1)
	m.array(len(r))
	for _, constraint := range r {
		m.array(2)
		m.string(constraint.Op)
		m.version(constraint.Version)
	}
}

// dependency writes Gem::Dependency as a plain object with its instance variables.
func (m *marshal) dependency(d Dependency) {
	m.out = append(m.out, 'o')
	m.symbol("Gem::Dependency")
	m.long(5)
	m.symbol("@name")
	m.string(d.Name)
	m.symbol("@requirement")
	m.requirement(d.Requirement)
	m.symbol("@type")
	m.symbol(d.Type)
	m.symbol("@prerelease")
	m.bool(false)
	m.symbol("@version_requirements")
	m.requirement(d.Requirement)
}

// date writes a UTC Time at midnight using Time#_dump's two little-endian words.
func (m *marshal) date(t time.Time) {
	t = t.UTC()
	p := uint32(1)<<31 | uint32(1)<<30 | uint32(t.Year()-1900)<<14 | uint32(t.Month()-1)<<10 | uint32(t.Day())<<5
	var buffer [8]byte
	binary.LittleEndian.PutUint32(buffer[:4], p)
	m.out = append(m.out, 'I', 'u')
	m.symbol("Time")
	m.raw(buffer[:])
	m.long(1)
	m.symbol("zone")
	m.out = append(m.out, 'I', '"')
	m.raw([]byte("UTC"))
	m.long(1)
	m.symbol("E")
	m.bool(false)
}

// Gemspec returns the Marshal form of a specification as served at
// quick/Marshal.4.8/FULL_NAME.gemspec.rz before deflation. The layout follows
// Gem::Specification#_dump for specification version 4.
func Gemspec(spec Spec) []byte {
	inner := newMarshal()
	inner.array(19)
	inner.string(spec.RubyGemsVersion)
	inner.int(spec.SpecificationVersion)
	inner.string(spec.Name)
	inner.version(spec.Version)
	inner.date(spec.Date)
	inner.string(spec.Summary)
	inner.requirement(spec.RequiredRubyVersion)
	inner.requirement(spec.RequiredRubyGemsVersion)
	inner.string(spec.PlatformName())
	inner.array(len(spec.Dependencies))
	for _, dependency := range spec.Dependencies {
		inner.dependency(dependency)
	}
	inner.string("")
	switch len(spec.Email) {
	case 0:
		inner.nil()
	case 1:
		inner.string(spec.Email[0])
	default:
		inner.strings(spec.Email)
	}
	inner.strings(spec.Authors)
	inner.stringOrNil(spec.Description)
	inner.stringOrNil(spec.Homepage)
	inner.bool(true)
	inner.string(spec.PlatformName())
	inner.strings(spec.Licenses)
	inner.hash(len(spec.Metadata))
	for _, key := range spec.metadataKeys() {
		inner.string(key)
		inner.string(spec.Metadata[key])
	}
	outer := newMarshal()
	outer.out = append(outer.out, 'u')
	outer.symbol("Gem::Specification")
	outer.raw(inner.bytes())
	return outer.bytes()
}

// SpecsIndex returns the Marshal list of [name, Gem::Version, platform] tuples
// served as specs.4.8, latest_specs.4.8 and prerelease_specs.4.8.
func SpecsIndex(tuples []NameTuple) []byte {
	m := newMarshal()
	m.array(len(tuples))
	for _, tuple := range tuples {
		m.array(3)
		m.string(tuple.Name)
		m.version(tuple.Version)
		m.string(tuple.PlatformName())
	}
	return m.bytes()
}

// DependencyList returns the Marshal response of the legacy dependency API:
// one hash per version with :name, :number, :platform and runtime
// :dependencies as [name, requirement] pairs.
func DependencyList(specs []Spec) []byte {
	m := newMarshal()
	m.array(len(specs))
	for _, spec := range specs {
		runtime := spec.RuntimeDependencies()
		m.hash(4)
		m.symbol("name")
		m.string(spec.Name)
		m.symbol("number")
		m.string(spec.Version)
		m.symbol("platform")
		m.string(spec.PlatformName())
		m.symbol("dependencies")
		m.array(len(runtime))
		for _, dependency := range runtime {
			m.array(2)
			m.string(dependency.Name)
			m.string(dependency.Requirement.String())
		}
	}
	return m.bytes()
}
