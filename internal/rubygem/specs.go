// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
)

// MaxSpecsReleases bounds the releases a specs index derived from a versions
// index holds, and with them the memory the derivation takes. rubygems.org
// lists about 1.8 million, whose derivation took 600 MB of heap, so a proxy
// of it refuses the Marshal specs indexes.
const MaxSpecsReleases = 1 << 18

// specsReleaseBudget is MaxSpecsReleases; tests lower it.
var specsReleaseBudget = MaxSpecsReleases

// ErrSpecsBudget reports a versions index whose releases exceed
// MaxSpecsReleases.
var ErrSpecsBudget = errors.New("the versions index holds more releases than a specs index may list")

// VersionsSpecs reads a checked versions index and returns, in name order,
// the releases the Marshal specs index of kind lists: "specs" every released
// version, "prerelease_specs" every prerelease, and "latest_specs" the newest
// released version of each name and platform. A release marked -VERSION on a
// later line is yanked, and the releases withheld names for each gem, keyed
// VERSION or VERSION-PLATFORM as the index writes them, are left out. Lines
// whose releases do not parse are skipped. It reads one bounded line at a
// time and holds at most MaxSpecsReleases releases.
func VersionsSpecs(r io.Reader, kind string, withheld map[string]map[string]bool) ([]NameTuple, error) {
	if kind != "specs" && kind != "prerelease_specs" && kind != "latest_specs" {
		return nil, ErrPackage
	}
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
	releases := map[string][]string{}
	total := 0
	body := false
	for scanner.Scan() {
		line := scanner.Bytes()
		if !body {
			body = string(line) == "---"
			continue
		}
		fields := strings.Split(string(line), " ")
		if len(fields) != 3 || !ValidName(fields[0]) {
			continue
		}
		name := fields[0]
		for _, release := range strings.Split(fields[1], ",") {
			if yanked, ok := strings.CutPrefix(release, "-"); ok {
				if index := slices.Index(releases[name], yanked); index >= 0 {
					releases[name] = slices.Delete(releases[name], index, index+1)
					total--
				}
				continue
			}
			if _, ok := releaseTuple(name, release); !ok || slices.Contains(releases[name], release) {
				continue
			}
			if total++; total > specsReleaseBudget {
				return nil, ErrSpecsBudget
			}
			releases[name] = append(releases[name], release)
		}
	}
	if err := scanner.Err(); err != nil || !body {
		return nil, ErrPackage
	}
	names := make([]string, 0, len(releases))
	for name := range releases {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []NameTuple
	for _, name := range names {
		latest := map[string]int{}
		for _, release := range releases[name] {
			if withheld[name][release] {
				continue
			}
			tuple, _ := releaseTuple(name, release)
			prerelease := Prerelease(tuple.Version)
			switch {
			case kind == "prerelease_specs" && prerelease, kind == "specs" && !prerelease:
				out = append(out, tuple)
			case kind == "latest_specs" && !prerelease:
				if index, ok := latest[tuple.Platform]; !ok {
					latest[tuple.Platform] = len(out)
					out = append(out, tuple)
				} else if CompareVersions(tuple.Version, out[index].Version) > 0 {
					out[index] = tuple
				}
			}
		}
	}
	return out, nil
}

// releaseTuple reads one release of a versions index line, VERSION or
// VERSION-PLATFORM.
func releaseTuple(name, release string) (NameTuple, bool) {
	version, platform, _ := strings.Cut(release, "-")
	if !ValidVersion(version) || platform != "" && (platform == "ruby" || !platformPattern.MatchString(platform)) {
		return NameTuple{}, false
	}
	return NameTuple{Name: name, Version: version, Platform: platform}, true
}
