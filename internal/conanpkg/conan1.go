// SPDX-License-Identifier: BUSL-1.1
package conanpkg

import (
	"slices"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// InfoMatchesPackageID reports whether a conaninfo.txt is the one its
// package ID was computed from. Conan 2 hashes the file itself. Conan 1
// hashes its settings, options and requirements as ConanInfo.package_id
// does, so a Conan 1 file (with [full_settings] and [recipe_hash]) is checked
// by recomputing that ID from its sections.
func InfoMatchesPackageID(info []byte, packageID string) bool {
	if crypt.SHA1(info) == packageID {
		return true
	}
	id, ok := conanOnePackageID(info)
	return ok && id == packageID
}

// conanOnePackageID recomputes Conan 1's package ID from a conaninfo.txt:
//   - settings: the [settings] lines, without None values;
//   - options: the package's own [options] lines with true-ish values, and
//     for each dependency named in [requires] or [options], that
//     dependency's lines (an empty set still counts), in name order;
//   - requirements: each [requires] line as name/version/user/channel/id
//     plus any revisions, absent fields reading None.
//
// Files naming python_requires or conf, which Conan 1 also hashes but does
// not write, never match.
func conanOnePackageID(info []byte) (string, bool) {
	sections := map[string][]string{}
	current := ""
	for _, raw := range strings.Split(strings.ReplaceAll(string(info), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = line[1 : len(line)-1]
			if _, seen := sections[current]; seen {
				return "", false
			}
			sections[current] = []string{}
			continue
		}
		if current == "" {
			return "", false
		}
		sections[current] = append(sections[current], line)
	}
	for _, required := range []string{"settings", "requires", "options", "full_settings", "recipe_hash"} {
		if _, ok := sections[required]; !ok {
			return "", false
		}
	}
	if _, ok := sections["python_requires"]; ok {
		return "", false
	}
	if _, ok := sections["conf"]; ok {
		return "", false
	}
	var settings []string
	for _, line := range sections["settings"] {
		name, value, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			return "", false
		}
		if value != "None" {
			settings = append(settings, line)
		}
	}
	truthy := func(value string) bool {
		switch strings.ToLower(value) {
		case "false", "none", "0", "off", "":
			return false
		}
		return true
	}
	var own []string
	dependencies := map[string][]string{}
	for _, line := range sections["options"] {
		name, value, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			return "", false
		}
		if pkg, option, dependency := strings.Cut(name, ":"); dependency {
			if pkg == "" || option == "" {
				return "", false
			}
			if truthy(value) {
				dependencies[pkg] = append(dependencies[pkg], option+"="+value)
			} else if dependencies[pkg] == nil {
				dependencies[pkg] = []string{}
			}
			continue
		}
		if truthy(value) {
			own = append(own, line)
		}
	}
	var requires []string
	for _, line := range sections["requires"] {
		fields, name, ok := conanOneRequirement(line)
		if !ok {
			return "", false
		}
		requires = append(requires, fields)
		if dependencies[name] == nil {
			dependencies[name] = []string{}
		}
	}
	options := []string{crypt.SHA1([]byte(strings.Join(own, "\n")))}
	names := make([]string, 0, len(dependencies))
	for name := range dependencies {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		options = append(options, crypt.SHA1([]byte(strings.Join(dependencies[name], "\n"))))
	}
	parts := []string{
		crypt.SHA1([]byte(strings.Join(settings, "\n"))),
		crypt.SHA1([]byte(strings.Join(options, "\n"))),
		crypt.SHA1([]byte(strings.Join(requires, "\n"))),
	}
	return crypt.SHA1([]byte(strings.Join(parts, "\n"))), true
}

// conanOneRequirement reads a conaninfo [requires] line,
// name/version[@user/channel][#rrev][:package_id][#prev], into the fields
// Conan 1 hashes.
func conanOneRequirement(line string) (fields, name string, ok bool) {
	name, rest, found := strings.Cut(line, "/")
	if !found || name == "" || strings.ContainsAny(name, "@#:") {
		return "", "", false
	}
	packageID, packageRevision := "None", ""
	if head, tail, found := strings.Cut(rest, ":"); found {
		rest = head
		packageID, packageRevision, _ = strings.Cut(tail, "#")
		if packageID == "" {
			return "", "", false
		}
	}
	recipeRevision := ""
	rest, recipeRevision, _ = strings.Cut(rest, "#")
	version, user, channel := rest, "None", "None"
	if head, tail, found := strings.Cut(rest, "@"); found {
		version = head
		user, channel, found = strings.Cut(tail, "/")
		if !found || user == "" || channel == "" {
			return "", "", false
		}
	}
	if version == "" {
		return "", "", false
	}
	values := []string{name, version, user, channel, packageID}
	if recipeRevision != "" {
		values = append(values, recipeRevision)
	}
	if packageRevision != "" {
		values = append(values, packageRevision)
	}
	return strings.Join(values, "/"), name, true
}
