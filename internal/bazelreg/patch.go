// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxPatchBytes bounds one hosted patch file (ADR 0211).
const MaxPatchBytes = 1 << 20

// ErrPatch reports a patch a hosted registry does not accept.
var ErrPatch = errors.New("invalid bazel module patch")

// ValidPatchName accepts a patch file name as source.json names it.
func ValidPatchName(name string) bool {
	return patchName.MatchString(name) && name != "." && name != ".."
}

// PatchPath is where a hosted registry serves, and keeps, a version's patch:
// modules/NAME/VERSION/patches/FILE, as the Bazel Central Registry lays it out.
func PatchPath(c Coordinate, name string) string {
	return "modules/" + c.Name + "/" + c.Version + "/patches/" + name
}

// ParsePatchPath reverses PatchPath for a valid coordinate and file name.
func ParsePatchPath(p string) (Coordinate, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 5 || parts[0] != "modules" || parts[3] != "patches" {
		return Coordinate{}, "", false
	}
	c := Coordinate{Name: parts[1], Version: parts[2]}
	if !ValidName(c.Name) || !ValidVersion(c.Version) || !ValidPatchName(parts[4]) {
		return Coordinate{}, "", false
	}
	return c, parts[4], true
}

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// InspectPatch checks a hosted patch without applying it: bounded UTF-8 text
// without NUL bytes, in unified diff form, with at least one file and one
// hunk, each hunk exactly as long as its header says. No file it names may
// be a MODULE.bazel: the registry serves the archive's own, so a patched
// one would differ from what resolution used.
func InspectPatch(body []byte) error {
	if len(body) == 0 || len(body) > MaxPatchBytes || !utf8.Valid(body) || strings.IndexByte(string(body), 0) >= 0 {
		return ErrPatch
	}
	files, hunks := 0, 0
	oldLeft, newLeft := 0, 0
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	for n := 0; n < len(lines); n++ {
		line := strings.TrimSuffix(lines[n], "\r")
		if oldLeft > 0 || newLeft > 0 {
			switch {
			case strings.HasPrefix(line, " ") || line == "":
				oldLeft, newLeft = oldLeft-1, newLeft-1
			case strings.HasPrefix(line, "-"):
				oldLeft--
			case strings.HasPrefix(line, "+"):
				newLeft--
			case strings.HasPrefix(line, `\`):
				// "\ No newline at end of file" belongs to the line before.
			default:
				return ErrPatch
			}
			if oldLeft < 0 || newLeft < 0 {
				return ErrPatch
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, `\`):
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ "):
			name, _, _ := strings.Cut(line[4:], "\t")
			if name = strings.TrimSpace(name); name == "" || path.Base(name) == "MODULE.bazel" {
				return ErrPatch
			}
			if strings.HasPrefix(line, "+++ ") {
				files++
			}
		case strings.HasPrefix(line, "@@ "):
			m := hunkHeader.FindStringSubmatch(line)
			if m == nil || files == 0 {
				return ErrPatch
			}
			oldLeft, newLeft = hunkLength(m[2]), hunkLength(m[4])
			if oldLeft < 0 || newLeft < 0 || oldLeft == 0 && newLeft == 0 {
				return ErrPatch
			}
			hunks++
		}
	}
	if files == 0 || hunks == 0 || oldLeft != 0 || newLeft != 0 {
		return ErrPatch
	}
	return nil
}

// hunkLength reads a hunk range's length, which is 1 when omitted.
func hunkLength(raw string) int {
	if raw == "" {
		return 1
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n > 1<<20 {
		return -1
	}
	return n
}
