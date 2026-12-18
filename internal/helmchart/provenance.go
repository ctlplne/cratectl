// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// ProvenanceSuffix names a chart's provenance file: Helm fetches the archive
// URL with .prov appended when a client verifies (helm pull --verify).
const ProvenanceSuffix = ".prov"

// MaxProvenanceBytes bounds one provenance file. Helm writes Chart.yaml's
// metadata, one archive digest and an OpenPGP signature, a few KiB.
const MaxProvenanceBytes = 64 << 10

var ErrProvenance = errors.New("invalid or unsupported Helm provenance file")

var provenanceHash = regexp.MustCompile(`^Hash: [A-Za-z0-9]{1,16}(, ?[A-Za-z0-9]{1,16}){0,3}$`)
var provenanceDigest = regexp.MustCompile(`^sha256:([a-f0-9]{64})$`)
var armorLine = regexp.MustCompile(`^[A-Za-z0-9+/=]{0,128}$`)
var armorHeader = regexp.MustCompile(`^[A-Za-z]{1,32}: [ -~]{0,256}$`)

// ParseProvenancePath reads charts/NAME-VERSION.tgz.prov.
func ParseProvenancePath(value string) (Coordinate, bool) {
	archive, ok := strings.CutSuffix(value, ProvenanceSuffix)
	if !ok {
		return Coordinate{}, false
	}
	return ParsePath(archive)
}

// ParsePinnedProvenancePath reads a group or proxy locator's provenance,
// sha256/DIGEST/NAME-VERSION.tgz.prov.
func ParsePinnedProvenancePath(value string) (Coordinate, string, bool) {
	archive, ok := strings.CutSuffix(value, ProvenanceSuffix)
	if !ok {
		return Coordinate{}, "", false
	}
	return ParsePinnedPath(archive)
}

// Provenance is what a provenance file binds: the chart's metadata and the
// SHA-256 of exactly one archive, the coordinate's.
type Provenance struct {
	Chart  Chart
	Digest string
}

// ParseProvenance reads the clear-signed message Helm writes (helm package
// --sign): Chart.yaml's metadata, a YAML document end marker and the archive
// digests, followed by an armored OpenPGP signature. It checks the message's
// shape and binds it to coordinate; it does not verify the signature, which
// the consuming client does against its own keyring.
func ParseProvenance(data []byte, coordinate Coordinate) (Provenance, error) {
	if len(data) == 0 || len(data) > MaxProvenanceBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Provenance{}, ErrProvenance
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "-----BEGIN PGP SIGNED MESSAGE-----\n")
	if !ok {
		return Provenance{}, ErrProvenance
	}
	for headers := 0; ; headers++ {
		line, next, found := strings.Cut(rest, "\n")
		if !found || headers > 4 {
			return Provenance{}, ErrProvenance
		}
		rest = next
		if line == "" {
			break
		}
		if !provenanceHash.MatchString(line) {
			return Provenance{}, ErrProvenance
		}
	}
	// Dash-escaping (RFC 4880 section 7.1) means no message line starts with a
	// dash, so the first line that does is the signature's armor.
	body, signature, ok := strings.Cut(rest, "\n-----BEGIN PGP SIGNATURE-----\n")
	if !ok || !validArmor(signature) {
		return Provenance{}, ErrProvenance
	}
	lines := strings.Split(body, "\n")
	for index, line := range lines {
		if strings.HasPrefix(line, "-") {
			if line, ok = strings.CutPrefix(line, "- "); !ok {
				return Provenance{}, ErrProvenance
			}
			lines[index] = line
		}
	}
	parts := strings.Split(strings.Join(lines, "\n"), "\n...\n")
	if len(parts) != 2 {
		return Provenance{}, ErrProvenance
	}
	chart, err := ParseManifest([]byte(parts[0]))
	if err != nil || chart.Name != coordinate.Name || chart.Version != coordinate.Version {
		return Provenance{}, ErrProvenance
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(parts[1]))
	if err := decoder.Decode(&document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode || !plainTree(&document, 0) {
		return Provenance{}, ErrProvenance
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Provenance{}, ErrProvenance
	}
	var sums struct {
		Files map[string]string `yaml:"files"`
	}
	if err := document.Content[0].Decode(&sums); err != nil || len(sums.Files) != 1 {
		return Provenance{}, ErrProvenance
	}
	match := provenanceDigest.FindStringSubmatch(sums.Files[coordinate.Name+"-"+coordinate.Version+".tgz"])
	if match == nil {
		return Provenance{}, ErrProvenance
	}
	return Provenance{Chart: chart, Digest: match[1]}, nil
}

// validArmor checks the bounded shape of an ASCII-armored signature block:
// optional armor headers, a blank line, base64 lines, an optional CRC line
// and the end marker with nothing after it.
func validArmor(block string) bool {
	block = strings.TrimSuffix(block, "\n")
	body, ok := strings.CutSuffix(block, "\n-----END PGP SIGNATURE-----")
	if !ok {
		return false
	}
	lines := strings.Split(body, "\n")
	index := 0
	for ; index < len(lines) && lines[index] != ""; index++ {
		if index >= 8 || !armorHeader.MatchString(lines[index]) {
			return false
		}
	}
	if index == len(lines) || index+1 == len(lines) {
		return false
	}
	for _, line := range lines[index+1:] {
		if line == "" || !armorLine.MatchString(line) {
			return false
		}
	}
	return true
}
