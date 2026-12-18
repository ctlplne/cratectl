// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/url"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// Artifactory clients attach artifact properties to a deploy URL as matrix
// parameters: ";key=value" after any segment of the path, as in
// /r/libs;build.name=app/app/1.0/app.jar;build.number=7. cratectl removes
// them from /r/ paths. A PUT records them as the artifact's properties in
// its publication transaction; a GET or HEAD serves the artifact only if
// it has those properties.

// matrixProperties is the request context key of an /r/ request's matrix
// parameters.
type matrixProperties struct{}

// splitMatrixParameters removes the matrix parameters from an escaped path
// and returns the decoded path and the properties. Keys are label keys, a
// key appears once, and values are escaped as path text.
func splitMatrixParameters(escaped string) (string, map[string]string, bool) {
	segments := strings.Split(escaped, "/")
	properties := map[string]string{}
	for n, segment := range segments {
		name, parameters, found := strings.Cut(segment, ";")
		if !found {
			continue
		}
		segments[n] = name
		for _, parameter := range strings.Split(parameters, ";") {
			rawKey, rawValue, _ := strings.Cut(parameter, "=")
			key, keyErr := url.PathUnescape(rawKey)
			value, valueErr := url.PathUnescape(rawValue)
			if _, repeated := properties[key]; keyErr != nil || valueErr != nil || repeated || !store.ValidLabelKey(key) {
				return "", nil, false
			}
			properties[key] = value
		}
	}
	decoded, err := url.PathUnescape(strings.Join(segments, "/"))
	if err != nil || !store.ValidProperties(properties) {
		return "", nil, false
	}
	return decoded, properties, true
}
