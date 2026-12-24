// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strings"
	"testing"
)

func TestGoChecksumRelayAsksOnlyWhatTheGoCommandAsks(t *testing.T) {
	for path, want := range map[string]int64{
		"latest":                               16 << 10,
		"lookup/example.org/!owned/lib@v1.2.3": 64 << 10,
		"lookup/example.org/lib@v2.0.0+incompatible":                64 << 10,
		"lookup/example.org/lib@v0.0.0-20260102030405-0123456789ab": 64 << 10,
		"tile/8/0/x001/234":                 8192,
		"tile/8/1/003.p/17":                 544,
		"tile/8/data/000":                   0,
		"tile/9/0/000":                      0,
		"tile/8/0/../../latest":             0,
		"tile/8/0/0":                        0,
		"lookup/example.org/lib":            0,
		"lookup/example.org/Lib@v1.2.3":     0,
		"lookup/example.org/lib@main":       0,
		"lookup/../../secret@v1.0.0":        0,
		"lookup/example.org/lib@v1.0.0?a=b": 0,
		"":                                  0,
		"/latest":                           0,
		"supported":                         0,
		"lookup/example.org/" + strings.Repeat("a", 2048) + "@v1.0.0": 0,
	} {
		if got := goChecksumRelayLimit(path); got != want {
			t.Error(path, got, want)
		}
	}
}
