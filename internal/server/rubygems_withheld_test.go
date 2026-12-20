// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strings"
	"testing"
)

func TestRubyGemsWithheldHelpers(t *testing.T) {
	for header, want := range map[string]int64{"bytes=0-": 0, "bytes=1234-": 1234} {
		if n, ok := openEndedRange(header); !ok || n != want {
			t.Fatal(header, n, ok)
		}
	}
	for _, header := range []string{"", "bytes=1-5", "bytes=-5", "bytes=a-", "items=1-", "bytes=1-,3-"} {
		if _, ok := openEndedRange(header); ok {
			t.Fatal("accepted range", header)
		}
	}
	var out strings.Builder
	w := &skippingWriter{w: &out, skip: 5}
	for _, part := range []string{"abc", "defg", "hij"} {
		if n, err := w.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatal(n, err)
		}
	}
	if out.String() != "fghij" {
		t.Fatal("skipped", out.String())
	}
	a := rubyGemsWithheldKey(map[string]map[string]bool{"words": {"1.1.0": true, "1.0.0": true}, "other": {"2.0.0": true}})
	b := rubyGemsWithheldKey(map[string]map[string]bool{"other": {"2.0.0": true}, "words": {"1.0.0": true, "1.1.0": true}})
	c := rubyGemsWithheldKey(map[string]map[string]bool{"words": {"1.1.0": true}, "other": {"2.0.0": true}})
	if a != b || a == c {
		t.Fatal("withheld keys", a, b, c)
	}
}
