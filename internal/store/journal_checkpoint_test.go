// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
)

func TestJournalContinuityExcludes(t *testing.T) {
	hour := int64(time.Hour)
	window := int64(CASReclaimMinimumAge)
	limit := 100 * hour
	for _, c := range []struct {
		name       string
		continuity JournalContinuity
		modified   int64
		want       string
	}{
		{"no checkpoint proves nothing", JournalContinuity{}, 1, "after_journal_checkpoint"},
		{"older than the limit by a window", JournalContinuity{LimitNS: limit}, limit - window - 1, ""},
		{"within a window of the limit", JournalContinuity{LimitNS: limit}, limit - window, "after_journal_checkpoint"},
		{"after the limit", JournalContinuity{LimitNS: limit}, limit + 1, "after_journal_checkpoint"},
		{"unrecorded divergence", JournalContinuity{LimitNS: limit, Diverged: true}, limit - window, "metadata_restored"},
		{"unrecorded divergence keeps older objects eligible", JournalContinuity{LimitNS: limit, Diverged: true}, limit - window - 1, ""},
		{"restored interval start", JournalContinuity{LimitNS: 200 * hour, Restored: []blob.JournalDivergence{{RestorePointNS: 50 * hour, DetectedNS: 60 * hour}}}, 50*hour - window, "metadata_restored"},
		{"restored interval end", JournalContinuity{LimitNS: 200 * hour, Restored: []blob.JournalDivergence{{RestorePointNS: 50 * hour, DetectedNS: 60 * hour}}}, 60 * hour, "metadata_restored"},
		{"before the restored interval", JournalContinuity{LimitNS: 200 * hour, Restored: []blob.JournalDivergence{{RestorePointNS: 50 * hour, DetectedNS: 60 * hour}}}, 50*hour - window - 1, ""},
		{"after the restored interval", JournalContinuity{LimitNS: 200 * hour, Restored: []blob.JournalDivergence{{RestorePointNS: 50 * hour, DetectedNS: 60 * hour}}}, 60*hour + 1, ""},
	} {
		if got := c.continuity.Excludes(c.modified); got != c.want {
			t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
