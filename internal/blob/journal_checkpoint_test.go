// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func checkpointAt(sequence, ns int64) JournalCheckpoint {
	return JournalCheckpoint{Sequence: sequence, Hash: strings.Repeat("a", 64), RecordedNS: ns}
}

func TestJournalCheckpointsValid(t *testing.T) {
	good := JournalCheckpoints{Checkpoints: []JournalCheckpoint{checkpointAt(1, 10), checkpointAt(2, 10)}, Divergences: []JournalDivergence{{RestorePointNS: 0, DetectedNS: 5, Sequence: 1}}}
	if !good.Valid() || !(JournalCheckpoints{}).Valid() {
		t.Fatal("valid record rejected")
	}
	for name, c := range map[string]JournalCheckpoints{
		"sequence order": {Checkpoints: []JournalCheckpoint{checkpointAt(2, 10), checkpointAt(2, 11)}},
		"time order":     {Checkpoints: []JournalCheckpoint{checkpointAt(1, 11), checkpointAt(2, 10)}},
		"zero time":      {Checkpoints: []JournalCheckpoint{checkpointAt(1, 0)}},
		"hash":           {Checkpoints: []JournalCheckpoint{{Sequence: 1, Hash: "A", RecordedNS: 1}}},
		"interval":       {Divergences: []JournalDivergence{{RestorePointNS: 6, DetectedNS: 5}}},
		"detected order": {Divergences: []JournalDivergence{{DetectedNS: 6}, {DetectedNS: 5}}},
	} {
		if c.Valid() {
			t.Fatal("invalid record accepted:", name)
		}
	}
}

// Thinning keeps the oldest and newest checkpoints and spaces the rest more
// densely toward the present.
func TestJournalCheckpointsAppendThinsGeometrically(t *testing.T) {
	var c JournalCheckpoints
	const n = 10000
	for s := int64(1); s <= n; s++ {
		c.Append(checkpointAt(s, s*int64(time.Minute)))
		if !c.Valid() {
			t.Fatal("append produced an invalid record at", s)
		}
	}
	got := c.Checkpoints
	if len(got) != MaxJournalCheckpoints || got[0].Sequence != 1 || got[len(got)-1].Sequence != n {
		t.Fatal("bounds", len(got), got[0], got[len(got)-1])
	}
	// The newest gap is far smaller than the oldest one.
	newest := got[len(got)-1].RecordedNS - got[len(got)-2].RecordedNS
	oldest := got[1].RecordedNS - got[0].RecordedNS
	if newest*20 > oldest {
		t.Fatal("checkpoints were not spaced toward the present", newest, oldest)
	}
	// Every remaining gap is within a bounded fraction of the gap's age.
	for k := 1; k < len(got)-1; k++ {
		gap := got[k].RecordedNS - got[k-1].RecordedNS
		age := got[len(got)-1].RecordedNS - got[k].RecordedNS
		if age > 0 && gap > age {
			t.Fatal("a gap is wider than its age", k, gap, age)
		}
	}
}

func TestJournalCheckpointsDivergeRestartsAndMerges(t *testing.T) {
	c := JournalCheckpoints{Checkpoints: []JournalCheckpoint{checkpointAt(1, 1), checkpointAt(2, 2)}}
	for k := int64(1); k <= MaxJournalDivergences+2; k++ {
		c.Diverge(JournalDivergence{RestorePointNS: 100 * k, DetectedNS: 100*k + 50, Sequence: k}, checkpointAt(k, 100*k+50))
	}
	if len(c.Divergences) != MaxJournalDivergences || len(c.Checkpoints) != 1 || !c.Valid() {
		t.Fatal("divergences", c)
	}
	// The three oldest merged into one interval covering all of them.
	if first := c.Divergences[0]; first.RestorePointNS != 100 || first.DetectedNS != 350 {
		t.Fatal("merged interval", first)
	}
}

func TestJournalCheckpointsRoundTripAndFailClosed(t *testing.T) {
	directory := t.TempDir()
	s, e := New(directory, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	const tenant = "checkpoints"
	if _, e = s.Put(context.Background(), tenant, bytes.NewReader([]byte("x")), "", -1); e != nil {
		t.Fatal(e)
	}
	root, e := s.InventoryRoot(tenant)
	if e != nil {
		t.Fatal(e)
	}
	if c, e := s.JournalCheckpoints(tenant, root); e != nil || len(c.Checkpoints) != 0 {
		t.Fatal("missing record is not empty", c, e)
	}
	want := JournalCheckpoints{Checkpoints: []JournalCheckpoint{checkpointAt(3, 30)}, Divergences: []JournalDivergence{{RestorePointNS: 1, DetectedNS: 2, Sequence: 1}}}
	if e = s.WriteJournalCheckpoints(tenant, root, want); e != nil {
		t.Fatal(e)
	}
	got, e := s.JournalCheckpoints(tenant, root)
	if e != nil || len(got.Checkpoints) != 1 || got.Checkpoints[0] != want.Checkpoints[0] || len(got.Divergences) != 1 || got.Divergences[0] != want.Divergences[0] {
		t.Fatal("round trip", got, e)
	}
	if _, e = s.JournalCheckpoints(tenant, strings.Repeat("0", 64)); !errors.Is(e, ErrStorageChanged) {
		t.Fatal("another root's record was read", e)
	}
	if e = s.WriteJournalCheckpoints(tenant, root, JournalCheckpoints{Checkpoints: []JournalCheckpoint{checkpointAt(1, 0)}}); !errors.Is(e, ErrUnsupported) {
		t.Fatal("invalid record was written", e)
	}
	path := filepath.Join(directory, tenant, JournalCheckpointFile)
	for name, body := range map[string][]byte{
		"malformed": []byte("{"),
		"invalid":   []byte(`{"checkpoints":[{"sequence":0,"hash":"x","recorded_ns":1}]}`),
		"oversized": bytes.Repeat([]byte(" "), maxJournalCheckpointBytes+1),
	} {
		if e = os.WriteFile(path, body, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = s.JournalCheckpoints(tenant, root); !errors.Is(e, ErrStorageChanged) {
			t.Fatal("record accepted:", name, e)
		}
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(directory, "elsewhere"), path); e != nil {
		t.Fatal(e)
	}
	if _, e = s.JournalCheckpoints(tenant, root); !errors.Is(e, ErrStorageChanged) {
		t.Fatal("symlinked record accepted", e)
	}
	if e = s.WriteJournalCheckpoints(tenant, root, want); !errors.Is(e, ErrStorageChanged) {
		t.Fatal("symlinked record replaced", e)
	}
}
