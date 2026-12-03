// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
)

// JournalCheckpoint records that the tenant's metadata journal held the event
// with this sequence and chained hash by RecordedNS, on this host's storage
// clock. A metadata database restored from an older backup no longer has the
// same event at a later checkpoint's sequence (ADR 0079).
type JournalCheckpoint struct {
	Sequence   int64  `json:"sequence"`
	Hash       string `json:"hash"`
	RecordedNS int64  `json:"recorded_ns"`
}

// JournalDivergence records, permanently, that the metadata journal stopped
// matching the storage checkpoints. Objects stored from one transfer window
// before RestorePointNS until DetectedNS may be named by references that the
// restore lost.
type JournalDivergence struct {
	RestorePointNS int64 `json:"restore_point_ns"`
	DetectedNS     int64 `json:"detected_ns"`
	Sequence       int64 `json:"sequence"`
}

// JournalCheckpoints is the bounded storage-side record for one tenant root.
type JournalCheckpoints struct {
	Checkpoints []JournalCheckpoint `json:"checkpoints"`
	Divergences []JournalDivergence `json:"divergences,omitempty"`
}

const (
	// JournalCheckpointFile is kept in the tenant root beside sha256/.
	JournalCheckpointFile     = "journal-checkpoints"
	journalCheckpointNext     = "journal-checkpoints.next"
	MaxJournalCheckpoints     = 64
	MaxJournalDivergences     = 16
	maxJournalCheckpointBytes = 64 << 10
)

var journalHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Valid reports whether the record is well formed: strictly increasing
// sequences, nondecreasing times, chained hashes, ordered divergences and a
// bounded length.
func (c JournalCheckpoints) Valid() bool {
	if len(c.Checkpoints) > MaxJournalCheckpoints || len(c.Divergences) > MaxJournalDivergences {
		return false
	}
	for n, cp := range c.Checkpoints {
		if cp.Sequence < 1 || cp.RecordedNS <= 0 || !journalHash.MatchString(cp.Hash) {
			return false
		}
		if n > 0 && (cp.Sequence <= c.Checkpoints[n-1].Sequence || cp.RecordedNS < c.Checkpoints[n-1].RecordedNS) {
			return false
		}
	}
	for n, d := range c.Divergences {
		if d.RestorePointNS < 0 || d.DetectedNS <= 0 || d.RestorePointNS > d.DetectedNS || d.Sequence < 0 {
			return false
		}
		if n > 0 && d.DetectedNS < c.Divergences[n-1].DetectedNS {
			return false
		}
	}
	return true
}

// Append adds cp and, past the bound, removes the interior checkpoint whose
// removal leaves the smallest gap relative to its age, so the record keeps
// the oldest checkpoint and spaces the rest roughly geometrically: a restore
// from an old backup still finds a nearby matching checkpoint.
func (c *JournalCheckpoints) Append(cp JournalCheckpoint) {
	c.Checkpoints = append(c.Checkpoints, cp)
	for len(c.Checkpoints) > MaxJournalCheckpoints {
		drop, best := 1, 0.0
		for n := 1; n < len(c.Checkpoints)-1; n++ {
			gap := float64(c.Checkpoints[n+1].RecordedNS - c.Checkpoints[n-1].RecordedNS)
			age := float64(cp.RecordedNS-c.Checkpoints[n+1].RecordedNS) + 1
			if score := gap / age; n == 1 || score < best {
				drop, best = n, score
			}
		}
		c.Checkpoints = append(c.Checkpoints[:drop], c.Checkpoints[drop+1:]...)
	}
}

// Diverge records a divergence and restarts the checkpoints at cp, which
// belongs to the journal now in use. Past the bound the two oldest
// divergences merge into one interval covering both.
func (c *JournalCheckpoints) Diverge(d JournalDivergence, cp JournalCheckpoint) {
	c.Divergences = append(c.Divergences, d)
	for len(c.Divergences) > MaxJournalDivergences {
		a, b := c.Divergences[0], c.Divergences[1]
		b.RestorePointNS = min(a.RestorePointNS, b.RestorePointNS)
		c.Divergences = append([]JournalDivergence{b}, c.Divergences[2:]...)
	}
	c.Checkpoints = []JournalCheckpoint{cp}
}

// JournalCheckpoints reads the tenant's checkpoint record. A missing record is
// empty; a malformed one fails closed with ErrStorageChanged.
func (s *Local) JournalCheckpoints(tenant, rootID string) (JournalCheckpoints, error) {
	var c JournalCheckpoints
	root, id, e := s.tenantRoot(tenant)
	if root != nil {
		defer root.Close()
	}
	if errors.Is(e, os.ErrNotExist) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	if id != rootID {
		return c, ErrStorageChanged
	}
	info, e := root.Lstat(JournalCheckpointFile)
	if errors.Is(e, os.ErrNotExist) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	if !info.Mode().IsRegular() || info.Size() > maxJournalCheckpointBytes {
		return c, ErrStorageChanged
	}
	f, e := root.Open(JournalCheckpointFile)
	if e != nil {
		return c, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) {
		return c, ErrStorageChanged
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxJournalCheckpointBytes+1))
	if e != nil {
		return c, e
	}
	if len(raw) > maxJournalCheckpointBytes || json.Unmarshal(raw, &c) != nil || !c.Valid() {
		return JournalCheckpoints{}, ErrStorageChanged
	}
	return c, nil
}

// WriteJournalCheckpoints durably replaces the tenant's checkpoint record.
func (s *Local) WriteJournalCheckpoints(tenant, rootID string, c JournalCheckpoints) error {
	if !c.Valid() {
		return ErrUnsupported
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > maxJournalCheckpointBytes {
		return ErrLimit
	}
	root, id, e := s.tenantRoot(tenant)
	if root != nil {
		defer root.Close()
	}
	if e != nil {
		return e
	}
	if id != rootID {
		return ErrStorageChanged
	}
	if info, e := root.Lstat(journalCheckpointNext); e == nil && !info.Mode().IsRegular() {
		return ErrStorageChanged
	}
	f, e := root.OpenFile(journalCheckpointNext, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	if closeError := f.Close(); e == nil {
		e = closeError
	}
	if e != nil {
		return e
	}
	if info, e := root.Lstat(JournalCheckpointFile); e == nil && !info.Mode().IsRegular() {
		return ErrStorageChanged
	}
	if e = root.Rename(journalCheckpointNext, JournalCheckpointFile); e != nil {
		return e
	}
	return syncRoot(root)
}
