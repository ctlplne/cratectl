// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// StagingReclaimMinimumAge exceeds the longest permitted transfer
// (--transfer-timeout, at most 24 hours) plus the longest retrieval or job
// lease (5 minutes). A staging file younger than this may belong to a live
// writer and is never eligible.
const StagingReclaimMinimumAge = 24*time.Hour + 5*time.Minute

const (
	maxStagingReclaimEntries = 200
	maxStagingReclaimRepairs = 10000
	maxStagingReclaimLegacy  = 100
	maxStagingReclaimPayload = 256 << 10
	maxStagingReclaimUploads = 10000
)

// legacyUploadNeeded is true while an old-protocol upload session may still
// import its acknowledged prefix from uploads/ (ADR 0078). Every path that
// extends a session requires it to be unexpired, and parts_version only rises,
// so once false it stays false.
const legacyUploadNeeded = `state='active' AND parts_version=0 AND offset_bytes>0 AND expires_at>clock_timestamp()`

// legacyUploadsNeeded returns the identifiers of sessions that still need their
// legacy file. Too many fails closed.
func legacyUploadsNeeded(ctx context.Context, tx pgx.Tx) (map[string]bool, error) {
	needed := map[string]bool{}
	rows, e := tx.Query(ctx, `SELECT id FROM cratectl.uploads WHERE `+legacyUploadNeeded+` ORDER BY id LIMIT $1`, maxStagingReclaimUploads+1)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		if len(needed) >= maxStagingReclaimUploads {
			return nil, ErrMetadataLimit
		}
		needed[id] = true
	}
	return needed, rows.Err()
}

// legacyUploadStillNeeded locks the session row, so a concurrent operation
// claim that extended the session commits first and is seen.
func legacyUploadStillNeeded(ctx context.Context, tx pgx.Tx, id string) (bool, error) {
	rows, e := tx.Query(ctx, `SELECT `+legacyUploadNeeded+` FROM cratectl.uploads WHERE id=$1 FOR UPDATE`, id)
	if e != nil {
		return false, e
	}
	defer rows.Close()
	needed := false
	for rows.Next() {
		var live bool
		if e = rows.Scan(&live); e != nil {
			return false, e
		}
		needed = needed || live
	}
	return needed, rows.Err()
}

var (
	ErrStagingReclaimInput         = errors.New("invalid staging reclamation request")
	ErrStagingReclaimInventory     = errors.New("staging reclamation needs a completed inventory of the current storage root")
	ErrStagingReclaimChanged       = errors.New("staging reclamation preview changed")
	ErrStagingReclaimLegacy        = errors.New("staging reclamation has unacknowledged legacy repair jobs")
	ErrStagingReclaimEmpty         = errors.New("no staging file is eligible for reclamation")
	ErrStagingReclaimAuthorization = errors.New("staging reclamation requester authorization changed")
)

type StagingReclaimRequest struct {
	Inventory                 string   `json:"inventory"`
	Reason                    string   `json:"reason"`
	DryRun                    bool     `json:"dry_run"`
	PreviewDigest             string   `json:"preview_digest,omitempty"`
	AcknowledgedLegacyRepairs []string `json:"acknowledged_legacy_repairs,omitempty"`
}

func (r StagingReclaimRequest) Validate() error {
	if _, task, e := ParseJobID(r.Inventory); e != nil || !strings.HasPrefix(task, "inventory-") {
		return ErrStagingReclaimInput
	}
	if !validLifecycleReason(r.Reason) || strings.TrimSpace(r.Reason) == "" || !utf8.ValidString(r.Reason) {
		return ErrStagingReclaimInput
	}
	if r.DryRun {
		if r.PreviewDigest != "" || len(r.AcknowledgedLegacyRepairs) > 0 {
			return ErrStagingReclaimInput
		}
		return nil
	}
	if !uploadDigest.MatchString(r.PreviewDigest) || len(r.AcknowledgedLegacyRepairs) > maxStagingReclaimLegacy || !slices.IsSorted(r.AcknowledgedLegacyRepairs) {
		return ErrStagingReclaimInput
	}
	for n, id := range r.AcknowledgedLegacyRepairs {
		if _, task, e := ParseJobID(id); e != nil || !strings.HasPrefix(task, "repair-") || n > 0 && r.AcknowledgedLegacyRepairs[n-1] == id {
			return ErrStagingReclaimInput
		}
	}
	return nil
}

type StagingReclaimEntry struct {
	blob.StagedFile
	Ordinal int64 `json:"inventory_ordinal"`
}

// StagingReclaimPlan names the exact files an apply may remove. Its digest
// binds the inventory, storage root, age rule, entries and legacy repair jobs.
type StagingReclaimPlan struct {
	Inventory         string                `json:"inventory"`
	Root              string                `json:"storage_identity"`
	MinimumAgeSeconds int64                 `json:"minimum_age_seconds"`
	Entries           []StagingReclaimEntry `json:"entries"`
	LegacyRepairs     []string              `json:"legacy_repairs"`
	Excluded          map[string]int64      `json:"excluded"`
	More              bool                  `json:"more"`
	Digest            string                `json:"preview_digest"`
	SafeToDelete      bool                  `json:"safe_to_delete"`
}

type StagingReclaimOutcome struct {
	StagingReclaimEntry
	Result string `json:"result"`
}

type stagingReclaimPublic struct {
	StagingReclaimPlan
	Reason             string                  `json:"reason"`
	Actor              string                  `json:"actor"`
	Cursor             int                     `json:"cursor"`
	Removing           string                  `json:"removing,omitempty"`
	StopAfterRemoval   bool                    `json:"stop_after_removal,omitempty"`
	Outcomes           []StagingReclaimOutcome `json:"outcomes"`
	AcknowledgedLegacy bool                    `json:"acknowledged_legacy_repairs"`
}
type stagingReclaimPayload struct {
	stagingReclaimPublic
	Requester Identity `json:"requester"`
}

func (p stagingReclaimPayload) valid(tenant string) bool {
	if p.Requester.Tenant != tenant || p.Requester.Actor != p.Actor || len(p.Root) != 64 || len(p.Entries) == 0 || len(p.Entries) > maxStagingReclaimEntries || p.Cursor < 0 || p.Cursor > len(p.Entries) || len(p.Outcomes) != p.Cursor {
		return false
	}
	if p.StopAfterRemoval && p.Removing == "" {
		return false
	}
	if p.Removing != "" && (p.Cursor == len(p.Entries) || p.Entries[p.Cursor].Name != p.Removing) {
		return false
	}
	for _, entry := range p.Entries {
		if !blob.ValidReclaimFile(entry.StagedFile) || len(entry.FileIdentity) != 64 || entry.Size < 0 {
			return false
		}
	}
	return true
}

func publicStagingReclaimPayload(raw json.RawMessage) (json.RawMessage, error) {
	var p stagingReclaimPayload
	if len(raw) > maxStagingReclaimPayload || json.Unmarshal(raw, &p) != nil {
		return nil, ErrConflict
	}
	return json.Marshal(p.stagingReclaimPublic)
}

type repairStagingReferences struct {
	names, files map[string]bool
	legacy       []string
}

// stagingRepairReferences reads every repair job in the tenant, in any state.
// Unreadable payloads fail closed.
func stagingRepairReferences(ctx context.Context, tx pgx.Tx) (repairStagingReferences, error) {
	refs := repairStagingReferences{names: map[string]bool{}, files: map[string]bool{}}
	rows, e := tx.Query(ctx, `SELECT sequence,task,payload FROM cratectl.jobs WHERE kind='storage.repair' ORDER BY sequence,task LIMIT $1`, maxStagingReclaimRepairs+1)
	if e != nil {
		return refs, e
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var j Job
		var raw []byte
		if e = rows.Scan(&j.Sequence, &j.Task, &raw); e != nil {
			return refs, e
		}
		if count++; count > maxStagingReclaimRepairs {
			return refs, ErrMetadataLimit
		}
		var p repairPayload
		if len(raw) > 64<<10 || json.Unmarshal(raw, &p) != nil {
			return refs, ErrConflict
		}
		if p.Source != nil {
			refs.names[p.Source.Name] = true
			refs.files[p.Source.File] = true
		}
		for _, name := range p.Backups {
			refs.names[name] = true
		}
		if p.Installation != nil && p.Installation.PreviousFile != "" {
			refs.files[p.Installation.PreviousFile] = true
		}
		if !p.BackupReservations {
			if len(refs.legacy) >= maxStagingReclaimLegacy {
				return refs, ErrMetadataLimit
			}
			refs.legacy = append(refs.legacy, j.ID())
		}
	}
	if e = rows.Err(); e != nil {
		return refs, e
	}
	slices.Sort(refs.legacy)
	return refs, nil
}

func stagingReclaimPreview(ctx context.Context, tx pgx.Tx, i Identity, input StagingReclaimRequest, root string) (StagingReclaimPlan, error) {
	plan := StagingReclaimPlan{Inventory: input.Inventory, Root: root, MinimumAgeSeconds: int64(StagingReclaimMinimumAge / time.Second), Entries: []StagingReclaimEntry{}, Excluded: map[string]int64{}}
	if i.Role != "admin" {
		return plan, ErrDenied
	}
	if input.Validate() != nil || !uploadDigest.MatchString(root) {
		return plan, ErrStagingReclaimInput
	}
	sequence, task, _ := ParseJobID(input.Inventory)
	var kind, state string
	var raw []byte
	var now time.Time
	e := tx.QueryRow(ctx, `SELECT kind,state,payload,clock_timestamp() FROM cratectl.jobs WHERE sequence=$1 AND task=$2`, sequence, task).Scan(&kind, &state, &raw, &now)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && kind != "storage.inventory" {
		return plan, ErrNotFound
	}
	if e != nil {
		return plan, e
	}
	progress, e := inventoryProgress(raw)
	if e != nil || state != "succeeded" || progress.Phase != "done" || progress.RootIdentity != root {
		return plan, ErrStagingReclaimInventory
	}
	refs, e := stagingRepairReferences(ctx, tx)
	if e != nil {
		return plan, e
	}
	plan.LegacyRepairs = refs.legacy
	if plan.LegacyRepairs == nil {
		plan.LegacyRepairs = []string{}
	}
	needed, e := legacyUploadsNeeded(ctx, tx)
	if e != nil {
		return plan, e
	}
	cutoff := now.Add(-StagingReclaimMinimumAge).UnixNano()
	rows, e := tx.Query(ctx, `SELECT ordinal,area,name_b64,entry_type,expected_layout,size,modified_ns,file_identity FROM cratectl.inventory_entries WHERE sequence=$1 AND task=$2 AND area IN ('staged','uploads') ORDER BY ordinal`, sequence, task)
	if e != nil {
		return plan, e
	}
	defer rows.Close()
	for rows.Next() {
		var entry StagingReclaimEntry
		var area, encoded, entryType string
		var expected bool
		if e = rows.Scan(&entry.Ordinal, &area, &encoded, &entryType, &expected, &entry.Size, &entry.ModifiedNS, &entry.FileIdentity); e != nil {
			return plan, e
		}
		name, decodeError := base64.RawURLEncoding.DecodeString(encoded)
		entry.Name = string(name)
		if area == "uploads" {
			entry.Area = "uploads"
		}
		reason := ""
		switch {
		case entryType != "file":
			reason = "not_regular_file"
		case !expected || decodeError != nil || !blob.ValidReclaimFile(entry.StagedFile):
			reason = "unexpected_name"
		case refs.names[entry.Name] || refs.files[entry.FileIdentity]:
			reason = "repair_reference"
		case entry.Area == "uploads" && needed[entry.Name]:
			reason = "upload_session_active"
		case entry.ModifiedNS > cutoff:
			reason = "recent"
		case len(plan.Entries) >= maxStagingReclaimEntries:
			reason = "batch_limit"
			plan.More = true
		}
		if reason != "" {
			plan.Excluded[reason]++
			continue
		}
		plan.Entries = append(plan.Entries, entry)
	}
	if e = rows.Err(); e != nil {
		return plan, e
	}
	digest, e := json.Marshal(struct {
		Inventory         string                `json:"inventory"`
		Root              string                `json:"storage_identity"`
		MinimumAgeSeconds int64                 `json:"minimum_age_seconds"`
		Entries           []StagingReclaimEntry `json:"entries"`
		LegacyRepairs     []string              `json:"legacy_repairs"`
	}{plan.Inventory, plan.Root, plan.MinimumAgeSeconds, plan.Entries, plan.LegacyRepairs})
	if e != nil {
		return plan, e
	}
	plan.Digest = crypt.Digest(digest)
	return plan, nil
}

// StartStagingReclaim previews, or admits an exact previewed reclamation as an
// integrity job. Admission recomputes the preview in the same transaction and
// requires its digest and every legacy repair job to be acknowledged.
func (s *Store) StartStagingReclaim(ctx context.Context, i Identity, key, fp, root string, input StagingReclaimRequest) (Result, error) {
	if input.DryRun {
		var plan StagingReclaimPlan
		e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
			var e error
			plan, e = stagingReclaimPreview(ctx, tx, i, input, root)
			return e
		})
		return jsonResult(plan, 200, e)
	}
	return s.mutateIntentChecked(ctx, i, key, fp, "storage.staging.reclaim.requested", true, func(tx pgx.Tx) error {
		if i.Role != "admin" {
			return ErrDenied
		}
		return nil
	}, func(tx pgx.Tx) (any, int, error) {
		if i.CredentialHash == "" {
			return nil, 0, ErrStagingReclaimAuthorization
		}
		plan, e := stagingReclaimPreview(ctx, tx, i, input, root)
		if e != nil {
			return nil, 0, e
		}
		if plan.Digest != input.PreviewDigest {
			return nil, 0, ErrStagingReclaimChanged
		}
		acknowledged := input.AcknowledgedLegacyRepairs
		if acknowledged == nil {
			acknowledged = []string{}
		}
		if !slices.Equal(acknowledged, plan.LegacyRepairs) {
			return nil, 0, ErrStagingReclaimLegacy
		}
		if len(plan.Entries) == 0 {
			return nil, 0, ErrStagingReclaimEmpty
		}
		policy, e := queuePolicy(ctx, tx, i.Tenant, "integrity")
		if e != nil {
			return nil, 0, e
		}
		if e = queueRoom(ctx, tx, policy, 1); e != nil {
			return nil, 0, e
		}
		sequence, e := nextEventSequence(ctx, tx, i)
		if e != nil {
			return nil, 0, e
		}
		task := "reclaim-" + crypt.Digest([]byte(i.Actor+"\x00"+key+"\x00"+fp))
		payload := stagingReclaimPayload{stagingReclaimPublic: stagingReclaimPublic{StagingReclaimPlan: plan, Reason: input.Reason, Actor: i.Actor, Outcomes: []StagingReclaimOutcome{}, AcknowledgedLegacy: len(plan.LegacyRepairs) > 0}, Requester: i}
		raw, e := json.Marshal(payload)
		if e != nil || len(raw) > maxStagingReclaimPayload {
			return nil, 0, ErrMetadataLimit
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload)VALUES($1,$2,$3,'integrity','storage.staging_reclaim',$4)`, i.Tenant, sequence, task, raw); e != nil {
			return nil, 0, e
		}
		return map[string]any{"job": (Job{Sequence: sequence, Task: task}).ID(), "state": "queued", "reason": input.Reason, "inventory": plan.Inventory, "storage_identity": plan.Root, "entries": len(plan.Entries), "preview_digest": plan.Digest, "legacy_repairs": plan.LegacyRepairs, "more": plan.More, "security_approval": false}, 202, nil
	})
}

func loadStagingReclaim(ctx context.Context, tx pgx.Tx, i WorkerIdentity, j Job) (stagingReclaimPayload, error) {
	var p stagingReclaimPayload
	if j.Kind != "storage.staging_reclaim" || j.Queue != "integrity" {
		return p, ErrConflict
	}
	var raw []byte
	if e := tx.QueryRow(ctx, `SELECT payload FROM cratectl.jobs WHERE sequence=$1 AND task=$2 AND kind='storage.staging_reclaim'`, j.Sequence, j.Task).Scan(&raw); e != nil {
		return p, e
	}
	if len(raw) > maxStagingReclaimPayload || json.Unmarshal(raw, &p) != nil || !p.valid(i.Tenant) {
		return p, ErrConflict
	}
	return p, nil
}
func saveStagingReclaim(ctx context.Context, tx pgx.Tx, j Job, p stagingReclaimPayload) error {
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	if len(raw) > maxStagingReclaimPayload {
		return ErrMetadataLimit
	}
	_, e = tx.Exec(ctx, `UPDATE cratectl.jobs SET payload=$1,updated_at=clock_timestamp() WHERE sequence=$2 AND task=$3`, raw, j.Sequence, j.Task)
	return e
}
func currentStagingRequester(ctx context.Context, tx pgx.Tx, p stagingReclaimPayload) error {
	if p.Requester.CredentialHash == "" || p.Requester.Role != "admin" {
		return ErrStagingReclaimAuthorization
	}
	if e := checkIdentity(ctx, tx, p.Requester); e != nil {
		if errors.Is(e, ErrUnauthenticated) {
			return ErrStagingReclaimAuthorization
		}
		return e
	}
	return nil
}

// StagingReclaimStep is the next exact file the worker may remove.
type StagingReclaimStep struct {
	Root  string
	Entry StagingReclaimEntry
	Done  bool
}

// NextStagingReclaim rechecks the requester, legacy repair acknowledgement and
// repair references for the next entry, skips a now-referenced entry, and
// commits the intent to remove the selected name before the worker touches it.
func (s *Store) NextStagingReclaim(ctx context.Context, i WorkerIdentity, j Job) (StagingReclaimStep, error) {
	var step StagingReclaimStep
	e := s.workerTx(ctx, i, func(tx pgx.Tx) error {
		state, e := leasedJob(ctx, tx, j)
		if e != nil {
			return e
		}
		p, e := loadStagingReclaim(ctx, tx, i, j)
		if e != nil {
			return e
		}
		step.Root = p.Root
		if p.Removing != "" {
			// A previous attempt recorded intent; finish that entry first, even
			// after cancellation, so its effect is always recorded.
			step.Entry = p.Entries[p.Cursor]
			return nil
		}
		if state == "cancel_requested" {
			return ErrJobCancelled
		}
		if e = currentStagingRequester(ctx, tx, p); e != nil {
			return e
		}
		refs, e := stagingRepairReferences(ctx, tx)
		if e != nil {
			return e
		}
		for _, id := range refs.legacy {
			if !slices.Contains(p.LegacyRepairs, id) {
				return ErrStagingReclaimLegacy
			}
		}
		changed := false
		for p.Cursor < len(p.Entries) {
			entry := p.Entries[p.Cursor]
			result := ""
			if refs.names[entry.Name] || refs.files[entry.FileIdentity] {
				result = "repair_reference"
			} else if entry.Area == "uploads" {
				needed, e := legacyUploadStillNeeded(ctx, tx, entry.Name)
				if e != nil {
					return e
				}
				if needed {
					result = "upload_session_active"
				}
			}
			if result == "" {
				p.Removing = entry.Name
				step.Entry = entry
				changed = true
				break
			}
			p.Outcomes = append(p.Outcomes, StagingReclaimOutcome{StagingReclaimEntry: entry, Result: result})
			p.Cursor++
			changed = true
		}
		if p.Removing == "" {
			step.Done = true
		}
		if !changed {
			return nil
		}
		return saveStagingReclaim(ctx, tx, j, p)
	})
	return step, e
}

// RecordStagingReclaim records the physical result for the entry whose intent
// was committed, and journals a tombstone when the name no longer exists.
func (s *Store) RecordStagingReclaim(ctx context.Context, i WorkerIdentity, j Job, entry StagingReclaimEntry, result string) error {
	switch result {
	case "removed", "absent", "changed":
	default:
		return ErrConflict
	}
	return s.workerTx(ctx, i, func(tx pgx.Tx) error {
		if _, e := leasedJob(ctx, tx, j); e != nil {
			return e
		}
		p, e := loadStagingReclaim(ctx, tx, i, j)
		if e != nil {
			return e
		}
		if p.Removing == "" || p.Entries[p.Cursor] != entry {
			return ErrConflict
		}
		if result == "absent" {
			// Intent preceded the effect, so this may be this job's own removal
			// whose record was lost, or another actor's.
			result = "absent_after_intent"
		}
		p.Outcomes = append(p.Outcomes, StagingReclaimOutcome{StagingReclaimEntry: entry, Result: result})
		p.Cursor++
		p.Removing = ""
		p.StopAfterRemoval = false
		if result != "changed" {
			data := map[string]any{"job": j.ID(), "generation": j.Generation, "inventory": p.Inventory, "storage_identity": p.Root, "name": entry.Name, "file_identity": entry.FileIdentity, "size": entry.Size, "modified_ns": entry.ModifiedNS, "result": result, "reason": p.Reason}
			if entry.Area != "" {
				data["area"] = entry.Area
			}
			if e = appendEventIntent(ctx, tx, Identity{Tenant: i.Tenant, Actor: i.Actor, Role: "worker"}, "storage.staging.reclaimed", data, false); e != nil {
				return e
			}
		}
		return saveStagingReclaim(ctx, tx, j, p)
	})
}

// FinishStagingReclaim completes a job only after every entry has an outcome.
func (s *Store) FinishStagingReclaim(ctx context.Context, i WorkerIdentity, j Job) (string, error) {
	return s.finishJob(ctx, i, j, func(tx pgx.Tx) (string, string, error) {
		p, e := loadStagingReclaim(ctx, tx, i, j)
		if e != nil {
			return "", "", e
		}
		if p.Removing != "" || p.Cursor != len(p.Entries) {
			return "", "", ErrConflict
		}
		return "succeeded", "", nil
	})
}
