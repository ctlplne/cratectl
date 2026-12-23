// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// CASReclaimMinimumAge exceeds the longest permitted transfer plus one proxy
// lease. Every Put leaves a fresh inode, so an object observed older than this
// has no Put whose reference can still commit (ADR 0077).
const CASReclaimMinimumAge = 24*time.Hour + 5*time.Minute

const (
	maxCASReclaimEntries = 200
	maxCASReclaimScanned = 20000
	casReclaimChunk      = 500
	maxCASReclaimPayload = 256 << 10
)

var (
	ErrCASReclaimInput         = errors.New("invalid CAS reclamation request")
	ErrCASReclaimInventory     = errors.New("CAS reclamation needs a completed inventory of the current storage root")
	ErrCASReclaimChanged       = errors.New("CAS reclamation preview changed")
	ErrCASReclaimEmpty         = errors.New("no stored object is eligible for reclamation")
	ErrCASReclaimBusy          = errors.New("storage inspection or reclamation is in progress")
	ErrCASReclaimAuthorization = errors.New("CAS reclamation requester authorization changed")
)

// casReclaimLock is the tenant fence that every reference insert takes shared.
const casReclaimLock = `SELECT pg_advisory_xact_lock(hashtext('cratectl.cas_reclamation'), hashtext($1))`

type CASReclaimRequest struct {
	Inventory     string `json:"inventory"`
	Reason        string `json:"reason"`
	DryRun        bool   `json:"dry_run"`
	PreviewDigest string `json:"preview_digest,omitempty"`
}

func (r CASReclaimRequest) Validate() error {
	if _, task, e := ParseJobID(r.Inventory); e != nil || !strings.HasPrefix(task, "inventory-") {
		return ErrCASReclaimInput
	}
	if !validLifecycleReason(r.Reason) || strings.TrimSpace(r.Reason) == "" || !utf8.ValidString(r.Reason) {
		return ErrCASReclaimInput
	}
	if r.DryRun {
		if r.PreviewDigest != "" {
			return ErrCASReclaimInput
		}
		return nil
	}
	if !uploadDigest.MatchString(r.PreviewDigest) {
		return ErrCASReclaimInput
	}
	return nil
}

type CASReclaimEntry struct {
	blob.CASFile
	Ordinal int64 `json:"inventory_ordinal"`
}

// CASReclaimPlan names the exact objects an apply may remove. Its digest binds
// the inventory, storage root, age rule and entries.
type CASReclaimPlan struct {
	Inventory         string            `json:"inventory"`
	Root              string            `json:"storage_identity"`
	MinimumAgeSeconds int64             `json:"minimum_age_seconds"`
	Entries           []CASReclaimEntry `json:"entries"`
	Excluded          map[string]int64  `json:"excluded"`
	More              bool              `json:"more"`
	Digest            string            `json:"preview_digest"`
	SafeToDelete      bool              `json:"safe_to_delete"`
	Journal           JournalContinuity `json:"journal_continuity"`
}

type CASReclaimOutcome struct {
	CASReclaimEntry
	Result string `json:"result"`
}

type casReclaimPublic struct {
	CASReclaimPlan
	Reason           string              `json:"reason"`
	Actor            string              `json:"actor"`
	Cursor           int                 `json:"cursor"`
	Removing         string              `json:"removing,omitempty"`
	StopAfterRemoval bool                `json:"stop_after_removal,omitempty"`
	Outcomes         []CASReclaimOutcome `json:"outcomes"`
}
type casReclaimPayload struct {
	casReclaimPublic
	Requester Identity `json:"requester"`
}

func (p casReclaimPayload) valid(tenant string) bool {
	if p.Requester.Tenant != tenant || p.Requester.Actor != p.Actor || len(p.Root) != 64 || len(p.Entries) == 0 || len(p.Entries) > maxCASReclaimEntries || p.Cursor < 0 || p.Cursor > len(p.Entries) || len(p.Outcomes) != p.Cursor {
		return false
	}
	if p.StopAfterRemoval && p.Removing == "" {
		return false
	}
	if p.Removing != "" && (p.Cursor == len(p.Entries) || p.Entries[p.Cursor].Digest != p.Removing) {
		return false
	}
	for _, entry := range p.Entries {
		if !uploadDigest.MatchString(entry.Digest) || len(entry.FileIdentity) != 64 || entry.Size < 0 {
			return false
		}
	}
	return true
}

func publicCASReclaimPayload(raw json.RawMessage) (json.RawMessage, error) {
	var p casReclaimPayload
	if len(raw) > maxCASReclaimPayload || json.Unmarshal(raw, &p) != nil {
		return nil, ErrConflict
	}
	return json.Marshal(p.casReclaimPublic)
}

// casReferenced returns the digests that any reference column names. It
// matches both bare and sha256:-prefixed values.
func casReferenced(ctx context.Context, tx pgx.Tx, digests []string) (map[string]bool, error) {
	found := map[string]bool{}
	if len(digests) == 0 {
		return found, nil
	}
	prefixed := make([]string, len(digests))
	for n, d := range digests {
		prefixed[n] = "sha256:" + d
	}
	parts := []string{}
	for _, t := range append(slices.Clone(casReferenceColumns), casReferenceColumnsV22...) {
		for _, c := range t.Columns {
			q := pgx.Identifier{"cratectl", t.Table}.Sanitize()
			col := pgx.Identifier{c}.Sanitize()
			parts = append(parts, `SELECT regexp_replace(r.`+col+`,'^sha256:','') FROM `+q+` r WHERE (r.`+col+`=ANY($1) OR r.`+col+`=ANY($2))`+casReferenceFilter[t.Table])
		}
	}
	// Release manifests name exact bytes that must outlive their artifact
	// rows (ADR 0135).
	parts = append(parts, `SELECT m->>'digest' FROM cratectl.releases r, jsonb_array_elements(r.manifest) m WHERE m->>'digest'=ANY($1)`)
	rows, e := tx.Query(ctx, strings.Join(parts, " UNION ")+` LIMIT 100000`, digests, prefixed)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if e = rows.Scan(&d); e != nil {
			return nil, e
		}
		found[d] = true
	}
	return found, rows.Err()
}

// A purged tombstone, a tag of a purged image and a terminal export's immutable item list are
// historical records (ADRs 0156 and 0050). Only a committed cancellation
// or expiry releases payloads. Time alone never releases a pin. An upload
// needs its chunks until it is finished, cancelled or expired. Manifest,
// proof and requirement references remain unconditional.
var casReferenceFilter = map[string]string{
	"artifact_export_items":     ` AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_exports s WHERE (s.tenant,s.id)=(r.tenant,r.export_id) AND s.state IN ('cancelled','expired'))`,
	"artifact_export_set_items": ` AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_export_sets s WHERE (s.tenant,s.id)=(r.tenant,r.set_id) AND s.state IN ('cancelled','expired'))`,
	"artifacts":                 ` AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE (l.tenant,l.repository,l.path)=(r.tenant,r.repository,r.path) AND l.purged_at IS NOT NULL)`,
	"artifact_lifecycle":        ` AND r.purged_at IS NULL`,
	"upload_parts":              ` AND EXISTS(SELECT 1 FROM cratectl.uploads u WHERE (u.tenant,u.id)=(r.tenant,r.upload_id) AND u.state='active' AND u.expires_at>clock_timestamp())`,
	"tags":                      ` AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE (l.tenant,l.repository,l.path)=(r.tenant,r.repository,r.image||'/manifests/'||r.digest) AND l.purged_at IS NOT NULL)`,
}

// casReclaimBusy reports whether an inventory, integrity inspection or other
// CAS reclamation could observe objects while this one removes them.
func casReclaimBusy(ctx context.Context, tx pgx.Tx, except Job) error {
	var busy bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.jobs WHERE kind IN ('storage.inventory','storage.sweep','storage.integrity','storage.cas_reclaim') AND state NOT IN ('succeeded','failed','cancelled','uncertain') AND NOT (sequence=$1 AND task=$2))`, except.Sequence, except.Task).Scan(&busy); e != nil {
		return e
	}
	if busy {
		return ErrCASReclaimBusy
	}
	return nil
}

func casReclaimPreview(ctx context.Context, tx pgx.Tx, i Identity, input CASReclaimRequest, root string, checkpoints blob.JournalCheckpoints) (CASReclaimPlan, error) {
	plan := CASReclaimPlan{Inventory: input.Inventory, Root: root, MinimumAgeSeconds: int64(CASReclaimMinimumAge / time.Second), Entries: []CASReclaimEntry{}, Excluded: map[string]int64{}}
	if i.Role != "admin" {
		return plan, ErrDenied
	}
	if input.Validate() != nil || !uploadDigest.MatchString(root) {
		return plan, ErrCASReclaimInput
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
		return plan, ErrCASReclaimInventory
	}
	if e = casReclaimBusy(ctx, tx, Job{}); e != nil {
		return plan, e
	}
	cutoff := now.Add(-CASReclaimMinimumAge).UnixNano()
	// Storage checkpoints prove which objects predate every reference the
	// database may have lost to a restore (ADR 0079).
	if plan.Journal, e = journalContinuity(ctx, tx, checkpoints); e != nil {
		return plan, e
	}
	// The latest hash observation of each object must be a clean match.
	rows, e := tx.Query(ctx, `SELECT e.ordinal,e.name_b64,e.entry_type,e.expected_layout,e.size,e.modified_ns,e.file_identity,e.digest,
 COALESCE((SELECT o.status FROM cratectl.inventory_observations o WHERE o.sequence=e.sequence AND o.task=e.task AND o.ordinal=e.ordinal ORDER BY o.pass DESC,o.generation DESC LIMIT 1),'')
 FROM cratectl.inventory_entries e WHERE e.sequence=$1 AND e.task=$2 AND e.area='cas' ORDER BY e.ordinal LIMIT $3`, sequence, task, maxCASReclaimScanned+1)
	if e != nil {
		return plan, e
	}
	candidates := []CASReclaimEntry{}
	scanned := 0
	for rows.Next() {
		var entry CASReclaimEntry
		var encoded, entryType, status string
		var expected bool
		if e = rows.Scan(&entry.Ordinal, &encoded, &entryType, &expected, &entry.Size, &entry.ModifiedNS, &entry.FileIdentity, &entry.Digest, &status); e != nil {
			rows.Close()
			return plan, e
		}
		if scanned++; scanned > maxCASReclaimScanned {
			plan.More = true
			break
		}
		name, decodeError := base64.RawURLEncoding.DecodeString(encoded)
		reason := ""
		switch {
		case entryType != "file":
			reason = "not_regular_file"
		case !expected || decodeError != nil || string(name) != entry.Digest || !uploadDigest.MatchString(entry.Digest) || len(entry.FileIdentity) != 64:
			reason = "unexpected_layout"
		case status != "verified":
			reason = "integrity_finding"
		case entry.ModifiedNS > cutoff:
			reason = "recent"
		default:
			reason = plan.Journal.Excludes(entry.ModifiedNS)
		}
		if reason != "" {
			plan.Excluded[reason]++
			continue
		}
		candidates = append(candidates, entry)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return plan, e
	}
	for start := 0; start < len(candidates); start += casReclaimChunk {
		chunk := candidates[start:min(start+casReclaimChunk, len(candidates))]
		digests := make([]string, len(chunk))
		for n, entry := range chunk {
			digests[n] = entry.Digest
		}
		referenced, e := casReferenced(ctx, tx, digests)
		if e != nil {
			return plan, e
		}
		for _, entry := range chunk {
			switch {
			case referenced[entry.Digest]:
				plan.Excluded["referenced"]++
			case len(plan.Entries) >= maxCASReclaimEntries:
				plan.Excluded["batch_limit"]++
				plan.More = true
			default:
				plan.Entries = append(plan.Entries, entry)
			}
		}
	}
	digest, e := json.Marshal(struct {
		Inventory         string            `json:"inventory"`
		Root              string            `json:"storage_identity"`
		MinimumAgeSeconds int64             `json:"minimum_age_seconds"`
		Entries           []CASReclaimEntry `json:"entries"`
	}{plan.Inventory, plan.Root, plan.MinimumAgeSeconds, plan.Entries})
	if e != nil {
		return plan, e
	}
	plan.Digest = crypt.Digest(digest)
	return plan, nil
}

// StartCASReclaim previews, or admits an exact previewed reclamation as an
// integrity job. Admission recomputes the preview in the same transaction.
func (s *Store) StartCASReclaim(ctx context.Context, i Identity, key, fp, root string, checkpoints blob.JournalCheckpoints, input CASReclaimRequest) (Result, error) {
	if input.DryRun {
		var plan CASReclaimPlan
		e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
			var e error
			plan, e = casReclaimPreview(ctx, tx, i, input, root, checkpoints)
			return e
		})
		return jsonResult(plan, 200, e)
	}
	return s.mutateIntentChecked(ctx, i, key, fp, "storage.cas.reclaim.requested", true, func(tx pgx.Tx) error {
		if i.Role != "admin" {
			return ErrDenied
		}
		return nil
	}, func(tx pgx.Tx) (any, int, error) {
		if i.CredentialHash == "" {
			return nil, 0, ErrCASReclaimAuthorization
		}
		plan, e := casReclaimPreview(ctx, tx, i, input, root, checkpoints)
		if e != nil {
			return nil, 0, e
		}
		if plan.Digest != input.PreviewDigest {
			return nil, 0, ErrCASReclaimChanged
		}
		if len(plan.Entries) == 0 {
			return nil, 0, ErrCASReclaimEmpty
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
		task := "casreclaim-" + crypt.Digest([]byte(i.Actor+"\x00"+key+"\x00"+fp))
		payload := casReclaimPayload{casReclaimPublic: casReclaimPublic{CASReclaimPlan: plan, Reason: input.Reason, Actor: i.Actor, Outcomes: []CASReclaimOutcome{}}, Requester: i}
		raw, e := json.Marshal(payload)
		if e != nil || len(raw) > maxCASReclaimPayload {
			return nil, 0, ErrMetadataLimit
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload)VALUES($1,$2,$3,'integrity','storage.cas_reclaim',$4)`, i.Tenant, sequence, task, raw); e != nil {
			return nil, 0, e
		}
		return map[string]any{"job": (Job{Sequence: sequence, Task: task}).ID(), "state": "queued", "inventory": plan.Inventory, "storage_identity": plan.Root, "entries": len(plan.Entries), "preview_digest": plan.Digest, "more": plan.More, "security_approval": false}, 202, nil
	})
}

func loadCASReclaim(ctx context.Context, tx pgx.Tx, i WorkerIdentity, j Job) (casReclaimPayload, error) {
	var p casReclaimPayload
	if j.Kind != "storage.cas_reclaim" || j.Queue != "integrity" {
		return p, ErrConflict
	}
	var raw []byte
	if e := tx.QueryRow(ctx, `SELECT payload FROM cratectl.jobs WHERE sequence=$1 AND task=$2 AND kind='storage.cas_reclaim'`, j.Sequence, j.Task).Scan(&raw); e != nil {
		return p, e
	}
	if len(raw) > maxCASReclaimPayload || json.Unmarshal(raw, &p) != nil || !p.valid(i.Tenant) {
		return p, ErrConflict
	}
	return p, nil
}
func saveCASReclaim(ctx context.Context, tx pgx.Tx, j Job, p casReclaimPayload) error {
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	if len(raw) > maxCASReclaimPayload {
		return ErrMetadataLimit
	}
	_, e = tx.Exec(ctx, `UPDATE cratectl.jobs SET payload=$1,updated_at=clock_timestamp() WHERE sequence=$2 AND task=$3`, raw, j.Sequence, j.Task)
	return e
}

// CASQuarantineName is the deterministic quarantine name for one entry of a
// job, so a resumed worker finds an object it already renamed.
func CASQuarantineName(j Job, cursor int, digest string) string {
	sum := crypt.Digest([]byte(j.ID() + "\x00" + strconv.Itoa(cursor) + "\x00" + digest))
	return "reclaim-" + base64.RawURLEncoding.EncodeToString([]byte(sum))[:43]
}

// CASReclaimStep is the next exact object the worker may remove.
type CASReclaimStep struct {
	Root       string
	Entry      CASReclaimEntry
	Quarantine string
	Done       bool
}

// NextCASReclaim takes the tenant reference fence exclusively, rechecks the
// requester and every reference column for the next entry, skips a
// now-referenced entry, and commits the reclamation record and removal intent
// before the worker touches the object.
func (s *Store) NextCASReclaim(ctx context.Context, i WorkerIdentity, j Job, root string, checkpoints blob.JournalCheckpoints) (CASReclaimStep, error) {
	var step CASReclaimStep
	e := s.workerTx(ctx, i, func(tx pgx.Tx) error {
		state, e := leasedJob(ctx, tx, j)
		if e != nil {
			return e
		}
		p, e := loadCASReclaim(ctx, tx, i, j)
		if e != nil {
			return e
		}
		step.Root = p.Root
		if p.Removing != "" {
			// Finish the recorded intent first, even after cancellation.
			step.Entry = p.Entries[p.Cursor]
			step.Quarantine = CASQuarantineName(j, p.Cursor, step.Entry.Digest)
			return nil
		}
		if state == "cancel_requested" {
			return ErrJobCancelled
		}
		if p.Requester.CredentialHash == "" || p.Requester.Role != "admin" {
			return ErrCASReclaimAuthorization
		}
		if e = checkIdentity(ctx, tx, p.Requester); e != nil {
			if errors.Is(e, ErrUnauthenticated) {
				return ErrCASReclaimAuthorization
			}
			return e
		}
		if e = casReclaimBusy(ctx, tx, j); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, casReclaimLock, i.Tenant); e != nil {
			return e
		}
		// The checkpoints must come from the storage root the job previewed.
		if root != p.Root {
			return blob.ErrStorageChanged
		}
		continuity, e := journalContinuity(ctx, tx, checkpoints)
		if e != nil {
			return e
		}
		changed := false
		for p.Cursor < len(p.Entries) {
			entry := p.Entries[p.Cursor]
			if reason := continuity.Excludes(entry.ModifiedNS); reason != "" {
				p.Outcomes = append(p.Outcomes, CASReclaimOutcome{CASReclaimEntry: entry, Result: reason})
				p.Cursor++
				changed = true
				continue
			}
			referenced, e := casReferenced(ctx, tx, []string{entry.Digest})
			if e != nil {
				return e
			}
			if !referenced[entry.Digest] {
				if _, e = tx.Exec(ctx, `INSERT INTO cratectl.cas_reclamations(tenant,digest,job) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, i.Tenant, entry.Digest, j.ID()); e != nil {
					return e
				}
				p.Removing = entry.Digest
				step.Entry = entry
				step.Quarantine = CASQuarantineName(j, p.Cursor, entry.Digest)
				changed = true
				break
			}
			p.Outcomes = append(p.Outcomes, CASReclaimOutcome{CASReclaimEntry: entry, Result: "referenced"})
			p.Cursor++
			changed = true
		}
		if p.Removing == "" {
			step.Done = true
		}
		if !changed {
			return nil
		}
		return saveCASReclaim(ctx, tx, j, p)
	})
	return step, e
}

// RecordCASReclaim records the physical result for the entry whose intent was
// committed, and journals a tombstone when the object no longer exists.
func (s *Store) RecordCASReclaim(ctx context.Context, i WorkerIdentity, j Job, entry CASReclaimEntry, result string) error {
	switch result {
	case "removed", "absent", "changed":
	default:
		return ErrConflict
	}
	return s.workerTx(ctx, i, func(tx pgx.Tx) error {
		if _, e := leasedJob(ctx, tx, j); e != nil {
			return e
		}
		p, e := loadCASReclaim(ctx, tx, i, j)
		if e != nil {
			return e
		}
		if p.Removing == "" || p.Entries[p.Cursor] != entry {
			return ErrConflict
		}
		if result == "absent" {
			result = "absent_after_intent"
		}
		p.Outcomes = append(p.Outcomes, CASReclaimOutcome{CASReclaimEntry: entry, Result: result})
		p.Cursor++
		p.Removing = ""
		p.StopAfterRemoval = false
		if result != "changed" {
			if e = appendEventIntent(ctx, tx, Identity{Tenant: i.Tenant, Actor: i.Actor, Role: "worker"}, "storage.cas.reclaimed", map[string]any{"job": j.ID(), "generation": j.Generation, "inventory": p.Inventory, "storage_identity": p.Root, "digest": entry.Digest, "file_identity": entry.FileIdentity, "size": entry.Size, "modified_ns": entry.ModifiedNS, "result": result, "reason": p.Reason}, false); e != nil {
				return e
			}
		}
		return saveCASReclaim(ctx, tx, j, p)
	})
}

// FinishCASReclaim completes a job only after every entry has an outcome.
func (s *Store) FinishCASReclaim(ctx context.Context, i WorkerIdentity, j Job) (string, error) {
	return s.finishJob(ctx, i, j, func(tx pgx.Tx) (string, string, error) {
		p, e := loadCASReclaim(ctx, tx, i, j)
		if e != nil {
			return "", "", e
		}
		if p.Removing != "" || p.Cursor != len(p.Entries) {
			return "", "", ErrConflict
		}
		return "succeeded", "", nil
	})
}

// ErrCASReferenceFenced is reported when a reference insert raced with a CAS
// reclamation of the same digest. The whole request may be retried.
var ErrCASReferenceFenced = errors.New("stored object was reclaimed while the reference was being recorded")

// CASReferenceFenced reports whether e is the reference fence's
// serialization failure.
func CASReferenceFenced(e error) bool {
	var pg *pgconn.PgError
	return errors.Is(e, ErrCASReferenceFenced) || errors.As(e, &pg) && pg.Code == "40001"
}
