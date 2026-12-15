// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// runReleaseVerify checks a release evidence bundle offline: its manifest
// digest, that its journal events are exactly the originals in a separately
// verified, externally signed journal export, that those events record this
// manifest, its approvals and its promotions, and optionally that artifact
// files carry the manifest's digests.
func runReleaseVerify(args []string, out io.Writer) error {
	f := flag.NewFlagSet("release-verify", flag.ContinueOnError)
	checkpointFiles := journalCheckpointFlags(f)
	evidenceFile := f.String("evidence", "", "release evidence JSON from GET /api/v1/releases/{name}/{version}/evidence")
	journalFile := f.String("journal-file", "", "canonical journal JSONL export covering the release events")
	tenant := f.String("journal-tenant", "", "tenant from the separately trusted checkpoint")
	through := f.String("journal-through", "", "exact terminal sequence of the signed checkpoint")
	throughHash := f.String("journal-through-hash", "", "exact terminal SHA-256 of the signed checkpoint")
	artifacts := f.String("artifacts", "", "optional directory holding REPOSITORY/PATH copies of the manifest artifacts")
	budget := f.Int64("max-bytes", 1<<30, "maximum journal input bytes, 1–68719476736")
	timeout := f.Duration("timeout", 5*time.Minute, "bounded verification time, at most 1h")
	if err := f.Parse(args); err != nil {
		return err
	}
	headSequence, err := strconv.ParseInt(*through, 10, 64)
	head := crypt.JournalAnchor{Tenant: *tenant, Sequence: headSequence, Hash: *throughHash}
	start := crypt.JournalAnchor{Tenant: *tenant}
	if f.NArg() != 0 || *evidenceFile == "" || *journalFile == "" || err != nil || strconv.FormatInt(headSequence, 10) != *through || !head.Valid() || headSequence < 1 || *budget < 1 || *budget > crypt.MaxJournalInputBytes || *timeout <= 0 || *timeout > time.Hour {
		return errors.New("supply evidence, journal-file, journal-tenant and the signed checkpoint's exact journal-through and journal-through-hash")
	}
	signature, err := checkpointFiles.verify(head)
	if err != nil {
		return err
	}
	if signature == nil {
		return errors.New("release evidence attribution requires the external checkpoint statement, signature and independently trusted public key")
	}
	raw, err := configfile.ReadBytes(*evidenceFile, 64<<20, false)
	if err != nil {
		return errors.New("cannot read bounded release evidence")
	}
	var evidence store.ReleaseEvidence
	if json.Unmarshal(raw, &evidence) != nil || evidence.Format != store.ReleaseEvidenceFormat || evidence.Tenant != *tenant || len(evidence.Events) == 0 || len(evidence.Events) > store.MaxReleaseEvidenceEvents {
		return errors.New("evidence is not a release evidence bundle for this tenant")
	}
	release := evidence.Release
	if store.ReleaseManifestDigest(release.Manifest) != release.ManifestDigest {
		return errors.New("the release manifest does not match its manifest digest")
	}
	sequences := make([]int64, 0, len(evidence.Events))
	for _, e := range evidence.Events {
		if slices.Contains(sequences, e.Sequence) || crypt.VerifyJournalEvent(*tenant, e) != nil {
			return fmt.Errorf("evidence event %d is malformed or repeated", e.Sequence)
		}
		sequences = append(sequences, e.Sequence)
	}
	input, err := configfile.OpenBounded(*journalFile, *budget, true)
	if err != nil {
		return errors.New("cannot open bounded private journal export")
	}
	defer input.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	receipt, originals, err := crypt.VerifyJournalExportEvents(ctx, input, start, head, *budget, sequences, 64<<20)
	if err != nil {
		return errors.New("the journal export did not verify against the signed checkpoint, or lacks an evidence event")
	}
	bySequence := map[int64]crypt.JournalEvent{}
	for _, e := range originals {
		bySequence[e.Sequence] = e
	}
	type payload struct {
		Actor string          `json:"actor"`
		Kind  string          `json:"kind"`
		Data  json.RawMessage `json:"data"`
	}
	created, promoted := false, map[string]bool{}
	decisions := map[string]string{}
	for _, e := range evidence.Events {
		original, ok := bySequence[e.Sequence]
		if !ok || original != e {
			return fmt.Errorf("evidence event %d differs from the verified journal", e.Sequence)
		}
		var p payload
		if json.Unmarshal([]byte(e.Payload), &p) != nil {
			return fmt.Errorf("event %d has no readable payload", e.Sequence)
		}
		var data struct {
			Name           string                   `json:"name"`
			Version        string                   `json:"version"`
			ManifestDigest string                   `json:"manifest_digest"`
			Manifest       []store.ReleaseArtifact  `json:"manifest"`
			Stage          string                   `json:"stage"`
			Decision       string                   `json:"decision"`
			Reason         string                   `json:"reason"`
			Promotions     []store.ReleasePromotion `json:"promotions"`
		}
		if json.Unmarshal(p.Data, &data) != nil || data.Name != release.Name || data.Version != release.Version {
			return fmt.Errorf("event %d does not record this release", e.Sequence)
		}
		switch p.Kind {
		case "release.created":
			if data.ManifestDigest != release.ManifestDigest || store.ReleaseManifestDigest(data.Manifest) != release.ManifestDigest || p.Actor != release.Creator {
				return errors.New("the journaled release differs from the evidence manifest or creator")
			}
			created = true
		case "release.decided":
			decisions[data.Stage+"\x00"+p.Actor] = data.Decision + "\x00" + data.Reason
		case "release.promoted":
			for _, promotion := range data.Promotions {
				if promotion.State == "promoted" {
					promoted[promotion.Stage] = true
				}
			}
		}
	}
	if !created {
		return errors.New("no journaled creation of this release is included")
	}
	for _, a := range release.Approvals {
		if decisions[a.Stage+"\x00"+a.Approver] != a.Decision+"\x00"+a.Reason {
			return fmt.Errorf("approval by %s for %s is not the latest journaled decision", a.Approver, a.Stage)
		}
		if a.Approver == release.Creator {
			return errors.New("the release creator appears as an approver")
		}
	}
	promotedStages := []string{}
	for _, p := range release.Promotions {
		if p.State == "promoted" {
			if !promoted[p.Stage] {
				return fmt.Errorf("promotion to %s is not journaled", p.Stage)
			}
			promotedStages = append(promotedStages, p.Stage)
		}
	}
	checkedFiles := 0
	if *artifacts != "" {
		root, err := os.OpenRoot(*artifacts)
		if err != nil {
			return errors.New("cannot open the artifact directory")
		}
		defer root.Close()
		for _, a := range release.Manifest {
			file, err := root.Open(filepath.FromSlash(a.Repository + "/" + a.Path))
			if err != nil {
				return fmt.Errorf("artifact %s/%s is missing", a.Repository, a.Path)
			}
			h := crypt.SHA256()
			n, err := io.Copy(h, io.LimitReader(file, a.Size+1))
			file.Close()
			if err != nil || n != a.Size || fmt.Sprintf("%x", h.Sum(nil)) != a.Digest {
				return fmt.Errorf("artifact %s/%s does not match its manifest digest", a.Repository, a.Path)
			}
			checkedFiles++
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"verified":        true,
		"release":         release.Name,
		"version":         release.Version,
		"manifest_digest": release.ManifestDigest,
		"artifacts":       len(release.Manifest),
		"checked_files":   checkedFiles,
		"approvals":       len(release.Approvals),
		"promoted_stages": promotedStages,
		"journal_events":  len(evidence.Events),
		"journal":         receipt,
		"checkpoint":      signature,
		"builds_included": len(evidence.Builds),
		"trust":           strings.TrimSpace("The journal events match a hash chain ending at a checkpoint whose signature verifies under the supplied public key, and they record this manifest, its approvals and promotions. Trust rests on that key; this does not prove that deployed copies are still running or that unobserved external effects happened."),
	})
}
