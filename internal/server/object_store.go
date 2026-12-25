// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

var digestRule = regexp.MustCompile(`^[a-f0-9]{64}$`)

// bucketObject is one object's bucket copy state.
type bucketObject struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	State  string `json:"state"`
}

// objectStoreManagement serves the bucket copy audit and repair (ADR 0189):
// POST /api/v1/maintenance/object-store/audit pages through the tenant's
// referenced objects and reports bucket copies that are missing or have
// another size; POST /api/v1/maintenance/object-store/repair previews, or
// with an idempotency key applies, restoring named objects' bucket copies
// from verified local copies. Administrators only.
func (s *Server) objectStoreManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "maintenance/object-store/audit" && p != "maintenance/object-store/repair" {
		return false
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "method_not_allowed", "Audit or repair the object store with POST.")
		return true
	}
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	if !s.Blobs.HasRemote() {
		fail(w, 409, "object_store_required", "Configure an object store (--object-store-config) before auditing or repairing it.")
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 128<<10))
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	// check reads bucket states a few at a time.
	check := func(objects []store.TierDigest, apply bool) ([]bucketObject, error) {
		out := make([]bucketObject, len(objects))
		var wait sync.WaitGroup
		var mu sync.Mutex
		var first error
		slots := make(chan struct{}, 8)
		for n, o := range objects {
			wait.Add(1)
			slots <- struct{}{}
			go func() {
				defer func() { <-slots; wait.Done() }()
				var state string
				var err error
				if apply {
					state, err = s.Blobs.RepairBucket(ctx, i.Tenant, o.Digest, o.Size)
				} else {
					state, err = s.Blobs.BucketState(ctx, i.Tenant, o.Digest, o.Size)
				}
				mu.Lock()
				defer mu.Unlock()
				if err != nil && first == nil {
					first = err
				}
				out[n] = bucketObject{Digest: o.Digest, Size: o.Size, State: state}
			}()
		}
		wait.Wait()
		return out, first
	}
	if p == "maintenance/object-store/audit" {
		var body struct {
			After string `json:"after,omitempty"`
			Limit int    `json:"limit"`
		}
		if err != nil || !decodeManagement(raw, &body) || body.Limit < 1 || body.Limit > 1000 || body.After != "" && !digestRule.MatchString(body.After) {
			fail(w, 400, "invalid_object_store_audit", "Send a limit of 1-1000 and optionally after, the last digest of the previous page.")
			return true
		}
		objects, err := s.DB.ReferencedObjects(ctx, i, body.After, body.Limit)
		if err != nil {
			respondErr(w, err)
			return true
		}
		states, err := check(objects, false)
		if err != nil {
			respondErr(w, err)
			return true
		}
		problems, present := []bucketObject{}, 0
		for _, o := range states {
			if o.State == blob.BucketPresent {
				present++
			} else {
				problems = append(problems, o)
			}
		}
		next := ""
		if len(objects) == body.Limit {
			next = objects[len(objects)-1].Digest
		}
		writeJSON(w, 200, map[string]any{"checked": len(objects), "present": present, "problems": problems, "next": next})
		return true
	}
	var body struct {
		Digests []string `json:"digests"`
		DryRun  bool     `json:"dry_run"`
	}
	valid := err == nil && decodeManagement(raw, &body) && len(body.Digests) > 0 && len(body.Digests) <= 1000
	seen := map[string]bool{}
	for _, digest := range body.Digests {
		valid = valid && digestRule.MatchString(digest) && !seen[digest]
		seen[digest] = true
	}
	if !valid {
		fail(w, 400, "invalid_object_store_repair", "Send 1-1000 distinct SHA-256 digests and dry_run.")
		return true
	}
	key := r.Header.Get("Idempotency-Key")
	if !body.DryRun && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "idempotency_key_required", "Apply a repair with an 8-128 character Idempotency-Key.")
		return true
	}
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), raw...))
	if !body.DryRun && s.replayed(w, r, i, key, fp) {
		return true
	}
	sizes, err := s.DB.ReferencedObjectSizes(ctx, i, body.Digests)
	if err != nil {
		respondErr(w, err)
		return true
	}
	objects, results := []store.TierDigest{}, []bucketObject{}
	for _, digest := range body.Digests {
		if size, ok := sizes[digest]; ok {
			objects = append(objects, store.TierDigest{Digest: digest, Size: size})
		} else {
			results = append(results, bucketObject{Digest: digest, State: "not_referenced"})
		}
	}
	states, err := check(objects, !body.DryRun)
	if err != nil && !errors.Is(err, blob.ErrNoObjectStore) {
		respondErr(w, err)
		return true
	}
	results = append(results, states...)
	counts := map[string]int{}
	for _, o := range results {
		counts[o.State]++
	}
	if body.DryRun {
		writeJSON(w, 200, map[string]any{"objects": results, "counts": counts})
		return true
	}
	res, err := s.DB.RecordBucketRepair(ctx, i, key, fp, map[string]any{"objects": results, "counts": counts})
	if err != nil {
		respondErr(w, err)
		return true
	}
	writeLifecycleResult(w, res)
	return true
}
