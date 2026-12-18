// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// throttledWriter keeps a bundle download within bytes per second.
type throttledWriter struct {
	http.ResponseWriter
	rate  int64
	start time.Time
	sent  int64
}

func (t *throttledWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if int64(len(chunk)) > t.rate/10+1 {
			chunk = p[:t.rate/10+1]
		}
		n, err := t.ResponseWriter.Write(chunk)
		written += n
		t.sent += int64(n)
		if err != nil {
			return written, err
		}
		p = p[n:]
		if ahead := time.Duration(float64(t.sent)/float64(t.rate)*float64(time.Second)) - time.Since(t.start); ahead > 0 {
			time.Sleep(ahead)
		}
	}
	return written, nil
}

// writeBundle writes the deterministic bundle archive: bundle.json, the
// signature when there is one, each VCS tag's closure listing under
// closures/N, where N is the tag's index among the document's files, and
// each distinct file under files/SHA256, the closures' objects after the
// manifest's files (ADR 0186).
func (s *Server) writeBundle(w io.Writer, tenant string, document []byte, envelope *crypt.DSSEEnvelope, doc store.BundleDocument, closures map[int][]store.ReleaseArtifact) error {
	archive := tar.NewWriter(w)
	header := func(name string, size int64) error {
		return archive.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: size, ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR})
	}
	if err := header("bundle.json", int64(len(document))); err != nil {
		return err
	}
	if _, err := archive.Write(document); err != nil {
		return err
	}
	if envelope != nil {
		raw, _ := json.Marshal(envelope)
		if err := header("bundle.sig.json", int64(len(raw))); err != nil {
			return err
		}
		if _, err := archive.Write(raw); err != nil {
			return err
		}
	}
	indexes := slices.Sorted(maps.Keys(closures))
	files := slices.Clone(doc.Files)
	for _, n := range indexes {
		listing := store.ReleaseClosureListing(closures[n])
		if err := header("closures/"+strconv.Itoa(n), int64(len(listing))); err != nil {
			return err
		}
		if _, err := archive.Write(listing); err != nil {
			return err
		}
		for _, o := range closures[n] {
			files = append(files, store.BundleFile{SHA256: o.Digest, Size: o.Size})
		}
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.SHA256] {
			continue
		}
		seen[f.SHA256] = true
		file, err := s.Blobs.OpenVerified(context.Background(), tenant, f.SHA256, f.Size)
		if err != nil {
			return err
		}
		err = header("files/"+f.SHA256, f.Size)
		if err == nil {
			_, err = io.Copy(archive, io.LimitReader(file, f.Size))
		}
		file.Close()
		if err != nil {
			return err
		}
	}
	return archive.Close()
}

// bundleError answers a bundle request that failed. A release the bundle
// cannot carry, such as one whose document would be too large, is refused
// with the reason.
func bundleError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrConflict) && err != store.ErrConflict {
		fail(w, 409, "release_not_bundled", "The release cannot be bundled: "+strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")+".")
		return
	}
	respondErr(w, err)
}

// distribution serves the bundle and distribution routes under
// /api/v1/releases/{name}/{version}/.
func (s *Server) distribution(w http.ResponseWriter, r *http.Request, i store.Identity, name, version string, rest []string) bool {
	if len(rest) == 0 || rest[0] != "bundle" && rest[0] != "bundle-document" && rest[0] != "bundle-signature" && rest[0] != "distributions" {
		return false
	}
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	body := func(v any) bool {
		limit := int64(1 << 20)
		switch {
		case rest[0] == "bundle-signature":
			// The envelope carries the whole bundle document.
			limit = store.MaxBundleSignatureBytes
		case len(rest) == 3 && rest[2] == "acknowledgment":
			// A receipt names every file the document does.
			limit = store.MaxBundleDocumentBytes + 64<<10
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		return err == nil && json.Unmarshal(data, v) == nil
	}
	switch {
	case rest[0] == "bundle-document" && len(rest) == 1 && r.Method == http.MethodGet:
		_, raw, _, err := s.DB.ReleaseBundleDocument(ctx, i, name, version)
		if err != nil {
			bundleError(w, err)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
	case rest[0] == "bundle-signature" && len(rest) == 1 && r.Method == http.MethodPut:
		var envelope crypt.DSSEEnvelope
		if !body(&envelope) {
			fail(w, 400, "invalid_bundle_signature", "Send a DSSE envelope over the bundle document.")
			return true
		}
		if err := s.DB.AttachBundleSignature(ctx, i, name, version, envelope); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"name": name, "version": version, "signed": true})
	case rest[0] == "bundle" && len(rest) == 1 && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		destination := r.URL.Query().Get("destination")
		if err := s.DB.BundleAvailable(ctx, i, name, version, destination); err != nil {
			if errors.Is(err, store.ErrWithdrawn) {
				fail(w, 410, "distribution_withdrawn", "This distribution was withdrawn; its bundle is no longer served.")
				return true
			}
			respondErr(w, err)
			return true
		}
		doc, raw, envelope, err := s.DB.ReleaseBundleDocument(ctx, i, name, version)
		if err != nil {
			bundleError(w, err)
			return true
		}
		closures, err := s.DB.ReleaseBundleClosures(ctx, i, name, version)
		if err != nil {
			bundleError(w, err)
			return true
		}
		file, err := os.CreateTemp("", "cratectl-bundle-")
		if err != nil {
			respondErr(w, err)
			return true
		}
		defer os.Remove(file.Name())
		defer file.Close()
		digest := crypt.SHA256()
		if err := s.writeBundle(io.MultiWriter(file, digest), i.Tenant, raw, envelope, doc, closures); err != nil {
			respondErr(w, err)
			return true
		}
		// The bundle is deterministic, so its digest is a stable ETag and a
		// resumed range request continues the same bytes.
		w.Header().Set("ETag", `"`+hex.EncodeToString(digest.Sum(nil))+`"`)
		w.Header().Set("Content-Type", "application/x-tar")
		out := http.ResponseWriter(w)
		if rate := s.BundleBytesPerSecond.Load(); rate > 0 {
			out = &throttledWriter{ResponseWriter: w, rate: rate, start: time.Now()}
		}
		http.ServeContent(out, r, name+"-"+version+".tar", time.Unix(0, 0), file)
	case rest[0] == "distributions" && len(rest) == 1 && r.Method == http.MethodGet:
		items, err := s.DB.Distributions(ctx, i, name, version)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"items": items})
	case rest[0] == "distributions" && len(rest) == 1 && r.Method == http.MethodPost:
		var request struct {
			Destination string `json:"destination"`
			Wave        int    `json:"wave"`
		}
		if !body(&request) {
			fail(w, 400, "invalid_distribution", "Send {destination, wave}.")
			return true
		}
		err := s.DB.Distribute(ctx, i, name, version, request.Destination, request.Wave)
		if errors.Is(err, store.ErrRolloutPending) {
			fail(w, 409, "rollout_pending", "Every destination in earlier waves must acknowledge before this wave opens.")
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 201, map[string]any{"name": name, "version": version, "destination": request.Destination, "wave": request.Wave, "state": "pending"})
	case rest[0] == "distributions" && len(rest) == 3 && rest[2] == "acknowledgment" && r.Method == http.MethodPost:
		var receipt store.Receipt
		if !body(&receipt) {
			fail(w, 400, "invalid_receipt", "Send the destination's receipt.")
			return true
		}
		if err := s.DB.Acknowledge(ctx, i, name, version, rest[1], receipt); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"destination": rest[1], "state": "acknowledged"})
	case rest[0] == "distributions" && len(rest) == 3 && rest[2] == "withdraw" && r.Method == http.MethodPost:
		var request struct {
			Reason string `json:"reason"`
		}
		if !body(&request) {
			fail(w, 400, "invalid_withdrawal", "Send {reason}.")
			return true
		}
		if err := s.DB.Withdraw(ctx, i, name, version, rest[1], request.Reason); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"destination": rest[1], "state": "withdrawn"})
	default:
		fail(w, 404, "not_found", "Use a documented distribution API.")
	}
	return true
}
