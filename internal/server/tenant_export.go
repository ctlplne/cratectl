// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Reading the records of an export holds one database connection and one snapshot.
// These are the bounds of one node: tenants that read at the same time, the time
// for one part of the answer and the time for all of it.
const (
	maxTenantExports = 4
	exportPatience   = 2 * time.Minute
	exportLimit      = time.Hour
)

// exportGate knows the tenants whose records are being read.
type exportGate struct {
	mu      sync.Mutex
	reading map[string]bool
}

func (g *exportGate) enter(tenant string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reading[tenant] || len(g.reading) >= maxTenantExports {
		return false
	}
	if g.reading == nil {
		g.reading = map[string]bool{}
	}
	g.reading[tenant] = true
	return true
}

func (g *exportGate) leave(tenant string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.reading, tenant)
}

// tenantExport serves GET export/records and GET export/objects/DIGEST, from which
// cratectl export makes a folder that needs no cratectl to be read (ADR 0264).
func (s *Server) tenantExport(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "export/")
	if !ok {
		return false
	}
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	w.Header().Set("Cache-Control", "private, no-store")
	if digest, object := strings.CutPrefix(rest, "objects/"); object {
		s.exportObject(w, r, i, digest)
		return true
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	if r.Method != http.MethodGet {
		return true
	}
	if !s.exports.enter(i.Tenant) {
		w.Header().Set("Retry-After", "30")
		fail(w, 503, "export_running", "Another export reads its records now. Try again when it has them.")
		return true
	}
	defer s.exports.leave(i.Tenant)
	ctx, cancel := context.WithTimeout(r.Context(), exportLimit)
	defer cancel()
	controller := http.NewResponseController(w)
	out, extended := bufio.NewWriterSize(w, 64<<10), time.Time{}
	err := s.DB.ExportTenant(ctx, i, func(line []byte) error {
		if now := time.Now(); now.Sub(extended) > exportPatience/8 {
			extended = now
			if err := controller.SetWriteDeadline(now.Add(exportPatience)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return err
			}
		}
		if _, err := out.Write(line); err != nil {
			return err
		}
		return out.WriteByte('\n')
	})
	if err == nil {
		err = out.Flush()
	}
	if err != nil && extended.IsZero() {
		respondErr(w, err)
	} else if err != nil {
		// The answer has begun. A broken connection tells the reader.
		panic(http.ErrAbortHandler)
	}
	return true
}

func (s *Server) exportObject(w http.ResponseWriter, r *http.Request, i store.Identity, digest string) {
	export, err := strconv.ParseInt(r.URL.Query().Get("export"), 10, 64)
	if err != nil || export < 1 {
		fail(w, 400, "invalid_export", "Supply export, the number in the first line of the records.")
		return
	}
	size, err := s.DB.ExportableObject(r.Context(), i, export, digest)
	if errors.Is(err, store.ErrExportExpired) {
		fail(w, 409, "export_expired", "Read the records again. Files can be read for a week after that, by the same account.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(r.Context(), i.Tenant, digest, size)
	if err != nil {
		respondErr(w, err)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-Sha256", digest)
	w.Header().Set("ETag", `"sha256:`+digest+`"`)
	http.ServeContent(w, r, "", time.Time{}, file)
}
