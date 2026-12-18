// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// CheckStored observes integrity only. It neither approves content nor grants
// serving access. The expected size, job ceiling and fixed buffer bound I/O.
func (s *Local) CheckStored(ctx context.Context, tenant, digest string, size, maxBytes, bytesPerSecond int64) (string, error) {
	if size < 0 || maxBytes < 1 || size > maxBytes || size >= 1<<62 || bytesPerSecond < 0 {
		return "limit", nil
	}
	f, e := s.Open(tenant, digest)
	if errors.Is(e, os.ErrNotExist) {
		if s.remote != nil {
			// With an object store the local tier is a cache: an object
			// out of it is checked where it is kept (ADR 0190).
			return s.checkBucket(ctx, tenant, digest, size, bytesPerSecond)
		}
		return "missing", nil
	}
	if e != nil {
		return "io_error", nil
	}
	defer f.Close()

	status, e := checkStoredFile(ctx, f, digest, size, maxBytes, bytesPerSecond)
	if status == "corrupt" {
		// A read must not trust an earlier verification of these bytes.
		s.verified.forget(tenant + "/" + digest)
	}
	return status, e
}
func checkStoredFile(ctx context.Context, f *os.File, digest string, size, maxBytes, bytesPerSecond int64) (string, error) {
	if size < 0 || maxBytes < 1 || size > maxBytes || size >= 1<<62 || bytesPerSecond < 0 {
		return "limit", nil
	}
	var reader io.Reader = contextReader{ctx, io.LimitReader(f, size+1)}
	if bytesPerSecond > 0 {
		reader = &pacedReader{ctx: ctx, reader: reader, rate: bytesPerSecond, next: time.Now()}
	}
	h := crypt.SHA256()
	n, e := io.CopyBuffer(h, reader, make([]byte, 64<<10))
	if ctx.Err() != nil {
		return "timeout", ctx.Err()
	}
	if e != nil {
		return "io_error", nil
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return "corrupt", nil
	}
	return "verified", nil
}

// checkBucket verifies an object's bucket copy: it is read paced, opened
// when sealed and hashed. A missing copy is missing; other bytes, or a copy
// that will not open, are corrupt.
func (s *Local) checkBucket(ctx context.Context, tenant, digest string, size, bytesPerSecond int64) (string, error) {
	key := s.remote.Key(tenant, digest)
	if _, e := s.remote.Head(ctx, key); errors.Is(e, fs.ErrNotExist) {
		return "missing", nil
	} else if e != nil {
		if ctx.Err() != nil {
			return "timeout", ctx.Err()
		}
		return "io_error", nil
	}
	pr, pw := io.Pipe()
	go func() {
		if s.sealing == nil {
			_, err := s.remote.GetTo(ctx, key, pw, size+1)
			pw.CloseWithError(err)
			return
		}
		cr, cw := io.Pipe()
		go func() {
			_, err := s.remote.GetTo(ctx, key, cw, crypt.EnvelopeSize(size, "")+64)
			cw.CloseWithError(err)
		}()
		_, err := s.sealing.Open(pw, cr, size+1)
		cr.CloseWithError(err)
		pw.CloseWithError(err)
	}()
	defer pr.Close()
	var reader io.Reader = contextReader{ctx, io.LimitReader(pr, size+1)}
	if bytesPerSecond > 0 {
		reader = &pacedReader{ctx: ctx, reader: reader, rate: bytesPerSecond, next: time.Now()}
	}
	h := crypt.SHA256()
	n, e := io.CopyBuffer(h, reader, make([]byte, 64<<10))
	switch {
	case ctx.Err() != nil:
		return "timeout", ctx.Err()
	case errors.Is(e, crypt.ErrEnvelope) || errors.Is(e, ErrLimit):
		return "corrupt", nil
	case e != nil:
		return "io_error", nil
	case n != size || hex.EncodeToString(h.Sum(nil)) != digest:
		return "corrupt", nil
	}
	return "verified", nil
}

type pacedReader struct {
	ctx    context.Context
	reader io.Reader
	rate   int64
	next   time.Time
}

func (r *pacedReader) Read(p []byte) (int, error) {
	n, e := r.reader.Read(p)
	if n > 0 {
		delay := time.Duration(int64(n)/r.rate)*time.Second + time.Duration((int64(n)%r.rate)*int64(time.Second)/r.rate)
		r.next = r.next.Add(delay)
		if wait := time.Until(r.next); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-r.ctx.Done():
				return 0, r.ctx.Err()
			case <-timer.C:
			}
		}
	}
	return n, e
}
