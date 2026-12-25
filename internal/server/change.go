// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

var errIdempotencyKey = errors.New("invalid idempotency key")

// change makes the one change that a management request asks for and writes the
// answer that was recorded with it. A request that is repeated with its
// Idempotency-Key gets the first answer and changes nothing (ADR 0254). The
// key is optional.
func (s *Server) change(w http.ResponseWriter, r *http.Request, do func(context.Context) error) {
	if err := s.changed(w, r, do); err != nil {
		respondErr(w, err)
	}
}

// changed is change for an operation that explains some of its refusals: it
// returns them, and has written the answer otherwise.
func (s *Server) changed(w http.ResponseWriter, r *http.Request, do func(context.Context) error) error {
	c, err := requestChange(r)
	if err != nil {
		return err
	}
	err = do(store.WithChange(r.Context(), c))
	if errors.Is(err, store.ErrKeyReused) {
		// Not a conflict that the operation itself would explain.
		respondErr(w, err)
		return nil
	}
	if err != nil {
		return err
	}
	answer, made := c.Answer()
	if !made {
		return errors.New("the change recorded no answer")
	}
	writeLifecycleResult(w, answer)
	return nil
}

// repeated answers a request whose change was made before. An operation asks
// when it still has to check something that a repeated request does not depend
// on, such as this server's configuration or state that the change used up.
// The caller must have checked that the actor may still make the change.
func (s *Server) repeated(w http.ResponseWriter, r *http.Request, i store.Identity) bool {
	c, err := requestChange(r)
	found := false
	if err == nil && c.Key != "" {
		found, err = s.DB.Repeated(store.WithChange(r.Context(), c), i)
	}
	if err != nil {
		respondErr(w, err)
		return true
	}
	if found {
		answer, _ := c.Answer()
		writeLifecycleResult(w, answer)
	}
	return found
}

// replayed is repeated for an operation that reads its own key and fingerprint.
func (s *Server) replayed(w http.ResponseWriter, r *http.Request, i store.Identity, key, fingerprint string) bool {
	answer, found, err := s.DB.ReplayMutation(r.Context(), i, key, fingerprint)
	if err != nil {
		respondErr(w, err)
		return true
	}
	if found {
		writeLifecycleResult(w, answer)
	}
	return found
}

func requestChange(r *http.Request) (*store.Change, error) {
	c := &store.Change{Key: r.Header.Get("Idempotency-Key")}
	if len(r.Header.Values("Idempotency-Key")) > 1 || c.Key != "" && !repairKey(c.Key) {
		return nil, errIdempotencyKey
	}
	if c.Key != "" {
		request, ok := r.Context().Value(requestPrintContext{}).(*requestPrint)
		if !ok {
			return nil, errors.New("the request was not fingerprinted")
		}
		c.Fingerprint = request.sum
	}
	return c, nil
}

// requestPrint fingerprints a request while its handler reads it.
type requestPrint struct {
	body io.Reader
	hash hash.Hash
}

type requestPrintContext struct{}

// fingerprinted prepares a management request for change. Only one that
// carries a key is worth a fingerprint.
func fingerprinted(r *http.Request) *http.Request {
	if r.Header.Get("Idempotency-Key") == "" || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return r
	}
	request, body := &requestPrint{hash: crypt.SHA256()}, r.Body
	_, _ = io.WriteString(request.hash, r.Method+"\n"+r.URL.EscapedPath()+"\n"+r.URL.RawQuery+"\n")
	request.body = io.TeeReader(body, request.hash)
	r = r.WithContext(context.WithValue(r.Context(), requestPrintContext{}, request))
	r.Body = struct {
		io.Reader
		io.Closer
	}{request.body, body}
	return r
}

// sum reads what the handler left, such as space after a JSON value.
func (p *requestPrint) sum() (string, error) {
	const unread = 64 << 10
	n, err := io.Copy(io.Discard, io.LimitReader(p.body, unread+1))
	if err == nil && n > unread {
		err = errors.New("the request continues after its body")
	}
	return hex.EncodeToString(p.hash.Sum(nil)), err
}
