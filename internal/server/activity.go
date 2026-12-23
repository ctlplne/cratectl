// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"

	"ctlplne.dev/cratectl/internal/store"
)

// CacheAnswers are the ways a proxy answers one path, in order (ADR 0241):
// from a current copy, from a copy past its time that policy still permits,
// after the upstream confirmed the copy or sent one, with an absence that is
// remembered or that the upstream just reported, or not at all, because
// policy withheld the content or no answer was available.
var CacheAnswers = [...]string{"hit", "stale", "revalidated", "filled", "absent_remembered", "absent", "withheld", "failed"}

// activity counts this process's work for the metrics endpoint.
type activity struct {
	cache [len(CacheAnswers)]atomic.Uint64
}

// CacheActivity reports the answers counted so far, by CacheAnswers.
func (s *Server) CacheActivity() map[string]uint64 {
	out := make(map[string]uint64, len(CacheAnswers))
	for n, name := range CacheAnswers {
		out[name] = s.activity.cache[n].Load()
	}
	return out
}

func (a *activity) cacheAnswer(cache string, asked bool, err error) {
	answer := cache
	switch {
	case err == nil:
	case errors.Is(err, context.Canceled):
		return // The client left; the proxy gave no answer.
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrDeleted):
		answer = "absent_remembered"
		if asked {
			answer = "absent"
		}
	case store.WithheldReason(err) != "":
		answer = "withheld"
	default:
		answer = "failed"
	}
	for n, name := range CacheAnswers {
		if name == answer {
			a.cache[n].Add(1)
			return
		}
	}
}

// policyRecorder is the response writer that counts policy refusals.
type policyRecorder interface{ PolicyWithheld(reason string) }

// recordWithheld tells the metrics that this response withholds content, when
// policy is what withholds it.
func recordWithheld(w http.ResponseWriter, err error) {
	reason := store.WithheldReason(err)
	switch {
	case errors.Is(err, errRubyGemsSignaturePolicy):
		reason = "signature"
	case errors.Is(err, store.ErrGoChecksumAuthorityBlocked):
		reason = "checksum_authority"
	case errors.Is(err, store.ErrReleaseDenied):
		reason = "release"
	}
	if reason != "" {
		policyWithheld(w, reason)
	}
}

func policyWithheld(w http.ResponseWriter, reason string) {
	for w != nil {
		if recorder, ok := w.(policyRecorder); ok {
			recorder.PolicyWithheld(reason)
			return
		}
		inner, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		w = inner.Unwrap()
	}
}
