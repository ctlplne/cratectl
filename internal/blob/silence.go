// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// An object store that has fallen silent must not hold a request for ever. A
// request may take long, but not go on for patience without moving a byte. Once
// the store has the whole request, it gets the time that a slow one needs to
// write the object besides.
const (
	storePatience = 30 * time.Second
	storePace     = 8 << 20 // bytes in a second
)

var errSilentStore = errors.New("the object store stopped answering")

// workKey carries how many bytes a store has to write before it answers, if
// that is more than the request holds: the parts that it joins.
type workKey struct{}

// watchedTransport ends requests that a store no longer moves.
type watchedTransport struct {
	next     http.RoundTripper
	patience time.Duration
}

func (t watchedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(r.Context())
	w := &watch{patience: t.patience, cancel: cancel}
	work, _ := r.Context().Value(workKey{}).(int64)
	writing := t.patience + time.Duration(max(work, r.ContentLength)/storePace)*time.Second
	if r = r.WithContext(ctx); r.Body == nil || r.Body == http.NoBody {
		w.wait(writing)
	} else {
		w.wait(t.patience)
		r.Body = &watchedUpload{ReadCloser: r.Body, watch: w, left: r.ContentLength, writing: writing}
	}
	response, err := t.next.RoundTrip(r)
	w.stop()
	if err != nil {
		if errors.Is(context.Cause(ctx), errSilentStore) {
			err = errSilentStore
		}
		cancel(nil)
		return nil, err
	}
	response.Body = &watchedAnswer{ReadCloser: response.Body, watch: w, ctx: ctx}
	return response, nil
}

// watch cancels a request when a wait lasts too long.
type watch struct {
	patience time.Duration
	cancel   context.CancelCauseFunc

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func (w *watch) wait(limit time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
	}
	if !w.stopped {
		w.timer = time.AfterFunc(limit, func() { w.cancel(errSilentStore) })
	}
}

// stop ends the watch over the request, whose body the transport may still read.
func (w *watch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
}

// watchedUpload is the body of a request, which the transport reads as fast as
// the store takes it.
type watchedUpload struct {
	io.ReadCloser
	watch   *watch
	left    int64
	writing time.Duration
}

func (u *watchedUpload) Read(p []byte) (int, error) {
	n, err := u.ReadCloser.Read(p)
	if u.left -= int64(n); u.left > 0 && err == nil {
		u.watch.wait(u.watch.patience)
	} else {
		u.watch.wait(u.writing)
	}
	return n, err
}

// watchedAnswer is the body of an answer. Only the store's share of the time
// counts, not the reader's.
type watchedAnswer struct {
	io.ReadCloser
	watch *watch
	ctx   context.Context
}

func (a *watchedAnswer) Read(p []byte) (int, error) {
	timer := time.AfterFunc(a.watch.patience, func() { a.watch.cancel(errSilentStore) })
	n, err := a.ReadCloser.Read(p)
	timer.Stop()
	if err != nil && err != io.EOF && errors.Is(context.Cause(a.ctx), errSilentStore) {
		err = errSilentStore
	}
	return n, err
}

func (a *watchedAnswer) Close() error {
	defer a.watch.cancel(nil)
	return a.ReadCloser.Close()
}
