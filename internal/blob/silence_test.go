// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A store that stops moving bytes at any stage ends the request within the
// limit. One that is slow does not, nor does a reader that takes its time, nor
// an object that takes the store long to write.
func TestSilentObjectStoresEndRequests(t *testing.T) {
	const patience = 300 * time.Millisecond
	release := make(chan struct{})
	silent := func() { <-release }
	large := bytes.Repeat([]byte("x"), 32<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowly := func(step func() bool) {
			for range 5 {
				if !step() {
					return
				}
				time.Sleep(patience / 2)
			}
		}
		switch r.URL.Path {
		case "/no-answer":
			silent()
		case "/half-answer":
			w.Header().Set("Content-Length", "20")
			_, _ = io.WriteString(w, "half of it")
			w.(http.Flusher).Flush()
			silent()
		case "/takes-nothing":
			silent()
		case "/slow-answer":
			slowly(func() bool { _, err := io.WriteString(w, "part"); w.(http.Flusher).Flush(); return err == nil })
		case "/slow-upload":
			buffer := make([]byte, len(large)/8)
			slowly(func() bool { _, err := io.ReadFull(r.Body, buffer); return err == nil })
			n, _ := io.Copy(io.Discard, r.Body)
			if int(n) != len(large)-5*len(buffer) {
				w.WriteHeader(400)
			}
		case "/slow-write":
			_, _ = io.Copy(io.Discard, r.Body)
			time.Sleep(3 * patience)
		}
	}))
	t.Cleanup(func() { close(release); server.CloseClientConnections(); server.Close() })
	client := &http.Client{Transport: watchedTransport{next: http.DefaultTransport, patience: patience}}
	do := func(ctx context.Context, path string, body []byte, pause time.Duration) (string, error) {
		method, reader := http.MethodGet, io.Reader(nil)
		if body != nil {
			method, reader = http.MethodPut, bytes.NewReader(body)
		}
		r, err := http.NewRequestWithContext(ctx, method, server.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(r)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		time.Sleep(pause)
		text, err := io.ReadAll(response.Body)
		if err == nil && response.StatusCode != 200 {
			err = errors.New(response.Status)
		}
		return string(text), err
	}
	for path, body := range map[string][]byte{"/no-answer": nil, "/half-answer": nil, "/takes-nothing": large} {
		began := time.Now()
		text, err := do(t.Context(), path, body, 0)
		// An upload gets the time to be written once it has all been sent.
		if !errors.Is(err, errSilentStore) || time.Since(began) < patience/2 || time.Since(began) > 30*patience {
			t.Fatal("a silent store", path, text, err, time.Since(began))
		}
	}
	if text, err := do(t.Context(), "/slow-answer", nil, 3*patience); err != nil || text != strings.Repeat("part", 5) {
		t.Fatal("a slow answer to a slow reader", text, err)
	}
	if _, err := do(t.Context(), "/slow-upload", large, 0); err != nil {
		t.Fatal("a slow upload", err)
	}
	if _, err := do(t.Context(), "/slow-write", []byte("small"), 0); !errors.Is(err, errSilentStore) {
		t.Fatal("a small object that takes long", err)
	}
	if _, err := do(context.WithValue(t.Context(), workKey{}, int64(storePace)), "/slow-write", []byte("small"), 0); err != nil {
		t.Fatal("joining the parts of a large object", err)
	}
	ended, end := context.WithTimeout(t.Context(), patience/3)
	defer end()
	if _, err := do(ended, "/no-answer", nil, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("the caller's own deadline", err)
	}
}
