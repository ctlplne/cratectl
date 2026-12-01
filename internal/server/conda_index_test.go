// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/third_party/go-zstd"
)

func decodedCondaIndex(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Header().Get("Content-Type") != "application/zstd" {
		t.Fatalf("compressed index content type: %q", w.Header().Get("Content-Type"))
	}
	data, err := io.ReadAll(io.LimitReader(zstd.NewReader(bytes.NewReader(w.Body.Bytes())), 8<<20+1))
	if err != nil || len(data) > 8<<20 {
		t.Fatalf("compressed index decode/budget: %d bytes, %v", len(data), err)
	}
	return string(data)
}

func TestCondaCompressedIndexIsExactBoundedHTTPRepresentation(t *testing.T) {
	const index = `{"info":{"subdir":"linux-64"},"packages":{},"packages.conda":{},"removed":[],"repodata_version":1}`
	get := func(method string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/conda/cratectl-test/linux-64/repodata.json.zst", nil)
		for n := 0; n < len(headers); n += 2 {
			r.Header.Set(headers[n], headers[n+1])
		}
		w := httptest.NewRecorder()
		serveCondaIndex(w, r, "repodata.json.zst", index, nil)
		return w
	}
	w := get(http.MethodGet)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zstd" ||
		w.Header().Get("Content-Encoding") != "" || w.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("compressed index headers/status: %d %v", w.Code, w.Header())
	}
	compressed := w.Body.Bytes()
	if got := w.Header().Get("ETag"); got != `"sha256:`+crypt.Digest(compressed)+`"` {
		t.Fatalf("compressed index ETag did not bind wire bytes: %q", got)
	}
	if decoded := decodedCondaIndex(t, w); decoded != index {
		t.Fatalf("independent Zstandard decoder returned %q", decoded)
	}
	if conditional := get(http.MethodGet, "If-None-Match", w.Header().Get("ETag")); conditional.Code != 304 {
		t.Fatalf("compressed index conditional status: %d", conditional.Code)
	}
	if head := get(http.MethodHead); head.Code != 200 || head.Body.Len() != 0 ||
		head.Header().Get("ETag") != w.Header().Get("ETag") {
		t.Fatalf("compressed index HEAD status/headers/body: %d %v %d", head.Code, head.Header(), head.Body.Len())
	}
	if part := get(http.MethodGet, "Range", "bytes=1-7"); part.Code != 206 ||
		!bytes.Equal(part.Body.Bytes(), compressed[1:8]) {
		t.Fatalf("compressed index range changed wire bytes: %d %x", part.Code, part.Body.Bytes())
	}
}
