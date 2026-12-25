// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// fileCopyRecorder is a response writer with its own io.ReaderFrom, as
// net/http's is: it records how much of a body arrived through it.
type fileCopyRecorder struct {
	*httptest.ResponseRecorder
	readFrom int64
	file     bool
}

func (w *fileCopyRecorder) ReadFrom(src io.Reader) (int64, error) {
	if limited, ok := src.(*io.LimitedReader); ok {
		_, w.file = limited.R.(*os.File)
	} else {
		_, w.file = src.(*os.File)
	}
	n, err := io.Copy(struct{ io.Writer }{w.ResponseRecorder}, src)
	w.readFrom += n
	return n, err
}

// Every protocol's response writer passes a stored file's copy to the writer
// beneath it, where net/http uses sendfile, and the Go protocol's writer still
// rewrites an error body as text.
func TestProtocolWritersKeepTheFileCopyPath(t *testing.T) {
	content := bytes.Repeat([]byte("cratectl"), 64<<10)
	file, err := os.CreateTemp(t.TempDir(), "body")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.Write(content); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/go/", "/cargo/", "/pub/", "/lfs/", "/luarocks/", "/ansible/", "/skills/", "/huggingface/", "/v2/", "/npm/", "/maven/", "/vcs/", "/files/"} {
		recorder := &fileCopyRecorder{ResponseRecorder: httptest.NewRecorder()}
		w := protocolWriter(recorder, prefix+"fixtures/body.bin")
		if wrapped := w != http.ResponseWriter(recorder); wrapped == (prefix == "/files/") {
			t.Fatalf("%s: wrapped %v", prefix, wrapped)
		}
		http.ServeContent(w, httptest.NewRequest("GET", prefix+"fixtures/body.bin", nil), "body.bin", time.Unix(0, 0), file)
		if recorder.Code != 200 || recorder.readFrom != int64(len(content)) || !recorder.file || !bytes.Equal(recorder.Body.Bytes(), content) {
			t.Fatalf("%s: status %d, %d of %d bytes through ReadFrom (file %v)", prefix, recorder.Code, recorder.readFrom, len(content), recorder.file)
		}
	}
	recorder := &fileCopyRecorder{ResponseRecorder: httptest.NewRecorder()}
	w := protocolWriter(recorder, "/go/fixtures/@v/list")
	w.WriteHeader(404)
	if _, err = io.Copy(w, strings.NewReader(`{"error":{"code":"not_found","action":"Check the module path."}}`)); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 404 || recorder.readFrom != 0 || recorder.Body.String() != "not_found: Check the module path.\n" {
		t.Fatalf("Go error body %d %q (%d through ReadFrom)", recorder.Code, recorder.Body.String(), recorder.readFrom)
	}
}
