// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// A connection to the bucket that breaks, or a key that is not there, says nothing
// about an object. Neither a read nor an integrity check then calls it damaged,
// sealed or not. Other bytes are damage.
func TestABrokenBucketIsNotADamagedObject(t *testing.T) {
	plain := bytes.Repeat([]byte("stored words\n"), 40<<10)
	keys := &crypt.Keyring{Current: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}}
	for name, sealing := range map[string]*crypt.Keyring{"plain": nil, "sealed": keys} {
		t.Run(name, func(t *testing.T) {
			// A request can still be answered when its client has gone on, so each
			// takes what the bucket holds at that moment.
			type bucket struct {
				held []byte
				cut  int
			}
			var state atomic.Pointer[bucket]
			digest := crypt.Digest(plain)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					body, _ := io.ReadAll(r.Body)
					state.Store(&bucket{held: body})
					return
				}
				now := state.Load()
				if now == nil {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(now.held)))
				if r.Method == http.MethodGet && now.cut > 0 {
					_, _ = w.Write(now.held[:now.cut])
					panic(http.ErrAbortHandler)
				}
				if r.Method == http.MethodGet {
					_, _ = w.Write(now.held)
				}
			}))
			defer server.Close()
			remote, err := NewS3(S3Config{Endpoint: server.URL, Bucket: "copies", Region: "us-east-1", AccessKey: "a", SecretKey: "s"}, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			s, err := New(root, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			s.SetRemote(remote, sealing)
			object, err := s.Put(t.Context(), "acme", bytes.NewReader(plain), "", int64(len(plain)))
			if err != nil {
				t.Fatal(err)
			}
			check := func(why, want string, damaged bool) {
				t.Helper()
				_ = os.Remove(filepath.Join(root, "acme", "sha256", digest[:2], digest))
				if status, err := s.CheckStored(t.Context(), "acme", digest, object.Size, 1<<30, 0); err != nil || status != want {
					t.Error(why, "a check says", status, err)
				}
				f, err := s.OpenVerified(t.Context(), "acme", digest, object.Size)
				if err == nil {
					f.Close()
				}
				if (err == nil) != (want == "verified") || errors.Is(err, ErrIntegrity) != damaged {
					t.Error(why, "a read says", err)
				}
			}
			held := state.Load().held
			check("whole", "verified", false)
			for _, cut := range []int{5, 70, 70 << 10, len(held) - 1} {
				state.Store(&bucket{held: held, cut: cut})
				check(fmt.Sprint("cut after ", cut), "io_error", false)
			}
			state.Store(&bucket{held: held})
			if sealing != nil {
				s.SetRemote(remote, &crypt.Keyring{Current: "k2", Keys: map[string][]byte{"k2": bytes.Repeat([]byte{2}, 32)}})
				check("without its key", "io_error", false)
				s.SetRemote(remote, sealing)
			}
			other := bytes.Clone(held)
			other[len(other)/2] ^= 1
			state.Store(&bucket{held: other})
			check("other bytes", "corrupt", true)
			state.Store(&bucket{held: held})
			check("whole again", "verified", false)
		})
	}
}
