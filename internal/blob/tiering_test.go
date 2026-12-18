// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"os"
	"strings"
	"testing"
)

// LocalCopy reports only a local copy: it never restores one, and names
// nothing for a digest it would not store.
func TestLocalCopyReportsOnlyLocalCopies(t *testing.T) {
	s, err := New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if s.HasRemote() {
		t.Fatal("a new store has an object store")
	}
	const content = "bytes in the local tier"
	o, err := s.Put(context.Background(), "tenant-a", strings.NewReader(content), "", int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := s.LocalCopy("tenant-a", o.Digest)
	if !ok || c.Digest != o.Digest || c.Size != int64(len(content)) || c.Stored.IsZero() {
		t.Fatal("local copy", c, ok)
	}
	if _, ok := s.LocalCopy("tenant-b", o.Digest); ok {
		t.Fatal("another tenant's copy was reported")
	}
	for _, digest := range []string{"", "../" + o.Digest[3:], strings.ToUpper(o.Digest), o.Digest[:63]} {
		if _, ok := s.LocalCopy("tenant-a", digest); ok {
			t.Fatal("reported a copy for", digest)
		}
	}
	f, err := s.Open("tenant-a", o.Digest)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.LocalCopy("tenant-a", o.Digest); ok {
		t.Fatal("reported a removed copy")
	}
}
