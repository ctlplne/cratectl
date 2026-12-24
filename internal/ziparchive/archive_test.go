// SPDX-License-Identifier: BUSL-1.1
package ziparchive

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
)

func callbackFixture(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, name := range []string{"metadata.txt", "opaque.bin"} {
		w, e := z.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write([]byte("owned inert bytes")); e != nil {
			t.Fatal(e)
		}
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return 0, nil }

type failedWriter struct{}

func (failedWriter) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
func TestAdmissionCallbacksAndWritersFailWithoutPartialInventory(t *testing.T) {
	data := callbackFixture(t)
	limits := Limits{CompressedBytes: 1 << 20, ExpandedBytes: 1 << 20, DirectoryBytes: 1 << 16, Files: 16}
	sentinel := errors.New("owned callback rejection")
	for _, tc := range []struct {
		name  string
		admit Admit
		want  error
	}{
		{"callback", func(string, bool, int64) (io.Writer, error) { return nil, sentinel }, sentinel},
		{"short writer", func(string, bool, int64) (io.Writer, error) { return shortWriter{}, nil }, ErrArchive},
		{"failed writer", func(string, bool, int64) (io.Writer, error) { return failedWriter{}, nil }, ErrArchive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, e := Inspect(context.Background(), bytes.NewReader(data), int64(len(data)), limits, tc.admit)
			if !errors.Is(e, tc.want) || got != (Inventory{}) {
				t.Fatal(got, e)
			}
		})
	}
	var selected bytes.Buffer
	got, e := Inspect(context.Background(), bytes.NewReader(data), int64(len(data)), limits, func(name string, _ bool, _ int64) (io.Writer, error) {
		if name == "metadata.txt" {
			return &selected, nil
		}
		return nil, nil
	})
	if e != nil || got.Files != 2 || got.ExpandedBytes != 34 || selected.String() != "owned inert bytes" {
		t.Fatal(got, e, selected.String())
	}
}
func TestCallbackCancellationDominatesAndLeavesNoInventory(t *testing.T) {
	data := callbackFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	limits := Limits{CompressedBytes: 1 << 20, ExpandedBytes: 1 << 20, DirectoryBytes: 1 << 16, Files: 16}
	got, e := Inspect(ctx, bytes.NewReader(data), int64(len(data)), limits, func(string, bool, int64) (io.Writer, error) { cancel(); return nil, errors.New("owned callback error") })
	if !errors.Is(e, context.Canceled) || got != (Inventory{}) {
		t.Fatal(got, e)
	}
}

func TestArchiveFileCeilingAndBudgetErrors(t *testing.T) {
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	const files = 16500
	for n := range files {
		if _, err := w.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("f/%05d", n), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	limits := Limits{CompressedBytes: 64 << 20, ExpandedBytes: 1 << 20, DirectoryBytes: 4 << 20, Files: files}
	inspect := func(change func(*Limits)) (int, error) {
		l := limits
		change(&l)
		got, err := Inspect(t.Context(), bytes.NewReader(data.Bytes()), int64(data.Len()), l, func(string, bool, int64) (io.Writer, error) { return io.Discard, nil })
		return got.Files, err
	}
	if n, err := inspect(func(l *Limits) { l.ManyFiles = true }); err != nil || n != files {
		t.Fatal("many files", n, err)
	}
	if _, err := inspect(func(*Limits) {}); err == nil || errors.Is(err, ErrBudget) {
		t.Fatal("the ceiling holds only on request", err)
	}
	for name, change := range map[string]func(*Limits){
		"files":      func(l *Limits) { l.Files = 100 },
		"compressed": func(l *Limits) { l.CompressedBytes = 1000 },
		"directory":  func(l *Limits) { l.ManyFiles, l.DirectoryBytes = true, 1000 },
	} {
		if _, err := inspect(change); !errors.Is(err, ErrBudget) || !errors.Is(err, ErrArchive) {
			t.Error(name, "is not reported as a budget", err)
		}
	}
}
