// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// A pack of whole objects, as a release bundle's import pushes a tag's
// closure, is what ReadPack and stock git's index-pack accept.
func TestPackWriterPacksWhatStockGitAndReadPackAccept(t *testing.T) {
	source := newGitRepo(t)
	source.history(3)
	objects := source.objects()
	contents := map[string][]byte{}
	var pack bytes.Buffer
	w, err := NewPackWriter(&pack, len(objects))
	if err != nil {
		t.Fatal(err)
	}
	for id, kind := range objects {
		contents[id] = []byte(source.run("cat-file", kind, id))
		if crypt.GitObjectID(kind, contents[id]) != id {
			t.Fatal("fixture object", id)
		}
		if err := w.Add(kind, contents[id]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := readAll(t, pack.Bytes(), nil)
	if err != nil || len(got) != len(objects) {
		t.Fatal("ReadPack", len(got), err)
	}
	for id, o := range got {
		if o.Kind != objects[id] || !bytes.Equal(o.Content, contents[id]) {
			t.Fatal("object differs after the round trip", id)
		}
	}
	target := newGitRepo(t)
	if out := target.runInput(pack.Bytes(), "index-pack", "--stdin", "--strict"); !strings.HasPrefix(out, "pack\t") && !strings.HasPrefix(out, "pack ") {
		t.Fatal("index-pack", out)
	}
	target.run("fsck", "--strict", "--no-dangling")
	for id := range objects {
		if target.run("cat-file", "-t", id) != objects[id]+"\n" {
			t.Fatal("stock git lost an object", id)
		}
	}
}

func TestPackWriterRefusesMiscountedPacks(t *testing.T) {
	if _, err := NewPackWriter(&bytes.Buffer{}, 0); err == nil {
		t.Fatal("accepted an empty pack")
	}
	if _, err := NewPackWriter(&bytes.Buffer{}, MaxObjects+1); err == nil {
		t.Fatal("accepted an oversized pack")
	}
	w, _ := NewPackWriter(&bytes.Buffer{}, 1)
	if err := w.Add("symlink", []byte("x")); err == nil {
		t.Fatal("accepted an unknown kind")
	}
	if err := w.Close(); err == nil {
		t.Fatal("closed a pack missing an object")
	}
	if err := w.Add("blob", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Add("blob", []byte("y")); err == nil {
		t.Fatal("accepted more objects than declared")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReceivePackRequestAndStatusReport(t *testing.T) {
	commands := []Command{{ZeroID, strings.Repeat("a", 40), "refs/tags/v1.0.0"}, {ZeroID, strings.Repeat("b", 40), "refs/tags/v1.0.1"}}
	got, caps, err := ReadCommands(bytes.NewReader(ReceivePackRequest(commands)))
	if err != nil || !reflect.DeepEqual(got, commands) || !caps["report-status"] || !caps["atomic"] {
		t.Fatal("commands", got, caps, err)
	}
	statuses := []RefStatus{{Ref: "refs/tags/v1.0.0"}, {Ref: "refs/tags/v1.0.1", Error: "tag already exists; tags are immutable"}}
	unpack, refs, err := ParseReportStatus(bytes.NewReader(ReportStatus("", statuses)))
	if err != nil || unpack != "ok" || !reflect.DeepEqual(refs, statuses) {
		t.Fatal("status report", unpack, refs, err)
	}
	if unpack, _, err := ParseReportStatus(bytes.NewReader(ReportStatus("index-pack failed", nil))); err != nil || unpack != "index-pack failed" {
		t.Fatal("failed unpack", unpack, err)
	}
	for _, malformed := range []string{Flush, Pkt("hello\n") + Flush, Pkt("unpack ok\n") + Pkt("maybe refs/tags/v1\n") + Flush, Pkt("unpack ok\n")} {
		if _, _, err := ParseReportStatus(strings.NewReader(malformed)); err == nil {
			t.Fatal("accepted a malformed report", malformed)
		}
	}
}
