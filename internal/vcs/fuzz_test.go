// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"bufio"
	"bytes"
	"errors"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const id = "0123456789abcdef0123456789abcdef01234567"
	_, blob := Encode("blob", []byte("words\n"))
	tree := "tree " + id + "\nparent " + id + "\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nwords\n"
	testarchive.Fuzz(f,
		testarchive.Case{Name: ObjectPath("words", id), Parse: func(t *testing.T, name string, body []byte) {
			repository, rest, ok := Split(name)
			if !ok {
				return
			}
			if object, ok := ObjectID(rest); ok {
				testarchive.Same(t, true, ObjectPath(repository, object), name)
			}
			if tag, ok := TagName(rest); ok {
				testarchive.Same(t, true, TagPath(repository, tag), name)
			}
		}},
		testarchive.Case{Name: id, Body: string(blob), Parse: func(t *testing.T, name string, body []byte) { _, _, _ = Decode(body); _, _ = Check(name, body) }},
		testarchive.Case{Body: tree, Parse: func(t *testing.T, name string, body []byte) {
			for _, kind := range []string{"commit", "tree", "tag", "blob"} {
				_, _ = Links(kind, body)
			}
			_, _, _ = TagTarget(body)
		}},
		testarchive.Case{Body: Pkt("# service=git-upload-pack\n") + "0000" + Pkt(id+" HEAD\x00multi_ack side-band-64k symref=HEAD:refs/heads/main\n") + Pkt(id+" refs/tags/v1\n") + "0000", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseUploadPackAdvertisement(bytes.NewReader(body))
		}},
		testarchive.Case{Body: string(ReceivePackRequest([]Command{{Old: ZeroID, New: id, Ref: "refs/heads/main"}})), Parse: func(t *testing.T, name string, body []byte) { _, _, _ = ReadCommands(bytes.NewReader(body)) }},
		testarchive.Case{Body: string(ReportStatus("ok", []RefStatus{{Ref: "refs/heads/main"}})), Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = ParseReportStatus(bytes.NewReader(body))
			_ = SkipNegotiation(bufio.NewReader(bytes.NewReader(body)))
		}},
		testarchive.Case{Body: "PACK\x00\x00\x00\x02\x00\x00\x00\x01", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ReadPack(bytes.NewReader(body), t.TempDir(), func(string) (string, []byte, error) { return "", nil, errors.New("no base") }, func(Object) error { return nil })
		}})
}
