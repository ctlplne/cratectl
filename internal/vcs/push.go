// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"compress/zlib"
	"encoding/binary"
	"io"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// A push of objects held elsewhere, such as a release bundle's copy of a
// tag's closure (ADR 0186): the ref updates, then a version 2 pack of whole
// objects, answered by a status report.

var packTypes = map[string]byte{"commit": 1, "tree": 2, "blob": 3, "tag": 4}

// PackWriter writes a version 2 pack of whole objects, without deltas.
type PackWriter struct {
	out, body io.Writer
	sum       *crypt.GitHash
	left      int
}

// NewPackWriter starts a pack that will hold count objects.
func NewPackWriter(w io.Writer, count int) (*PackWriter, error) {
	if count < 1 || count > MaxObjects {
		return nil, invalid("a pack holds 1 to 100000 objects")
	}
	p := &PackWriter{out: w, sum: crypt.NewGitHash(), left: count}
	p.body = io.MultiWriter(w, p.sum)
	_, err := p.body.Write(binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), uint32(count)))
	return p, err
}

// Add writes one object.
func (p *PackWriter) Add(kind string, content []byte) error {
	t, ok := packTypes[kind]
	if !ok || p.left == 0 || len(content) > MaxObjectBytes {
		return invalid("the pack cannot hold this object")
	}
	p.left--
	size := len(content)
	header := []byte{t<<4 | byte(size&0x0f)}
	for size >>= 4; size > 0; size >>= 7 {
		header[len(header)-1] |= 0x80
		header = append(header, byte(size&0x7f))
	}
	if _, err := p.body.Write(header); err != nil {
		return err
	}
	z := zlib.NewWriter(p.body)
	if _, err := z.Write(content); err != nil {
		return err
	}
	return z.Close()
}

// Close writes the pack's checksum, once every declared object is written.
func (p *PackWriter) Close() error {
	if p.left != 0 {
		return invalid("the pack holds fewer objects than it declared")
	}
	_, err := p.out.Write(p.sum.Sum())
	return err
}

// ReceivePackRequest is a push's ref updates, asking for an atomic update
// and a status report. The pack follows it.
func ReceivePackRequest(commands []Command) []byte {
	var b strings.Builder
	for n, c := range commands {
		line := c.Old + " " + c.New + " " + c.Ref
		if n == 0 {
			line += "\x00report-status atomic object-format=sha1 agent=cratectl"
		}
		b.WriteString(Pkt(line + "\n"))
	}
	b.WriteString(Flush)
	return []byte(b.String())
}

// ParseReportStatus reads a push's status report: the result of unpacking
// the pack ("ok" on success) and each ref's outcome.
func ParseReportStatus(r io.Reader) (string, []RefStatus, error) {
	line, flush, err := ReadPkt(r)
	if err != nil || flush {
		return "", nil, invalid("no status report")
	}
	unpack, ok := strings.CutPrefix(strings.TrimSuffix(string(line), "\n"), "unpack ")
	if !ok {
		return "", nil, invalid("malformed status report")
	}
	var refs []RefStatus
	for {
		line, flush, err := ReadPkt(r)
		if err != nil {
			return "", nil, err
		}
		if flush {
			return unpack, refs, nil
		}
		if len(refs) >= MaxCommands {
			return "", nil, invalid("too many ref statuses")
		}
		text := strings.TrimSuffix(string(line), "\n")
		switch {
		case strings.HasPrefix(text, "ok "):
			refs = append(refs, RefStatus{Ref: text[3:]})
		case strings.HasPrefix(text, "ng "):
			ref, reason, _ := strings.Cut(text[3:], " ")
			if reason == "" {
				reason = "refused"
			}
			refs = append(refs, RefStatus{Ref: ref, Error: reason})
		default:
			return "", nil, invalid("malformed status report")
		}
	}
}
