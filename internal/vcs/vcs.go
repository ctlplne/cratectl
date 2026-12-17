// SPDX-License-Identifier: BUSL-1.1

// Package vcs reads and writes the git structures behind cratectl's VCS
// repositories (ADR 0152): repository and tag names, loose objects, the
// links between objects, pkt-lines, and packs with their deltas. It never
// runs git or anything a repository contains.
package vcs

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Limits. A pack or object beyond them is refused, never truncated.
const (
	MaxPackBytes   = 256 << 20
	MaxObjectBytes = 64 << 20
	MaxObjects     = 100000
	MaxInflated    = 1 << 30
	MaxRefs        = 10000
	MaxCommands    = 1000
	ZeroID         = "0000000000000000000000000000000000000000"
)

var (
	ErrInvalid = errors.New("invalid git data")
	segmentRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	tagPartRE  = regexp.MustCompile(`^[A-Za-z0-9_+][A-Za-z0-9._+-]{0,99}$`)
	idRE       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	objectRE   = regexp.MustCompile(`^objects/[0-9a-f]{2}/[0-9a-f]{38}$`)
)

func invalid(reason string) error { return errors.Join(ErrInvalid, errors.New(reason)) }

// ValidID reports whether id is a lowercase SHA-1 object name.
func ValidID(id string) bool { return idRE.MatchString(id) }

// ValidName reports whether a repository name (up to four slash-separated
// segments, such as owner/project) is acceptable. A segment may not end in
// .git, so NAME.git/ always splits a path unambiguously.
func ValidName(name string) bool {
	parts := strings.Split(name, "/")
	if len(name) > 200 || len(parts) > 4 || strings.Contains(name, "..") {
		return false
	}
	for _, s := range parts {
		if !segmentRE.MatchString(s) || strings.HasSuffix(s, ".git") || strings.HasSuffix(s, ".lock") {
			return false
		}
	}
	return true
}

// ValidTag reports whether a tag name is acceptable: a conservative subset
// of git's ref-name rules.
func ValidTag(tag string) bool {
	parts := strings.Split(tag, "/")
	if len(tag) > 200 || len(parts) > 4 || strings.Contains(tag, "..") {
		return false
	}
	for _, s := range parts {
		if !tagPartRE.MatchString(s) || strings.HasSuffix(s, ".lock") || strings.HasSuffix(s, ".") {
			return false
		}
	}
	return true
}

// Split splits NAME.git/REST.
func Split(p string) (name, rest string, ok bool) {
	n := strings.Index(p, ".git/")
	if n < 0 {
		return "", "", false
	}
	name, rest = p[:n], p[n+5:]
	return name, rest, ValidName(name)
}

// ObjectID extracts the object a REST of objects/xx/yyyy names.
func ObjectID(rest string) (string, bool) {
	if !objectRE.MatchString(rest) {
		return "", false
	}
	return rest[8:10] + rest[11:], true
}

// TagName extracts the tag a REST of refs/tags/TAG names.
func TagName(rest string) (string, bool) {
	tag, ok := strings.CutPrefix(rest, "refs/tags/")
	return tag, ok && ValidTag(tag)
}

func ObjectPath(name, id string) string { return name + ".git/objects/" + id[:2] + "/" + id[2:] }
func TagPath(name, tag string) string   { return name + ".git/refs/tags/" + tag }
func RefsPath(name string) string       { return name + ".git/info/refs" }

// Encode returns an object's name and its loose (zlib) form.
func Encode(kind string, content []byte) (string, []byte) {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte(kind + " " + strconv.Itoa(len(content)) + "\x00"))
	w.Write(content)
	w.Close()
	return crypt.GitObjectID(kind, content), z.Bytes()
}

// Decode reads a loose object.
func Decode(compressed []byte) (kind string, content []byte, err error) {
	z, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", nil, invalid("not a zlib git object")
	}
	raw, err := io.ReadAll(io.LimitReader(z, MaxObjectBytes+64))
	if err != nil || len(raw) > MaxObjectBytes+32 {
		return "", nil, invalid("unreadable or oversized git object")
	}
	header, content, ok := bytes.Cut(raw, []byte{0})
	kind, size, _ := strings.Cut(string(header), " ")
	if !ok || !validKind(kind) || size != strconv.Itoa(len(content)) {
		return "", nil, invalid("malformed git object header")
	}
	return kind, content, nil
}

// Check verifies a loose object against its name and returns its kind.
func Check(id string, compressed []byte) (string, error) {
	kind, content, err := Decode(compressed)
	if err != nil {
		return "", err
	}
	if crypt.GitObjectID(kind, content) != id {
		return "", invalid("the git object does not match its name")
	}
	return kind, nil
}

func validKind(kind string) bool {
	return kind == "blob" || kind == "tree" || kind == "commit" || kind == "tag"
}

// Link is a reference from one object to another, with the kind the
// reference requires.
type Link struct{ ID, Kind string }

// Links validates an object's structure and returns the objects it
// references. Submodule entries (gitlinks) name commits in other
// repositories and are not followed.
func Links(kind string, content []byte) ([]Link, error) {
	switch kind {
	case "blob":
		return nil, nil
	case "tree":
		return treeLinks(content)
	case "commit":
		return commitLinks(content)
	case "tag":
		id, target, err := TagTarget(content)
		if err != nil {
			return nil, err
		}
		return []Link{{id, target}}, nil
	}
	return nil, invalid("unknown object kind")
}

func headerLines(content []byte) []string {
	header, _, _ := bytes.Cut(content, []byte("\n\n"))
	return strings.Split(string(header), "\n")
}

func commitLinks(content []byte) ([]Link, error) {
	lines := headerLines(content)
	tree, ok := strings.CutPrefix(lines[0], "tree ")
	if !ok || !ValidID(tree) {
		return nil, invalid("a commit must begin with its tree")
	}
	links := []Link{{tree, "tree"}}
	n := 1
	for ; n < len(lines); n++ {
		parent, ok := strings.CutPrefix(lines[n], "parent ")
		if !ok {
			break
		}
		if !ValidID(parent) {
			return nil, invalid("malformed commit parent")
		}
		links = append(links, Link{parent, "commit"})
	}
	if n+1 >= len(lines) || !strings.HasPrefix(lines[n], "author ") || !strings.HasPrefix(lines[n+1], "committer ") {
		return nil, invalid("a commit needs an author and a committer")
	}
	return links, nil
}

// TagTarget returns the object an annotated tag names and its kind.
func TagTarget(content []byte) (string, string, error) {
	lines := headerLines(content)
	if len(lines) < 3 {
		return "", "", invalid("malformed tag")
	}
	id, ok1 := strings.CutPrefix(lines[0], "object ")
	kind, ok2 := strings.CutPrefix(lines[1], "type ")
	_, ok3 := strings.CutPrefix(lines[2], "tag ")
	if !ok1 || !ok2 || !ok3 || !ValidID(id) || !validKind(kind) {
		return "", "", invalid("malformed tag")
	}
	return id, kind, nil
}

func treeLinks(content []byte) ([]Link, error) {
	var links []Link
	for len(content) > 0 {
		sp := bytes.IndexByte(content, ' ')
		if sp < 1 || sp > 6 {
			return nil, invalid("malformed tree entry mode")
		}
		mode, err := strconv.ParseUint(string(content[:sp]), 8, 32)
		if err != nil {
			return nil, invalid("malformed tree entry mode")
		}
		content = content[sp+1:]
		nul := bytes.IndexByte(content, 0)
		if nul < 1 || len(content) < nul+21 {
			return nil, invalid("malformed tree entry")
		}
		name := string(content[:nul])
		// A path git would refuse to check out safely is refused here.
		if name == "." || name == ".." || strings.EqualFold(name, ".git") || strings.Contains(name, "/") {
			return nil, invalid("a tree entry has an unsafe name")
		}
		id := hex.EncodeToString(content[nul+1 : nul+21])
		content = content[nul+21:]
		switch mode & 0o170000 {
		case 0o040000:
			links = append(links, Link{id, "tree"})
		case 0o100000, 0o120000:
			links = append(links, Link{id, "blob"})
		case 0o160000:
		default:
			return nil, invalid("unknown tree entry mode")
		}
	}
	return links, nil
}

// Node is what a connectivity walk needs to know about an object.
type Node struct {
	Kind  string
	Links []Link
}

// Connected walks from each tip, which must have kind tipKind (commit or
// tag), through the new objects in pack. An object outside pack must be
// already stored with the kind its reference requires: stored answers
// those, by name. It returns the new objects the tips reach.
func Connected(tips []string, pack map[string]Node, stored func([]string) (map[string]string, error)) (map[string]bool, error) {
	reached := map[string]bool{}
	external := map[string]string{}
	type item struct{ id, kind string }
	stack := []item{}
	for _, tip := range tips {
		stack = append(stack, item{tip, ""})
	}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		node, ok := pack[it.id]
		if !ok {
			if want, seen := external[it.id]; seen && want != it.kind && want != "" && it.kind != "" {
				return nil, invalid("an object is referenced with two kinds")
			}
			if external[it.id] == "" {
				external[it.id] = it.kind
			}
			continue
		}
		if it.kind != "" && node.Kind != it.kind {
			return nil, invalid("an object has the wrong kind for its reference")
		}
		if reached[it.id] {
			continue
		}
		reached[it.id] = true
		for _, l := range node.Links {
			stack = append(stack, item{l.ID, l.Kind})
		}
	}
	if len(external) > 0 {
		ids := make([]string, 0, len(external))
		for id := range external {
			ids = append(ids, id)
		}
		kinds, err := stored(ids)
		if err != nil {
			return nil, err
		}
		for id, want := range external {
			got, ok := kinds[id]
			if !ok {
				return nil, invalid("missing object " + id)
			}
			if want != "" && got != want {
				return nil, invalid("an object has the wrong kind for its reference")
			}
		}
	}
	return reached, nil
}

// Pkt frames one pkt-line.
func Pkt(s string) string { return strconv.FormatInt(int64(len(s)+4)|0x10000, 16)[1:] + s }

// Flush is the pkt-line flush packet.
const Flush = "0000"

// ReadPkt reads one pkt-line; flush reports a flush packet.
func ReadPkt(r io.Reader) (payload []byte, flush bool, err error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, false, invalid("truncated pkt-line")
	}
	n, err := strconv.ParseUint(string(header[:]), 16, 16)
	if err != nil {
		return nil, false, invalid("malformed pkt-line")
	}
	if n == 0 {
		return nil, true, nil
	}
	if n < 4 || n > 65520 {
		return nil, false, invalid("malformed pkt-line length")
	}
	payload = make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, false, invalid("truncated pkt-line")
	}
	return payload, false, nil
}

// Command is one ref update a push requests.
type Command struct{ Old, New, Ref string }

// ReadCommands reads a push's ref updates and the client's capabilities.
func ReadCommands(r io.Reader) ([]Command, map[string]bool, error) {
	var commands []Command
	caps := map[string]bool{}
	for {
		line, flush, err := ReadPkt(r)
		if err != nil {
			return nil, nil, err
		}
		if flush {
			return commands, caps, nil
		}
		if len(commands) >= MaxCommands {
			return nil, nil, invalid("too many ref updates")
		}
		if len(commands) == 0 {
			if n := bytes.IndexByte(line, 0); n >= 0 {
				for _, c := range strings.Fields(string(line[n+1:])) {
					caps[c] = true
				}
				line = line[:n]
			}
		}
		fields := strings.Fields(string(line))
		if len(fields) != 3 || !ValidID(fields[0]) || !ValidID(fields[1]) || len(fields[2]) > 255 {
			return nil, nil, invalid("malformed ref update")
		}
		commands = append(commands, Command{fields[0], fields[1], fields[2]})
	}
}

// AdvertisedRef is one ref a repository offers.
type AdvertisedRef struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Peeled string `json:"peeled,omitempty"`
}

// ReceivePackAdvertisement is the smart HTTP ref advertisement for a push.
func ReceivePackAdvertisement(refs []AdvertisedRef) []byte {
	const caps = "report-status atomic ofs-delta quiet object-format=sha1 agent=cratectl"
	var b strings.Builder
	b.WriteString(Pkt("# service=git-receive-pack\n") + Flush)
	if len(refs) == 0 {
		b.WriteString(Pkt(ZeroID + " capabilities^{}\x00" + caps + "\n"))
	}
	for n, ref := range refs {
		line := ref.ID + " " + ref.Name
		if n == 0 {
			line += "\x00" + caps
		}
		b.WriteString(Pkt(line + "\n"))
	}
	b.WriteString(Flush)
	return []byte(b.String())
}

// RefStatus is a push's outcome for one ref; an empty Error means ok.
type RefStatus struct{ Ref, Error string }

// ReportStatus is a push's report-status response.
func ReportStatus(unpack string, refs []RefStatus) []byte {
	var b strings.Builder
	if unpack == "" {
		unpack = "ok"
	}
	b.WriteString(Pkt("unpack " + unpack + "\n"))
	for _, r := range refs {
		if r.Error == "" {
			b.WriteString(Pkt("ok " + r.Ref + "\n"))
		} else {
			b.WriteString(Pkt("ng " + r.Ref + " " + r.Error + "\n"))
		}
	}
	b.WriteString(Flush)
	return []byte(b.String())
}

// DumbRefs renders refs in the dumb protocol's info/refs form, with
// annotated tags followed by their peeled commits.
func DumbRefs(refs []AdvertisedRef) string {
	var b strings.Builder
	for _, r := range refs {
		b.WriteString(r.ID + "\t" + r.Name + "\n")
		if r.Peeled != "" && r.Peeled != r.ID {
			b.WriteString(r.Peeled + "\t" + r.Name + "^{}\n")
		}
	}
	return b.String()
}

// Advertisement is an upstream repository's branches and tags.
type Advertisement struct {
	Head string          `json:"head,omitempty"`
	Refs []AdvertisedRef `json:"refs"`
}

// ParseUploadPackAdvertisement reads a smart HTTP (protocol v0) fetch
// advertisement, keeping branches and tags.
func ParseUploadPackAdvertisement(r io.Reader) (Advertisement, error) {
	var a Advertisement
	line, flush, err := ReadPkt(r)
	if err != nil || flush || string(line) != "# service=git-upload-pack\n" {
		return a, invalid("not a git upload-pack advertisement")
	}
	if _, flush, err = ReadPkt(r); err != nil || !flush {
		return a, invalid("malformed git upload-pack advertisement")
	}
	index := map[string]int{}
	for n := 0; ; n++ {
		line, flush, err := ReadPkt(r)
		if err != nil {
			return a, err
		}
		if flush {
			break
		}
		if n > 4*MaxRefs {
			return a, invalid("too many upstream refs")
		}
		text := strings.TrimSuffix(string(line), "\n")
		if before, caps, found := strings.Cut(text, "\x00"); found {
			text = before
			for _, c := range strings.Fields(caps) {
				if target, ok := strings.CutPrefix(c, "symref=HEAD:"); ok && strings.HasPrefix(target, "refs/heads/") {
					a.Head = target
				}
			}
		}
		id, name, ok := strings.Cut(text, " ")
		if !ok || !ValidID(id) {
			return a, invalid("malformed upstream ref")
		}
		if base, peeled := strings.CutSuffix(name, "^{}"); peeled {
			if k, seen := index[base]; seen {
				a.Refs[k].Peeled = id
			}
			continue
		}
		branch, isBranch := strings.CutPrefix(name, "refs/heads/")
		tag, isTag := strings.CutPrefix(name, "refs/tags/")
		if (isBranch && ValidTag(branch)) || (isTag && ValidTag(tag)) {
			if len(a.Refs) >= MaxRefs {
				return a, invalid("too many upstream refs")
			}
			index[name] = len(a.Refs)
			a.Refs = append(a.Refs, AdvertisedRef{Name: name, ID: id})
		}
	}
	if _, ok := index[a.Head]; !ok {
		a.Head = ""
	}
	return a, nil
}

// UploadPackRequest asks an upstream for want's objects, minus those
// reachable from haves, as one complete (not thin) pack.
func UploadPackRequest(want string, haves []string) []byte {
	var b strings.Builder
	b.WriteString(Pkt("want "+want+" ofs-delta no-progress agent=cratectl\n") + Flush)
	for _, h := range haves {
		b.WriteString(Pkt("have " + h + "\n"))
	}
	b.WriteString(Pkt("done\n"))
	return []byte(b.String())
}

// SkipNegotiation consumes an upload-pack response's ACK and NAK lines,
// leaving r at the pack.
func SkipNegotiation(r interface {
	io.Reader
	Peek(int) ([]byte, error)
}) error {
	for n := 0; n < 1100; n++ {
		head, err := r.Peek(4)
		if err != nil {
			return invalid("truncated upload-pack response")
		}
		if string(head) == "PACK" {
			return nil
		}
		line, flush, err := ReadPkt(r)
		if err != nil {
			return err
		}
		text := string(line)
		switch {
		case flush, strings.HasPrefix(text, "NAK"), strings.HasPrefix(text, "ACK "):
		case strings.HasPrefix(text, "ERR "):
			return invalid("upstream refused the fetch")
		default:
			return invalid("unexpected upload-pack response")
		}
	}
	return invalid("upload-pack negotiation exceeded its bound")
}
