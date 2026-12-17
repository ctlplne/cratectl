// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

type gitRepo struct {
	t   *testing.T
	git string
	dir string
}

func newGitRepo(t *testing.T) *gitRepo {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; tests never silently skip", err)
	}
	g := &gitRepo{t: t, git: git, dir: t.TempDir()}
	g.run("init", "-q", "-b", "main")
	return g
}

func (g *gitRepo) run(args ...string) string {
	g.t.Helper()
	return g.runInput(nil, args...)
}

func (g *gitRepo) runInput(input []byte, args ...string) string {
	g.t.Helper()
	cmd := exec.Command(g.git, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Dir = g.dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + g.t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		g.t.Fatal("git", args, err, errOut.String())
	}
	return out.String()
}

// history writes commits that change a large file a little each time, so
// git packs them as delta chains.
func (g *gitRepo) history(commits int) {
	g.t.Helper()
	var text strings.Builder
	for n := 0; n < 4000; n++ {
		fmt.Fprintf(&text, "line %d of a file that git will store as deltas\n", n)
	}
	for c := 0; c < commits; c++ {
		body := strings.Replace(text.String(), fmt.Sprintf("line %d ", c*37), fmt.Sprintf("changed %d ", c), 1)
		os.MkdirAll(filepath.Join(g.dir, "src", "nested"), 0700)
		os.WriteFile(filepath.Join(g.dir, "src", "nested", "big.txt"), []byte(body), 0600)
		os.WriteFile(filepath.Join(g.dir, "README"), []byte(fmt.Sprintf("release %d\n", c)), 0600)
		os.WriteFile(filepath.Join(g.dir, "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0700)
		g.run("add", "-A")
		g.run("commit", "-q", "-m", fmt.Sprintf("commit %d", c))
		g.run("tag", "-a", fmt.Sprintf("v1.0.%d", c), "-m", fmt.Sprintf("release %d", c))
	}
}

func (g *gitRepo) objects() map[string]string {
	g.t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(g.run("cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")), "\n") {
		id, kind, _ := strings.Cut(line, " ")
		out[id] = kind
	}
	return out
}

func readAll(t *testing.T, pack []byte, base func(string) (string, []byte, error)) (map[string]Object, error) {
	t.Helper()
	got := map[string]Object{}
	n, err := ReadPack(bytes.NewReader(pack), t.TempDir(), base, func(o Object) error {
		if _, dup := got[o.ID]; dup {
			return errors.New("emitted twice")
		}
		got[o.ID] = o
		return nil
	})
	if err == nil && n != len(got) {
		return nil, errors.New("count mismatch")
	}
	return got, err
}

func TestReadPackResolvesStockGitDeltas(t *testing.T) {
	g := newGitRepo(t)
	g.history(12)
	g.run("repack", "-adfq", "--depth=50", "--window=50")
	packs, _ := filepath.Glob(filepath.Join(g.dir, ".git", "objects", "pack", "*.pack"))
	if len(packs) != 1 {
		t.Fatal("packs", packs)
	}
	raw, _ := os.ReadFile(packs[0])
	verify := g.run("verify-pack", "-v", strings.TrimSuffix(packs[0], ".pack")+".idx")
	if !strings.Contains(verify, "chain length = 2") {
		t.Fatal("the fixture pack has no delta chains", verify)
	}
	want := g.objects()
	got, err := readAll(t, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatal("objects", len(got), len(want))
	}
	for id, kind := range want {
		o, ok := got[id]
		if !ok || o.Kind != kind || crypt.GitObjectID(o.Kind, o.Content) != id {
			t.Fatal("object", id, kind, ok, o.Kind)
		}
		if _, err := Links(o.Kind, o.Content); err != nil {
			t.Fatal("links", id, o.Kind, err)
		}
		// A loose object cratectl writes is one stock git reads.
		name, loose := Encode(o.Kind, o.Content)
		if checked, err := Check(id, loose); name != id || err != nil || checked != kind {
			t.Fatal("encode", id, err)
		}
	}
	// Every tip is connected through its objects.
	nodes := map[string]Node{}
	for id, o := range got {
		links, _ := Links(o.Kind, o.Content)
		nodes[id] = Node{Kind: o.Kind, Links: links}
	}
	tips := strings.Fields(g.run("for-each-ref", "--format=%(objectname)", "refs/tags"))
	reached, err := Connected(tips, nodes, func([]string) (map[string]string, error) { return nil, errors.New("nothing is outside") })
	if err != nil || len(reached) != len(want) {
		t.Fatal("connected", len(reached), len(want), err)
	}
	delete(nodes, strings.TrimSpace(g.run("rev-parse", "v1.0.3^{tree}")))
	if _, err := Connected(tips, nodes, func(ids []string) (map[string]string, error) { return map[string]string{}, nil }); err == nil {
		t.Fatal("a missing tree was not noticed")
	}
}

func TestReadPackTakesThinBasesFromTheStore(t *testing.T) {
	g := newGitRepo(t)
	g.history(6)
	base := strings.TrimSpace(g.run("rev-parse", "v1.0.2"))
	tip := strings.TrimSpace(g.run("rev-parse", "v1.0.5"))
	thin := []byte(g.runInput([]byte(tip+"\n^"+base+"\n"), "pack-objects", "--thin", "--stdout", "--revs", "-q"))
	stored := map[string]Object{}
	full := []byte(g.runInput([]byte(base+"\n"), "pack-objects", "--stdout", "--revs", "-q"))
	if _, err := ReadPack(bytes.NewReader(full), t.TempDir(), nil, func(o Object) error { stored[o.ID] = o; return nil }); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	lookup := func(id string) (string, []byte, error) {
		lookups++
		if o, ok := stored[id]; ok {
			return o.Kind, o.Content, nil
		}
		return "", nil, ErrMissing
	}
	got, err := readAll(t, thin, lookup)
	if err != nil || lookups == 0 {
		t.Fatal("thin pack", err, lookups)
	}
	if _, ok := got[tip]; !ok {
		t.Fatal("the tip is not in the thin pack")
	}
	// Without a store the same pack is refused.
	if _, err := readAll(t, thin, nil); err == nil {
		t.Fatal("a thin pack resolved without its bases")
	}
	if _, err := readAll(t, thin, func(string) (string, []byte, error) { return "", nil, ErrMissing }); err == nil {
		t.Fatal("a thin pack resolved with its bases missing")
	}
}

func TestReadPackRefusesDamage(t *testing.T) {
	g := newGitRepo(t)
	g.history(3)
	tip := strings.TrimSpace(g.run("rev-parse", "v1.0.2"))
	pack := []byte(g.runInput([]byte(tip+"\n"), "pack-objects", "--stdout", "--revs", "-q"))
	if _, err := readAll(t, pack, nil); err != nil {
		t.Fatal(err)
	}
	flip := append([]byte(nil), pack...)
	flip[len(flip)/2] ^= 1
	truncated := pack[:len(pack)-25]
	extra := append(append([]byte(nil), pack[:len(pack)-20]...), 0)
	sum := crypt.NewGitHash()
	sum.Write(extra)
	extra = append(extra, sum.Sum()...)
	for name, damaged := range map[string][]byte{"flipped": flip, "truncated": truncated, "trailing": extra, "empty": nil} {
		if _, err := readAll(t, damaged, nil); err == nil {
			t.Fatal("damaged pack accepted:", name)
		}
	}
	saved := packLimits
	defer func() { packLimits = saved }()
	packLimits.objects = 3
	if _, err := readAll(t, pack, nil); err == nil {
		t.Fatal("a pack over its object limit was accepted")
	}
	packLimits = saved
	packLimits.pack = int64(len(pack) - 1)
	if _, err := readAll(t, pack, nil); err == nil {
		t.Fatal("a pack over its size limit was accepted")
	}
}

func TestDeltaAndObjectValidation(t *testing.T) {
	base := []byte("hello, world")
	// copy 0..5 ("hello"), insert "!", copy 7..12 ("world")
	delta := []byte{12, 11, 0x90, 5, 1, '!', 0x91, 7, 5}
	out, err := applyDelta(base, delta, 100)
	if err != nil || string(out) != "hello!world" {
		t.Fatal(string(out), err)
	}
	for name, bad := range map[string][]byte{
		"base size":  {11, 11, 0x90, 5, 1, '!', 0x91, 7, 5},
		"overrun":    {12, 11, 0x91, 10, 5},
		"reserved":   {12, 1, 0},
		"short":      {12, 11, 0x90, 5},
		"over limit": {12, 0xff, 0x7f},
	} {
		if _, err := applyDelta(base, bad, 100); err == nil {
			t.Fatal("bad delta accepted:", name)
		}
	}
	id := strings.Repeat("ab", 20)
	raw, _ := hex.DecodeString(id)
	for name, tree := range map[string]string{"dotgit": ".GIT", "dot": ".", "dotdot": "..", "slash": "a/b"} {
		if _, err := Links("tree", append([]byte("100644 "+tree+"\x00"), raw...)); err == nil {
			t.Fatal("unsafe tree entry accepted:", name)
		}
	}
	if links, err := Links("tree", append(append([]byte("160000 sub\x00"), raw...), append([]byte("40000 dir\x00"), raw...)...)); err != nil || len(links) != 1 || links[0].Kind != "tree" {
		t.Fatal("gitlinks are not followed and trees are", links, err)
	}
	if _, err := Links("commit", []byte("tree "+id+"\n\nno author")); err == nil {
		t.Fatal("a commit without an author was accepted")
	}
	if _, _, err := TagTarget([]byte("object " + id + "\ntype commit\ntag v1\n\nmsg")); err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte("blob 3\x00abcd"))
	w.Close()
	if _, err := Check(crypt.GitObjectID("blob", []byte("abc")), z.Bytes()); err == nil {
		t.Fatal("a loose object with the wrong size was accepted")
	}
}

func TestNamesAndProtocolFraming(t *testing.T) {
	for _, ok := range []string{"tool", "owner/project", "a/b/c/d", "under_score"} {
		if !ValidName(ok) {
			t.Fatal("refused", ok)
		}
	}
	for _, bad := range []string{"", "x.git", "a/x.git/b", "../x", "a//b", ".hidden", "a/b/c/d/e", "x.lock", "a b"} {
		if ValidName(bad) {
			t.Fatal("accepted", bad)
		}
	}
	for _, ok := range []string{"v1.0.0", "release/2026", "1.0+build"} {
		if !ValidTag(ok) {
			t.Fatal("refused tag", ok)
		}
	}
	for _, bad := range []string{"", "-x", ".x", "a..b", "x.lock", "x.", "a b", "a~1", "a^", "a:b", "a/"} {
		if ValidTag(bad) {
			t.Fatal("accepted tag", bad)
		}
	}
	if name, rest, ok := Split("owner/project.git/objects/ab/" + strings.Repeat("c", 38)); !ok || name != "owner/project" {
		t.Fatal(name, rest, ok)
	} else if id, ok := ObjectID(rest); !ok || id != "ab"+strings.Repeat("c", 38) {
		t.Fatal(id)
	}
	if Pkt("# service=git-upload-pack\n") != "001e# service=git-upload-pack\n" {
		t.Fatal(Pkt("# service=git-upload-pack\n"))
	}
	id := strings.Repeat("1", 40)
	commands, caps, err := ReadCommands(strings.NewReader(Pkt(ZeroID+" "+id+" refs/tags/v1\x00report-status atomic\n") + Pkt(ZeroID+" "+id+" refs/tags/v2\n") + Flush))
	if err != nil || len(commands) != 2 || !caps["atomic"] || commands[1].Ref != "refs/tags/v2" {
		t.Fatal(commands, caps, err)
	}
	adv := Pkt("# service=git-upload-pack\n") + Flush + Pkt(id+" HEAD\x00multi_ack symref=HEAD:refs/heads/main agent=git/2\n") + Pkt(id+" refs/heads/main\n") +
		Pkt(strings.Repeat("2", 40)+" refs/tags/v1\n") + Pkt(id+" refs/tags/v1^{}\n") + Pkt(id+" refs/pull/1/head\n") + Flush
	a, err := ParseUploadPackAdvertisement(strings.NewReader(adv))
	if err != nil || a.Head != "refs/heads/main" || len(a.Refs) != 2 || a.Refs[1].Peeled != id {
		t.Fatal(a, err)
	}
	if DumbRefs(a.Refs) != id+"\trefs/heads/main\n"+strings.Repeat("2", 40)+"\trefs/tags/v1\n"+id+"\trefs/tags/v1^{}\n" {
		t.Fatal(DumbRefs(a.Refs))
	}
}
