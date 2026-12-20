// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"testing"
	"time"
)

// The names stock git 2.54.0 gives the same files with git write-tree and
// git commit-tree, author and committer "cratectl <cratectl@localhost>" at
// @1 +0000: a file "a.b" sorts before the directory "ab", as git orders a
// directory as if its name ended in "/".
func TestSnapshotMatchesGit(t *testing.T) {
	files := map[string][]byte{"config.json": []byte("{}\n"), "3/w/wor": []byte("line\n"), "ab/cd/abcd": []byte("other\n"), "a.b": []byte("x\n")}
	commit, objects, err := Snapshot(files, "cratectl <cratectl@localhost>", time.Unix(1, 0), "cratectl index\n")
	if err != nil || commit != "a7b7d00b01b58b1b041cc1c931ac0c7b6bb341cf" {
		t.Fatal(commit, err)
	}
	names := map[string]string{}
	for _, o := range objects {
		names[o.ID] = o.Kind
		if id, _ := Encode(o.Kind, o.Content); id != o.ID {
			t.Fatal("object named wrongly", o.ID)
		}
	}
	for id, kind := range map[string]string{"56d41e55dd0b2d9d2567e11ee36474c80b859fbf": "tree", "11872f71d657232dca4519b787f3751744014f4f": "tree",
		"2e3e5fd0a5b24153bf17d95b3febb1c01ec17fe4": "tree", "587be6b4c3f93f93c489c0111bba5596147a26cb": "blob", "0967ef424bce6791893e9a57bb952f80fd536e93": "blob"} {
		if names[id] != kind {
			t.Fatal("missing", kind, id)
		}
	}
	if objects[0].ID != commit || len(objects) != 10 {
		t.Fatal("objects", len(objects))
	}
	for _, bad := range []map[string][]byte{{}, {"../x": nil}, {"a//b": nil}, {"a": nil, "a/b": nil}, {"/abs": nil}} {
		if _, _, err := Snapshot(bad, "cratectl <cratectl@localhost>", time.Unix(1, 0), ""); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
