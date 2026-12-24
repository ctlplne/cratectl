// SPDX-License-Identifier: BUSL-1.1
package hfhub

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	data, id, err := Encode(commit(file("README.md", false), file("model.bin", true)))
	if err != nil {
		f.Fatal(err)
	}
	testarchive.Fuzz(f,
		testarchive.Case{Name: "refs/pr/1", Body: "---\nlicense: mit\ntags:\n  - words\ndatasets: [a/b]\n---\n# Words\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseCard(body)
			_, _, _, _ = ValidPath(name), ValidRef(name), ValidRepoID(name), ValidCardTag(name)
		}},
		testarchive.Case{Name: id, Body: string(data), Parse: func(t *testing.T, name string, body []byte) {
			c, err := Decode(body, name)
			if err != nil {
				return
			}
			if _, again, err := Encode(c); err != nil || again != name {
				t.Fatal("a decoded commit has another ID", name, again, err)
			}
		}})
}
