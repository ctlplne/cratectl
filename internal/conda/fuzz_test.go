// SPDX-License-Identifier: BUSL-1.1
package conda

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
	"github.com/klauspost/compress/zstd"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const stem = "words-1.0-h0_0"
	zst, err := zstd.NewWriter(nil)
	if err != nil {
		f.Fatal(err)
	}
	coordinate := func(p string) Coordinate {
		c, ok := ParsePath(p)
		if !ok {
			f.Fatal(p)
		}
		return c
	}
	modern, legacy := coordinate("noarch/"+stem+".conda"), coordinate("noarch/"+stem+".tar.bz2")
	inspect := func(t *testing.T, raw []byte, c Coordinate) {
		_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
	}
	testarchive.Fuzz(f,
		testarchive.Path("noarch/"+stem+".conda", func(p string) (string, bool) { c, ok := ParsePath(p); return c.Path(), ok }),
		testarchive.Case{Name: "info/paths.json", Body: `{"name":"words","version":"1.0","build":"h0_0","build_number":0,"subdir":"noarch","depends":["python >=3"]}`, Parse: func(t *testing.T, name string, body []byte) {
			info := zst.EncodeAll(testarchive.Tar([2]string{"info/index.json", string(body)}, [2]string{name, "{}"}), nil)
			inspect(t, testarchive.ZipStored([2]string{"metadata.json", `{"conda_pkg_format_version": 2}`}, [2]string{"info-" + stem + ".tar.zst", string(info)},
				[2]string{"pkg-" + stem + ".tar.zst", string(zst.EncodeAll(testarchive.Tar([2]string{"share/words.txt", "x"}), nil))}), modern)
		}},
		testarchive.Case{Body: testarchive.Seed(f, "cratectl-conda-valid.tar.bz2"), Parse: func(t *testing.T, name string, body []byte) { inspect(t, body, legacy); inspect(t, body, modern) }},
		testarchive.Case{Name: "noarch", Body: proxyRepodataFixture(), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseProxyRepodata(t.Context(), body, name, 100, 1<<20)
			_, _ = ParseProxyRepodata(t.Context(), body, "noarch", 100, 1<<20)
		}})
}
