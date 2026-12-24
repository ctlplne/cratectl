// SPDX-License-Identifier: BUSL-1.1
package rpm

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Name: "Packages/w/words-1.0-1.noarch.rpm", Body: testarchive.Seed(f, "cratectl-base-1.0-1.noarch.rpm"), Parse: func(t *testing.T, name string, body []byte) {
			_ = ValidLocation(name)
			_, _ = Inspect(bytes.NewReader(body), int64(len(body)))
		}},
		testarchive.Case{Body: testarchive.Seed(f, "cratectl-hello-2.1-3.noarch.rpm"), Parse: func(t *testing.T, name string, body []byte) { _, _ = Inspect(bytes.NewReader(body), int64(len(body))) }},
		testarchive.Case{Body: `<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision><data type="primary"><checksum type="sha256">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</checksum><location href="repodata/primary.xml.gz"/><size>1</size></data></repomd>`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseRepomd(body) }})
}
