// SPDX-License-Identifier: BUSL-1.1
package bower

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Path("greeter/1.0.0.tar.gz", func(p string) (string, bool) {
			name, version, ok := ParsePackagePath(p)
			return name + "/" + version + ".tar.gz", ok
		}),
		testarchive.Path(ObjectPath("greeter", "0123456789abcdef0123456789abcdef01234567"), func(p string) (string, bool) {
			name, id, ok := ParseObjectPath(p)
			if !ok {
				return "", false
			}
			return ObjectPath(name, id), true
		}),
		testarchive.Case{Name: "package/index.js", Body: `{"name":"greeter","main":"index.js"}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = Build(testarchive.TarGz([2]string{"package/bower.json", string(body)}, [2]string{name, "x"}), "greeter", "1.0.0")
		}},
		testarchive.Case{Name: "0123456789abcdef0123456789abcdef01234567", Body: "blob 1\x00x", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = Build(body, "greeter", "1.0.0")
			_ = CheckObject(name, body)
		}})
}
