// SPDX-License-Identifier: BUSL-1.1
package jetbrains

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{ID: "dev.app", Version: "1.0", Extension: ".jar"}
	const descriptor = `<idea-plugin><id>dev.app</id><name>App</name><version>1.0</version><vendor>a</vendor><idea-version since-build="241" until-build="243.*"/><depends optional="true" config-file="x.xml">com.intellij.java</depends></idea-plugin>`
	inspect := func(t *testing.T, raw []byte, c Coordinate) {
		_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
	}
	testarchive.Fuzz(f,
		testarchive.Path(c.Path(), func(p string) (string, bool) { c, ok := ParsePath(p); return c.Path(), ok }),
		testarchive.Case{Name: "app/lib/other.jar", Body: descriptor, Parse: func(t *testing.T, name string, body []byte) {
			jar := testarchive.Zip([2]string{"META-INF/plugin.xml", string(body)}, [2]string{name, "x"})
			inspect(t, jar, c)
			inspect(t, testarchive.Zip([2]string{"app/lib/app.jar", string(jar)}, [2]string{name, "x"}), Coordinate{ID: "dev.app", Version: "1.0", Extension: ".zip"})
		}},
		testarchive.Case{Body: string(testarchive.Zip([2]string{"META-INF/plugin.xml", descriptor})), Parse: func(t *testing.T, name string, body []byte) { inspect(t, body, c) }},
		testarchive.Case{Name: "IU-241.1", Body: `<plugins><plugin id="dev.app" url="plugins/dev.app/1.0.jar" version="1.0"><idea-version since-build="241"/></plugin></plugins>`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = Build(name)
			_, _ = ParseCatalog(t.Context(), body, "https://example.test/", 100)
		}},
		testarchive.Case{Name: "241.1", Body: "241.*", Parse: func(t *testing.T, name string, body []byte) {
			if a, b := Compare(name, string(body)), Compare(string(body), name); a != -b {
				t.Fatal("builds do not order both ways", name, string(body), a, b)
			}
		}})
}
