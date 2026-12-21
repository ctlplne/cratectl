// SPDX-License-Identifier: BUSL-1.1
package jetbrains

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestBuildAndReleaseNumbers(t *testing.T) {
	for _, path := range []string{"", "plugins/dev//1.jar", "plugins/a/.jar", "plugins/.bar/1.zip", "plugins/dev.id/01.1.zip", "plugins/dev/1.jar/2.jar", "plugins/a/1.eap.jar", "plugins/a/1.2.3.4.5.6.7.zip", "plugins/" + strings.Repeat("a", 201) + "/1.jar", "plugins/a/1.jar.zip", "plugins/a/0.9999999999.jar"} {
		if _, ok := ParsePath(path); ok {
			t.Errorf("accepted %q", path)
		}
	}
	c, ok := ParsePath("plugins/Example.editor-2_test/1.10.zip")
	if !ok || c.Path() != "plugins/Example.editor-2_test/1.10.zip" {
		t.Fatal(c)
	}
	p := Plugin{Coordinate: c, Since: "241.2", Until: "241.*"}
	if !p.Valid() || !p.Supports("241.2") || !p.Supports("241.100.6") || p.Supports("241.1") || p.Supports("242") || Compare("1.9", "1.10") >= 0 || Compare("1", "1.0") != 0 {
		t.Fatal(p)
	}
	for raw, want := range map[string]string{"IU-241.200": "241.200", "241.20": "241.20", "": "", "IU-": "", "241.*": "", "idea-241": "", "IU-241.01": "", "IU-240-240": "", "-240": ""} {
		if value, ok := Build(raw); ok != (want != "") || ok && value != want {
			t.Error(raw, value, ok)
		}
	}
}

func TestOnlyDirectUnambiguousDescriptorCoordinates(t *testing.T) {
	c, _ := ParsePath("plugins/dev.app/1.9.jar")
	xml := `<idea-plugin><id>dev.app</id><version>1.9</version><idea-version since-build="241" until-build="242.3"/><extensions><id>nested</id></extensions></idea-plugin>`
	p, err := parseDescriptor([]byte(xml), c)
	if err != nil || !p.Supports("242.3") || p.Supports("242.3.1") {
		t.Fatal(p, err)
	}
	for _, bad := range []string{
		xml + xml, `<!DOCTYPE idea-plugin>` + xml, xml + "trailing", `<?other?>` + xml,
		strings.Replace(xml, "dev.app", "dev.other", 1), strings.Replace(xml, "1.9", "1.90", 1),
		strings.Replace(xml, "<id>dev.app</id>", "", 1), strings.Replace(xml, "</id>", "</id><id>dev.app</id>", 1),
		strings.Replace(xml, "dev.app", "dev.<a/>app", 1), strings.Replace(xml, "242.3", "240.*", 1),
		strings.Replace(xml, "242.3", "242.*.1", 1), strings.Replace(xml, `since-build=`, `since-build="241" since-build=`, 1),
		strings.Replace(xml, "since-build", "other", 1), strings.Replace(xml, "<extensions>", `<extensions><xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="other"/>`, 1),
		strings.Replace(xml, "nested", strings.Repeat("<x>", 50)+strings.Repeat("</x>", 50), 1),
		strings.Replace(xml, "nested", strings.Repeat("<x/>", 8200), 1),
	} {
		if _, err := parseDescriptor([]byte(bad), c); !errors.Is(err, ErrPlugin) {
			t.Errorf("accepted invalid descriptor %.100s", bad)
		}
	}
}

func TestInspectStandaloneAndBundledArchives(t *testing.T) {
	pack := func(files map[string]string) string {
		t.Helper()
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for name, s := range files {
			f, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write([]byte(s)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	const desc = "META-INF/plugin.xml"
	const xml = `<idea-plugin><id>dev.app</id><version>1</version><idea-version since-build="241"/></idea-plugin>`
	jar := pack(map[string]string{desc: xml})
	lib := pack(map[string]string{"assets/README": "dependency"})
	bundle := pack(map[string]string{"app/lib/main.jar": jar, "app/lib/support.jar": lib})
	inspect := func(ctx context.Context, body, ext string) error {
		p, err := Inspect(ctx, strings.NewReader(body), int64(len(body)), Coordinate{"dev.app", "1", ext})
		if err == nil && (p.Since != "241" || p.Until != "") {
			t.Fatal(p)
		}
		return err
	}
	if err := inspect(t.Context(), jar, ".jar"); err != nil {
		t.Fatal(err)
	}
	if err := inspect(t.Context(), bundle, ".zip"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := inspect(ctx, bundle, ".zip"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	many := map[string]string{"app/lib/main.jar": jar}
	for n := 0; n < 128; n++ {
		many[fmt.Sprintf("app/lib/%d.jar", n)] = lib
	}
	for _, bad := range []string{jar, pack(many), pack(map[string]string{"app/lib/x.jar": jar, "app/lib/y.jar": jar}), pack(map[string]string{"app/lib/main.jar": jar, "other/lib/support.jar": lib}), pack(map[string]string{"app/lib/main.jar": jar, "app/lib/y.jar": "malformed"}), pack(map[string]string{"app/main.jar": jar}), pack(map[string]string{"app/lib/main.jar": pack(map[string]string{desc: xml + strings.Repeat(" ", maxDescriptor)})})} {
		if err := inspect(t.Context(), bad, ".zip"); err == nil {
			t.Error("accepted ambiguous or oversized ZIP")
		}
	}
}

func TestDependenciesAndNameInCustomFeed(t *testing.T) {
	c, _ := ParsePath("plugins/dev.editor/1.zip")
	parse := func(fields string) (Plugin, error) {
		return parseDescriptor([]byte(`<idea-plugin><id>dev.editor</id><version>1</version><idea-version since-build="242"/>`+fields+"</idea-plugin>"), c)
	}
	p, err := parse(`<name>Tools &amp; editors</name><depends>com.intellij.modules.platform</depends><depends>dev.base</depends><depends optional="true" config-file="ext.xml">dev.ext</depends><depends optional="false">dev.text</depends>`)
	if err != nil || p.Name != "Tools & editors" || strings.Join(p.Depends, ",") != "dev.base,dev.text" {
		t.Fatal(p, err)
	}
	var many strings.Builder
	for n := 0; n < 65; n++ {
		fmt.Fprintf(&many, "<depends>lib%d</depends>", n)
	}
	for _, bad := range []string{
		"<name>A</name><name>B</name>", "<name></name>", "<depends>dev.editor</depends>", many.String(),
		"<depends>dev.base</depends><depends>dev.base</depends>", `<depends optional="bogus">dev.base</depends>`,
		`<depends optional="true" optional="false">dev.base</depends>`, "<depends>../a</depends>",
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("accepted ambiguous fields %.75s", bad)
		}
	}
}
