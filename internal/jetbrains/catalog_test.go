// SPDX-License-Identifier: BUSL-1.1
package jetbrains

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRemoteFeedRequiresUnambiguousPinnedDistributions(t *testing.T) {
	const base = "https://gallery.example/team/"
	digest := strings.Repeat("a", 64)
	link := base + "dist/app.zip?sha256=" + digest
	entry := `<plugin id="dev.app" url="` + link + `" version="1"><idea-version since-build="241" until-build="241.*"/><name>Tools &amp; Editors</name><depends>dev.base</depends></plugin>`
	feed := func(item string) []byte { return []byte("<plugins>" + item + "</plugins>") }
	entries, err := ParseCatalog(t.Context(), feed(entry), base, 1)
	r := entries["plugins/dev.app/1.zip"]
	if err != nil || !r.QueryPin || r.Digest != digest || r.Relative != "dist/app.zip" || r.Name != "Tools & Editors" || len(r.Depends) != 1 || !r.Binds(r.Plugin) {
		t.Fatal(r, err)
	}
	bad := r.Plugin
	bad.Since = "240"
	if r.Binds(bad) {
		t.Fatal("build mismatch")
	}
	for _, target := range []string{
		base + "dist/app.zip", "https://other.example/app.zip?sha256=" + digest, base + "../app.zip?sha256=" + digest,
		base + "dist/%61pp.zip?sha256=" + digest, link + "&amp;sha256=" + digest, link + "#", link + "x",
		"https://user@gallery.example/team/app.zip?sha256=" + digest, base + "app.exe?sha256=" + digest,
	} {
		if _, err := ParseCatalog(t.Context(), feed(strings.Replace(entry, link, target, 1)), base, 2); err == nil {
			t.Fatal("unexpected URL", target)
		}
	}
	for _, item := range []string{entry + entry, "", strings.Replace(entry, "241.*", "240.*", 1), strings.Replace(entry, "</name>", "<id/> </name>", 1), strings.Replace(entry, "<plugin ", `<plugin id="duplicate" `, 1), "<plugin/>", "<!DOCTYPE plugins>" + entry} {
		if _, err := ParseCatalog(t.Context(), feed(item), base, 2); err == nil {
			t.Fatal("accepted invalid document")
		}
	}
	if _, err := ParseCatalog(t.Context(), feed(entry+strings.Replace(entry, "dev.app", "other", 1)), base, 1); err == nil {
		t.Fatal("catalog limit")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ParseCatalog(ctx, feed(entry), base, 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
