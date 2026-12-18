// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/composer"
)

func TestComposerProxyLocatorsPinContentOrFirstFetch(t *testing.T) {
	coordinate := composer.Coordinate{Name: "monolog/monolog", Version: "3.14.0"}
	digest := strings.Repeat("a", 64)
	source := "https://api.github.com/repos/Seldaek/monolog/zipball/e371dd283fca4d46506428fef72ba85f49b60530"
	pinned := composer.RemoteDistribution{Package: composer.Package{Name: coordinate.Name, Version: coordinate.Version, Type: "library"}, URL: source, SHA256: digest}
	path, key, firstFetch := ComposerEntryLocator(pinned)
	if path != "composer-cache/"+digest+"/dist/monolog/monolog/3.14.0.zip" || key != digest || firstFetch {
		t.Fatal("content-pinned locator", path, key, firstFetch)
	}
	unpinned := pinned
	unpinned.SHA256 = ""
	path, key, firstFetch = ComposerEntryLocator(unpinned)
	if key != ComposerSourceKey(source) || path != "composer-pin/"+key+"/dist/monolog/monolog/3.14.0.zip" || !firstFetch {
		t.Fatal("first-fetch locator", path, key, firstFetch)
	}
	for _, c := range []struct {
		path       string
		key        string
		firstFetch bool
	}{{"composer-cache/" + digest + "/dist/monolog/monolog/3.14.0.zip", digest, false}, {path, key, true}} {
		got, gotKey, gotFirstFetch, ok := ParseComposerProxyLocator(c.path)
		if !ok || got != coordinate || gotKey != c.key || gotFirstFetch != c.firstFetch || ComposerProxyLocator(got, gotKey, gotFirstFetch) != c.path {
			t.Fatal("locator round trip", c.path, got, gotKey, gotFirstFetch, ok)
		}
	}
	for _, bad := range []string{"composer-pin/" + key[:63] + "/dist/monolog/monolog/3.14.0.zip", "composer-pin/" + key + "/monolog/3.14.0.zip",
		"composer-pins/" + key + "/dist/monolog/monolog/3.14.0.zip", "composer-pin/" + strings.ToUpper(key) + "/dist/monolog/monolog/3.14.0.zip"} {
		if _, _, _, ok := ParseComposerProxyLocator(bad); ok {
			t.Error("accepted", bad)
		}
	}
}

func TestComposerFirstFetchPinRecordsItsSource(t *testing.T) {
	coordinate := composer.Coordinate{Name: "monolog/monolog", Version: "3.14.0"}
	source := "https://api.github.com/repos/Seldaek/monolog/zipball/e371dd283fca4d46506428fef72ba85f49b60530"
	pkg := composer.Package{Name: coordinate.Name, Version: coordinate.Version, Type: "library"}
	metadata := func(p ComposerPackage) []byte {
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	artifact := func(path string, p ComposerPackage) Artifact {
		return Artifact{Path: path, Digest: strings.Repeat("b", 64), Size: 100, MediaType: ComposerMedia, Metadata: metadata(p)}
	}
	recorded := ComposerPackage{Package: pkg, SHA1: strings.Repeat("c", 40), Validated: true, SourceURL: source}
	pin := ComposerProxyPinPath(coordinate, ComposerSourceKey(source))
	if _, err := decodeComposerPackage(artifact(pin, recorded)); err != nil {
		t.Fatal("first-fetch pin", err)
	}
	if !materializedLifecycleReference(Repository{Format: "composer", Mode: "proxy"}, artifact(pin, recorded)) {
		t.Fatal("a first-fetch pin is not a lifecycle subject")
	}
	unrecorded := recorded
	unrecorded.SourceURL = ""
	other := recorded
	other.SourceURL = source + "x"
	for name, a := range map[string]Artifact{
		"pin without its source":      artifact(pin, unrecorded),
		"pin of another source":       artifact(pin, other),
		"content pin with a source":   artifact(ComposerProxyArchivePath(coordinate, strings.Repeat("b", 64)), recorded),
		"hosted upload with a source": artifact(coordinate.Path(), recorded),
	} {
		if _, err := decodeComposerPackage(a); err == nil {
			t.Error("accepted", name)
		}
	}
}
