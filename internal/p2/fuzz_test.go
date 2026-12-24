// SPDX-License-Identifier: BUSL-1.1
package p2

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const artifacts = `<?xml version='1.0'?><repository name='r' type='org.eclipse.equinox.p2.artifact.repository.simpleRepository' version='1'><mappings size='1'><rule filter='(&amp; (classifier=osgi.bundle))' output='${repoUrl}/plugins/${id}_${version}.jar'/></mappings><artifacts size='1'><artifact classifier='osgi.bundle' id='words' version='1.0.0'><properties size='1'><property name='download.checksum.sha-256' value='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'/></properties></artifact></artifacts></repository>`
	testarchive.Fuzz(f,
		testarchive.Case{Name: "plugins/words_1.0.0.jar", Body: artifacts, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _, _ = Kind(name)
			_, _, _, _, _ = ProxyKind(name)
			_, _, _ = Child("a/b", name)
			_, _ = ParseArtifactsXML(body)
			_, _ = GovernedArtifacts(body)
			jar := testarchive.Zip([2]string{"artifacts.xml", string(body)})
			_, _ = ParseArtifacts(jar)
			_, _ = FilterArtifacts(jar, map[string]bool{name: true})
		}},
		testarchive.Case{Name: "org.words", Body: `<?xml version='1.0'?><repository name='r' type='org.eclipse.equinox.internal.p2.metadata.repository.LocalMetadataRepository' version='1'><units size='1'><unit id='words' version='1.0.0'><provides size='1'><provided namespace='osgi.bundle' name='words' version='1.0.0'/></provides></unit></units></repository>`, Parse: func(t *testing.T, name string, body []byte) {
			jar := testarchive.Zip([2]string{"content.xml", string(body)})
			_ = CheckContent(jar)
			_, _ = FilterContent(jar, map[string]bool{name: true})
		}},
		testarchive.Case{Name: "compositeArtifacts.xml", Body: `<?xml version='1.0'?><repository name='r' type='org.eclipse.equinox.internal.p2.artifact.repository.CompositeArtifactRepository' version='1'><children size='1'><child location='a'/></children></repository>`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = ParseComposite(name, body)
			_, _, _ = ParseComposite("compositeArtifacts.xml", body)
			_, _, _ = ParseComposite("compositeArtifacts.jar", testarchive.Zip([2]string{"compositeArtifacts.xml", string(body)}))
		}},
		testarchive.Case{Body: "version=1\nmetadata.repository.factory.order=content.xml,\\!\nartifact.repository.factory.order=artifacts.xml,\\!\n", Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseIndex(body); _ = CheckIndex(body) }},
		testarchive.Case{Body: "Manifest-Version: 1.0\nBundle-SymbolicName: words;singleton:=true\nBundle-Version: 1.0.0\n", Parse: func(t *testing.T, name string, body []byte) {
			for kind, member := range map[string]string{"plugin": "META-INF/MANIFEST.MF", "feature": "feature.xml"} {
				_ = InspectArtifact(kind, "words", "1.0.0", testarchive.Zip([2]string{member, string(body)}))
				_ = InspectArtifact(kind, "words", "1.0.0", body)
			}
		}},
		testarchive.Case{Body: "\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = DecodeXZ(body, 1<<20)
			_, _ = ParseArtifactsXZ(body)
			_ = CheckContentXZ(body)
		}},
		testarchive.Case{Body: testarchive.Seed(f, "artifacts.jar"), Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseArtifacts(body); _ = CheckContent(body) }})
}
