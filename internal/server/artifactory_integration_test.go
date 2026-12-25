//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func legacySum(algorithm, text string) string {
	h := crypt.CompatibilityHash(algorithm)
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

// Files of generic and Maven repositories have a second address, the one of
// JFrog's client, with the same rules: writers, grants, selectors, denials,
// groups and properties. A request to store a file from its checksum alone
// stores nothing at either address. The question before a download names one
// exact file. A build may name a downloaded file by its name and SHA-1, and is
// refused if the caller cannot read such a file.
func TestArtifactoryAddressesOfFilesAndBuilds(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	mavenRepositories(t, s, admin,
		store.Repository{Name: "libs", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "other", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "jars", Format: "maven", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "npm-files", Format: "npm", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "all", Format: "generic", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"libs", "other"}}})
	writer, reader := grantActor(t, d.OwnerDSN, admin.Tenant, "ci", "writer"), grantActor(t, d.OwnerDSN, admin.Tenant, "ci-reader", "reader")
	selected := grantActor(t, d.OwnerDSN, admin.Tenant, "ci-selected", "reader")
	foreign := grantActor(t, d.OwnerDSN, "artifactory-other", "operator", "admin")
	galleryGrant(t, s, admin, "libs", "ci", true, true)
	galleryGrant(t, s, admin, "libs", "ci-reader", true, false)
	send := func(want int, token, method, path, body string, header ...string) string {
		t.Helper()
		w := mavenHTTP(t, s, token, method, path, body, header...)
		if w.Code != want {
			t.Fatal(method, path, w.Code, "want", want, w.Body.String())
		}
		return w.Body.String()
	}
	const text = "the words of the library\n"
	sha1, md5 := legacySum("sha1", text), legacySum("md5", text)
	var stored struct {
		Repo, Path, Size string
		Checksums        struct{ SHA256 string }
	}
	if err := json.Unmarshal([]byte(send(201, writer, "PUT", "/artifactory/libs/lib/1.0/lib.txt;build.name=lib;build.number=1", text, "X-Checksum-Sha1", sha1, "X-Checksum-Md5", md5)), &stored); err != nil ||
		stored.Repo != "libs" || stored.Path != "/lib/1.0/lib.txt" || stored.Size != fmt.Sprint(len(text)) || stored.Checksums.SHA256 != crypt.Digest([]byte(text)) {
		t.Fatal("the answer to an upload", stored, err)
	}
	for _, address := range []string{"/artifactory/libs/lib/1.0/lib.txt", "/r/libs/lib/1.0/lib.txt", "/artifactory/libs/lib/1.0/lib.txt;build.number=1"} {
		if got := send(200, reader, "GET", address, ""); got != text {
			t.Fatal(address, got)
		}
	}
	send(404, reader, "GET", "/artifactory/libs/lib/1.0/lib.txt;build.number=2", "")
	send(400, writer, "PUT", "/artifactory/libs/lib/1.0/wrong.txt", text, "X-Checksum-Sha1", legacySum("sha1", "other"))
	send(404, writer, "GET", "/artifactory/libs/lib/1.0/wrong.txt", "")
	send(409, writer, "PUT", "/artifactory/libs/lib/1.0/lib.txt", "other words\n")
	for _, address := range []string{"/artifactory/libs/lib/1.0/empty.txt", "/r/libs/lib/1.0/empty.txt"} {
		send(404, writer, "PUT", address, "", "X-Checksum-Deploy", "true", "X-Checksum-Sha1", sha1)
		send(404, writer, "GET", address, "")
	}
	send(400, writer, "PUT", "/artifactory/libs/lib/1.0/tree.zip", "an archive", "X-Explode-Archive", "true")
	send(403, reader, "PUT", "/artifactory/libs/lib/1.0/reader.txt", text)
	send(403, writer, "PUT", "/artifactory/other/lib.txt", text)
	send(404, foreign, "GET", "/artifactory/libs/lib/1.0/lib.txt", "")
	send(405, token, "PUT", "/artifactory/all/lib.txt", text)
	send(404, token, "GET", "/artifactory/npm-files/words", "")
	send(404, token, "GET", "/artifactory/api/storage/libs/lib/1.0/lib.txt", "")
	send(201, token, "PUT", "/artifactory/jars/org/example/words/1.0/words-1.0.jar", "a jar")
	if got := send(200, reader, "GET", "/artifactory/jars/org/example/words/1.0/words-1.0.jar.sha1", ""); strings.TrimSpace(got) != legacySum("sha1", "a jar") {
		t.Fatal("the checksum file of a jar", got)
	}

	// A selector for a part of the repository counts at this address too.
	send(403, selected, "GET", "/artifactory/libs/lib/1.0/lib.txt", "")
	send(200, token, "PUT", "/api/v1/repositories/libs/selectors", `{"actor":"ci-selected","selectors":[{"selector":"lib/"}]}`)
	send(200, selected, "GET", "/artifactory/libs/lib/1.0/lib.txt", "")
	send(201, writer, "PUT", "/artifactory/libs/app/1.0/app.txt", "the application\n")
	send(403, selected, "GET", "/artifactory/libs/app/1.0/app.txt", "")

	ask := func(want int, token, repo, folder, file string) string {
		t.Helper()
		return send(want, token, "POST", pluginQueryEndpoint, `items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"`+repo+`","path":"`+folder+`","name":"`+file+`"}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created","property")`)
	}
	for _, repo := range []string{"libs", "all"} {
		if got := ask(200, token, repo, "lib/1.0", "lib.txt"); !strings.Contains(got, `"actual_sha1":"`+sha1+`"`) || !strings.Contains(got, `"actual_md5":"`+md5+`"`) || !strings.Contains(got, crypt.Digest([]byte(text))) {
			t.Fatal("the question before a download", repo, got)
		}
	}
	ask(403, reader, "all", "lib/1.0", "other.txt")
	ask(404, reader, "libs", "lib/1.0", "absent.txt")
	ask(404, foreign, "libs", "lib/1.0", "lib.txt")
	for _, pattern := range [][2]string{{"lib/*", "lib.txt"}, {"lib/1.0", "*"}, {"lib/1.0", "li?.txt"}} {
		ask(400, reader, "libs", pattern[0], pattern[1])
	}

	// Two files of one name: the SHA-1 decides. The second came another way, so
	// its SHA-1 is computed.
	const second = "other words of the library\n"
	send(201, writer, "PUT", "/r/libs/lib/2.0/lib.txt", second)
	build := func(number, dependency string) string {
		return `{"name":"app","number":"` + number + `","started":"2026-12-25T10:00:00.000+0000","agent":{"name":"jfrog-cli-go","version":"2.121.0"},"modules":[{"id":"app","type":"generic","artifacts":[{"name":"app.txt","type":"txt","path":"app/1.0/app.txt","originalDeploymentRepo":"libs","sha1":"` +
			legacySum("sha1", "the application\n") + `","sha256":"` + crypt.Digest([]byte("the application\n")) + `"}],"dependencies":[` + dependency + `]}]}`
	}
	named := func(text string) string {
		return `{"id":"lib.txt","type":"txt","sha1":"` + legacySum("sha1", text) + `"}`
	}
	const endpoint = artifactoryBuildEndpoint
	send(201, writer, "PUT", endpoint, build("1", named(second)))
	send(204, writer, "PUT", endpoint, build("1", named(second)))
	send(409, writer, "PUT", endpoint, build("1", named(text)))
	send(201, writer, "PUT", endpoint, build("2", named(text)))
	for number, words := range map[string]string{"1": second, "2": text} {
		if got := send(200, reader, "GET", "/api/v1/builds?name=app&number="+number, ""); !strings.Contains(got, `"identifier":"lib.txt","repository":"libs"`) || !strings.Contains(got, crypt.Digest([]byte(words))) {
			t.Fatal("the dependency of build", number, got)
		}
	}
	if got := send(409, writer, "PUT", endpoint, build("3", named("never stored"))); !strings.Contains(got, "lib.txt") {
		t.Fatal("an unknown dependency", got)
	}
	send(409, writer, "PUT", endpoint, build("3", `{"id":"lib.txt"}`))
	send(403, reader, "PUT", endpoint, build("3", named(text)))
	send(400, writer, "PUT", endpoint, `{"name":`)
	send(405, writer, "GET", endpoint, "")
	if got := send(200, reader, "GET", artifactoryPingEndpoint, ""); got != "OK" {
		t.Fatal("the connection test", got)
	}
	send(401, "", "GET", artifactoryPingEndpoint, "")
	send(405, writer, "PUT", endpoint+"?project=team", build("3", ""))
	send(401, "", "PUT", endpoint, build("3", ""))

	// Two different files that fit one description are told apart by neither
	// name nor SHA-1, so the build names neither. Neither can too many files of
	// one name. Files of other formats are never taken for a downloaded file.
	alike := json.RawMessage(`{"sha1":"` + legacySum("sha1", "alike") + `","md5":"` + legacySum("md5", "alike") + `"}`)
	publish := func(repo string, files ...store.Artifact) {
		t.Helper()
		if err := s.DB.Publish(t.Context(), admin, repo, files); err != nil {
			t.Fatal(err)
		}
	}
	first := store.Artifact{Path: "alike/1/alike.txt", Digest: crypt.Digest([]byte(text)), Size: int64(len(text)), Metadata: alike}
	publish("npm-files", store.Artifact{Path: "alike.txt", Digest: crypt.Digest([]byte("npm")), Size: 3, Metadata: alike})
	dependency := `{"id":"alike.txt","sha1":"` + legacySum("sha1", "alike") + `","md5":"` + legacySum("md5", "alike") + `"}`
	send(409, writer, "PUT", endpoint, build("5", dependency))
	publish("libs", first)
	send(201, writer, "PUT", endpoint, build("5", dependency))
	send(409, writer, "PUT", endpoint, build("6", strings.Replace(dependency, legacySum("md5", "alike"), legacySum("md5", "other"), 1)))
	publish("libs", store.Artifact{Path: "alike/2/alike.txt", Digest: crypt.Digest([]byte(second)), Size: int64(len(second)), Metadata: alike})
	send(409, writer, "PUT", endpoint, build("6", dependency))
	many := []store.Artifact{}
	for n := range store.MaxNamedArtifacts + 1 {
		many = append(many, store.Artifact{Path: fmt.Sprintf("many/%d/many.txt", n), Digest: first.Digest, Size: first.Size})
	}
	publish("libs", many...)
	if got := send(409, writer, "PUT", endpoint, build("6", `{"id":"many.txt","sha1":"`+sha1+`"}`)); !strings.Contains(got, "dependencies_alike") {
		t.Fatal("too many files of one name", got)
	}
	galleryDecide(t, s, admin, "libs", "lib/1.0/lib.txt", []byte(text), "denied")
	send(403, reader, "GET", "/artifactory/libs/lib/1.0/lib.txt", "")
	ask(403, reader, "libs", "lib/1.0", "lib.txt")
	send(409, writer, "PUT", endpoint, build("4", named(text)))
}
