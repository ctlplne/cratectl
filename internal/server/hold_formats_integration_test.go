//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
)

// One matter holds files of seven formats at once: a generic file, a Maven jar,
// an npm package, a Python wheel, a NuGet package, a file of a Go module and a
// container image. Until a second administrator approves their release nobody can
// delete them, a policy that keeps only the newest version leaves their versions
// alone, and everybody can still read them. A case of its own keeps one file
// after the matter let go of it. Indexes, which change with every publication,
// and groups cannot be held.
func TestHoldsProtectFilesOfEveryFormat(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	second := grantActor(t, d.OwnerDSN, identity.Tenant, "second-administrator", "admin")
	keys := 0
	send := func(want int, token, method, path, body string) string {
		t.Helper()
		keys++
		w := mavenHTTP(t, s, token, method, "/api/v1/"+path, body, "Idempotency-Key", fmt.Sprintf("hold-formats-%d", keys))
		if w.Code != want {
			t.Fatal(method, path, body, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	type file struct{ Repository, Path string }
	digests, native := map[file]string{}, map[file]string{}
	add := func(repo, path, read string) {
		t.Helper()
		a, err := s.DB.Artifact(t.Context(), identity, repo, path)
		if err != nil {
			t.Fatal(repo, path, err)
		}
		digests[file{repo, path}], native[file{repo, path}] = a.Digest, read
	}
	for _, format := range []string{"generic", "maven", "npm", "pypi", "nuget", "go", "oci"} {
		send(201, admin, "POST", "repositories", `{"name":"held-`+format+`","format":"`+format+`","mode":"hosted","access":"tenant"}`)
	}
	for _, format := range []string{"generic", "maven", "npm", "pypi"} {
		path, _, w := publishNativeLifecycleFixture(t, s, admin, "held-"+format, format)
		if w.Code >= 300 {
			t.Fatal("publish", format, w.Code, w.Body.String())
		}
		add("held-"+format, path, map[string]string{"generic": "/r/held-generic/" + path, "maven": "/r/held-maven/" + path, "npm": "/npm/held-npm/lifecycle-pkg/-/lifecycle-pkg-1.0.0.tgz", "pypi": "/pypi/held-pypi/files/" + path}[format])
	}
	body, kind := nugetMultipart(t, nugetPackage(t, "Words", "1.0.0", "", "words"), 0)
	if w := nugetHTTP(t, s, admin, "PUT", "/nuget/held-nuget/api/v2/package", body, kind); w.Code != 201 {
		t.Fatal("a NuGet package", w.Code, w.Body.String())
	}
	add("held-nuget", store.NuGetPath("words", "1.0.0"), "/nuget/held-nuget/flat/words/1.0.0/words.1.0.0.nupkg")
	c := gomodule.Coordinate{Module: "go.cratectl.invalid/Owned/words", Version: "v1.0.0"}
	if w := goHTTP(t, s, admin, "PUT", "/go/held-go/"+c.Prefix()+".zip", goPublicationFixtureMod(t, c, "words", []byte("module "+c.Module+"\n\ngo 1.26\n"))); w.Code != 201 {
		t.Fatal("a Go module", w.Code, w.Body.String())
	}
	add("held-go", c.Prefix()+".mod", "/go/held-go/"+c.Prefix()+".mod")
	image := lifecyclePublish(t, s, admin, "held-oci", "a picture")
	add("held-oci", "app/manifests/sha256:"+image, "/v2/held-oci/app/manifests/sha256:"+image)

	files := []file{}
	for f := range digests {
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.Repository, b.Repository) })
	if len(files) != 7 {
		t.Fatal("files", files)
	}
	const matter = "hold-matters/inquiry"
	send(200, admin, "PUT", matter, `{"expected_revision":0,"title":"An inquiry","reason":"to keep the evidence","state":"open"}`)
	operate := func(action string) store.MatterOperation {
		t.Helper()
		targets := make([]store.MatterSelector, len(files))
		for n, f := range files {
			targets[n] = store.MatterSelector{Repository: f.Repository, Path: f.Path}
		}
		raw, _ := json.Marshal(store.MatterPreviewRequest{Action: action, Reason: "to keep the evidence", Targets: targets})
		var out struct{ Operation store.MatterOperation }
		if err := json.Unmarshal([]byte(send(202, admin, "POST", matter+"/operations", send(200, admin, "POST", matter+"/operations/preview", string(raw)))), &out); err != nil {
			t.Fatal(err)
		}
		return out.Operation
	}
	run := func(job string) {
		t.Helper()
		stop := repairWorker(t, s, d)
		defer stop()
		waitRepair(t, s, identity, job, func(j store.Job) bool { return j.State == "succeeded" })
	}
	remove := func(want int, f file) string {
		t.Helper()
		state, err := s.DB.ArtifactState(t.Context(), identity, f.Repository, f.Path)
		if err != nil {
			t.Fatal(err)
		}
		return send(want, admin, "PUT", "repositories/"+f.Repository+"/artifacts/lifecycle", fmt.Sprintf(`{"path":%q,"digest":%q,"action":"delete","expected_revision":%d,"reason":"clean up"}`, f.Path, digests[f], state.Revision))
	}
	read := func(want int, f file) {
		t.Helper()
		if w := mavenHTTP(t, s, admin, "GET", native[f], ""); w.Code != want {
			t.Error("read", f, native[f], w.Code, "want", want, w.Body.String())
		}
	}
	run(operate("hold").Job)
	for _, f := range files {
		if got := remove(409, f); !strings.Contains(got, "artifact_held") {
			t.Error("deleted", f, got)
		}
		read(200, f)
	}
	// A newer version of everything, and a policy that keeps only that.
	for path, content := range map[string]string{"owned/newer.bin": "newer"} {
		mavenPut(t, s, admin, "held-generic", path, content)
	}
	owner := newRepeatedChanges(t, s, d).owner
	if _, err := owner.Exec(t.Context(), `UPDATE cratectl.artifacts SET created_at=created_at-interval '200 days' WHERE tenant='schema-http' AND path<>'owned/newer.bin'`); err != nil {
		t.Fatal(err)
	}
	for repo, path := range map[string]string{"held-generic": "owned/package.bin", "held-go": c.Prefix() + ".zip"} {
		// Nothing is newer than the only version of the Go module, so its policy
		// keeps none.
		send(200, admin, "PUT", "repositories/"+repo+"/retention-policies/old", fmt.Sprintf(`{"expected_revision":0,"min_age_seconds":86400,"keep_last":%d,"protect_tagged":false,"enabled":true,"reason":"old files"}`, map[bool]int{true: 1}[repo == "held-generic"]))
		var plan store.RetentionPlan
		if err := json.Unmarshal([]byte(send(200, admin, "POST", "repositories/"+repo+"/retention-policies/old/runs", `{"expected_revision":1,"reason":"old files","dry_run":true}`)), &plan); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(plan.Items, func(i store.RetentionItem) bool { return i.Path == path && i.Status == "held" }) {
			t.Error("the policy of", repo, plan.Items)
		}
	}

	// A case of one file outlives the matter.
	one := files[slices.IndexFunc(files, func(f file) bool { return f.Repository == "held-npm" })]
	hold := func(action string, revision int) {
		t.Helper()
		send(200, admin, "PUT", "repositories/"+one.Repository+"/artifacts/holds/audit", fmt.Sprintf(`{"path":%q,"digest":%q,"action":%q,"expected_revision":%d,"reason":"an audit"}`, one.Path, digests[one], action, revision))
	}
	hold("hold", 0)
	release := operate("release_hold")
	approve := fmt.Sprintf(`{"expected_revision":%d,"preview_digest":%q,"reason":"the inquiry is over"}`, release.Revision, release.Plan.Digest)
	send(403, admin, "POST", fmt.Sprintf("%s/operations/%d/approve", matter, release.Sequence), approve)
	var approved struct{ Operation store.MatterOperation }
	if err := json.Unmarshal([]byte(send(202, second, "POST", fmt.Sprintf("%s/operations/%d/approve", matter, release.Sequence), approve)), &approved); err != nil {
		t.Fatal(err)
	}
	run(approved.Operation.Job)
	for _, f := range files {
		if f == one {
			remove(409, f)
			read(200, f)
			continue
		}
		remove(200, f)
		read(404, f)
	}
	hold("release_hold", 1)
	remove(200, one)
	read(404, one)

	// What is not one stored file cannot be held.
	mavenPut(t, s, admin, "held-maven", "org/example/owned/maven-metadata.xml", "<metadata><groupId>org.example</groupId><artifactId>owned</artifactId><versioning><versions><version>1.0</version></versions></versioning></metadata>")
	send(201, admin, "POST", "repositories", `{"name":"held-group","format":"generic","mode":"group","access":"tenant","settings":{"members":["held-generic"]}}`)
	for _, f := range []file{{"held-maven", "org/example/owned/maven-metadata.xml"}, {"held-group", "owned/newer.bin"}, {"held-generic", "../outside"}, {"held-generic", "absent.bin"}} {
		raw, _ := json.Marshal(store.MatterPreviewRequest{Action: "hold", Reason: "to keep the evidence", Targets: []store.MatterSelector{{Repository: f.Repository, Path: f.Path}}})
		if w := mavenHTTP(t, s, admin, "POST", "/api/v1/"+matter+"/operations/preview", string(raw)); w.Code/100 != 4 {
			t.Error("a hold of", f, w.Code, w.Body.String())
		}
	}
}
