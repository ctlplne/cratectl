//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Three builds of a tool are released and promoted to a stage, which goes back
// to the first. A policy that keeps only the newest build then retires what no
// release names, and at the stage what it does not serve. It also looks at what
// was released, or gone back to, after its run was approved. A person can still
// delete a released file, is told how many releases need it, and can restore it
// however often retired files are purged. So every release can still be
// distributed, promoted further and gone back to. The same holds for a container
// image, for the three files of a Go module, and for a Maven version of which a
// release names one file.
func TestReleasesKeepTheirFilesFromPoliciesAndPurges(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	sql := func(statement string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	keys := 0
	send := func(want int, method, path, body string) string {
		t.Helper()
		keys++
		w := mavenHTTP(t, s, admin, method, "/api/v1/"+path, body, "Idempotency-Key", fmt.Sprintf("released-files-%d", keys))
		if w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	decode := func(answer string, v any) {
		t.Helper()
		if err := json.Unmarshal([]byte(answer), v); err != nil {
			t.Fatal(err, answer)
		}
	}
	for name, format := range map[string]string{"builds": "generic", "live": "generic", "images": "oci", "live-images": "oci", "modules": "go", "live-modules": "go", "jars": "maven"} {
		send(201, "POST", "repositories", `{"name":"`+name+`","format":"`+format+`","mode":"hosted","access":"tenant"}`)
	}
	send(200, "PUT", "release-stages/live", `{"position":1,"required_approvals":0,"targets":{"builds":"live","images":"live-images","modules":"live-modules"}}`)
	digests := map[string]string{}
	// remember keeps the digest of a file by its place.
	remember := func(repo, path string) {
		t.Helper()
		a, err := s.DB.Artifact(t.Context(), identity, repo, path)
		if err != nil {
			t.Fatal(repo, path, err)
		}
		digests[repo+"/"+path] = a.Digest
	}
	for _, version := range []string{"0.9", "1.0", "1.1", "1.2", "1.3"} {
		mavenPut(t, s, admin, "builds", "tool-"+version+".txt", "tool "+version+"\n")
		remember("builds", "tool-"+version+".txt")
	}
	older, newer := lifecyclePublish(t, s, admin, "images", "older"), ""
	const module = "go.cratectl.invalid/Owned/tool"
	prefix := map[string]string{}
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		c := gomodule.Coordinate{Module: module, Version: version}
		prefix[version] = c.Prefix()
		if w := goHTTP(t, s, admin, "PUT", "/go/modules/"+c.Prefix()+".zip", goPublicationFixtureMod(t, c, "words "+version, []byte("module "+module+"\n\ngo 1.26\n"))); w.Code != 201 {
			t.Fatal("a Go module", w.Code, w.Body.String())
		}
		for _, suffix := range []string{".zip", ".mod", ".info"} {
			remember("modules", c.Prefix()+suffix)
		}
	}
	image := "app/manifests/sha256:" + older
	digests["images/"+image] = older
	release := func(name, version, repo, path string) {
		t.Helper()
		send(201, "POST", "releases", `{"name":"`+name+`","version":"`+version+`","artifacts":[{"repository":"`+repo+`","path":"`+path+`"}]}`)
		send(200, "POST", "releases/"+name+"/"+version+"/promote", `{"stage":"live"}`)
	}
	for _, version := range []string{"1.0", "1.1", "1.2"} {
		release("tool", version, "builds", "tool-"+version+".txt")
	}
	for _, path := range []string{"other/a.txt", "other/b.txt", "late/a.txt", "late/b.txt"} {
		mavenPut(t, s, admin, "builds", path, path+"\n")
	}
	release("other", "1.0", "builds", "other/a.txt")
	release("other", "1.1", "builds", "other/b.txt")
	release("picture", "1.0", "images", image)
	release("module", "1.0.0", "modules", prefix["v1.0.0"]+".zip")
	jar := func(version, suffix string) string {
		return "org/example/words/" + version + "/words-" + version + suffix
	}
	for _, version := range []string{"1.0", "1.1", "1.2"} {
		for _, suffix := range []string{".pom", ".jar", "-sources.jar"} {
			mavenPut(t, s, admin, "jars", jar(version, suffix), "<project><groupId>org.example</groupId><artifactId>words</artifactId><version>"+version+"</version></project>"+strings.Repeat(" ", len(suffix)))
		}
	}
	send(201, "POST", "releases", `{"name":"jar","version":"1.0","artifacts":[{"repository":"jars","path":"`+jar("1.0", ".jar")+`"}]}`)
	newer = lifecyclePublish(t, s, admin, "images", "newer")
	digests["images/app/manifests/sha256:"+newer] = newer
	send(200, "POST", "releases/tool/stages/live/rollback", `{"version":"1.0"}`)

	// Every build, copy and image is old, the later ones less so.
	sql(`UPDATE cratectl.artifacts SET created_at=created_at-interval '200 days' WHERE tenant='schema-http'`)
	statuses, runs := map[string]map[string]string{}, []string{}
	for _, repo := range []string{"builds", "live", "images", "modules", "jars"} {
		send(200, "PUT", "repositories/"+repo+"/retention-policies/newest", `{"expected_revision":0,"min_age_seconds":86400,"keep_last":1,"protect_tagged":false,"enabled":true,"reason":"only the newest"}`)
		var plan store.RetentionPlan
		decode(send(200, "POST", "repositories/"+repo+"/retention-policies/newest/runs", `{"expected_revision":1,"reason":"only the newest","dry_run":true}`), &plan)
		statuses[repo] = map[string]string{}
		for _, item := range plan.Items {
			statuses[repo][item.Path] = item.Status
		}
		raw, _ := json.Marshal(map[string]any{"expected_revision": 1, "reason": "only the newest", "evaluated_at": plan.EvaluatedAt, "preview_digest": plan.Digest})
		var run struct{ Job string }
		decode(send(202, "POST", "repositories/"+repo+"/retention-policies/newest/runs", string(raw)), &run)
		runs = append(runs, run.Job)
	}
	// Two releases need files that the runs were approved to retire.
	send(201, "POST", "releases", `{"name":"late","version":"1.0","artifacts":[{"repository":"builds","path":"late/a.txt"}]}`)
	send(200, "POST", "releases/other/stages/live/rollback", `{"version":"1.0"}`)
	stop := repairWorker(t, s, d)
	for _, job := range runs {
		waitRepair(t, s, identity, job, func(j store.Job) bool { return j.State == "succeeded" })
	}
	stop()
	for repo, want := range map[string]map[string]string{
		"builds": {"tool-0.9.txt": "eligible", "tool-1.0.txt": "referenced", "tool-1.1.txt": "referenced", "tool-1.2.txt": "referenced", "tool-1.3.txt": "newest",
			"other/a.txt": "referenced", "other/b.txt": "newest", "late/a.txt": "eligible", "late/b.txt": "newest"},
		// The stage serves 1.0 again. A policy may retire 1.1, and 1.2 is the newest.
		"live":   {"tool-1.0.txt": "referenced", "tool-1.1.txt": "eligible", "tool-1.2.txt": "newest", "other/a.txt": "eligible", "other/b.txt": "newest"},
		"images": {image: "referenced", "app/manifests/sha256:" + newer: "newest"},
		"modules": {prefix["v1.0.0"] + ".info": "referenced", prefix["v1.0.0"] + ".mod": "referenced", prefix["v1.0.0"] + ".zip": "referenced",
			prefix["v1.1.0"] + ".info": "newest", prefix["v1.1.0"] + ".mod": "newest", prefix["v1.1.0"] + ".zip": "newest"},
		"jars": {jar("1.0", ".pom"): "referenced", jar("1.0", ".jar"): "referenced", jar("1.0", "-sources.jar"): "referenced",
			jar("1.1", ".pom"): "eligible", jar("1.1", ".jar"): "eligible", jar("1.1", "-sources.jar"): "eligible",
			jar("1.2", ".pom"): "newest", jar("1.2", ".jar"): "newest", jar("1.2", "-sources.jar"): "newest"},
	} {
		if !maps.Equal(statuses[repo], want) {
			t.Error("the policy in", repo, "found", statuses[repo], "want", want)
		}
	}
	served := func(repo, path string) int {
		t.Helper()
		return mavenHTTP(t, s, admin, http.MethodGet, "/r/"+repo+"/"+path, "").Code
	}
	for path, want := range map[string]int{"builds/tool-0.9.txt": 404, "builds/tool-1.0.txt": 200, "builds/tool-1.1.txt": 200, "live/tool-1.0.txt": 200, "live/tool-1.1.txt": 404,
		"builds/late/a.txt": 200, "live/other/a.txt": 200} {
		if repo, file, _ := strings.Cut(path, "/"); served(repo, file) != want {
			t.Error("after the policy", path, served(repo, file), "want", want)
		}
	}

	// People delete files that releases need, and are told so.
	lifecycle := func(repo, path, action string, releases int) {
		t.Helper()
		state, err := s.DB.ArtifactState(t.Context(), identity, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		digest := digests[repo+"/"+path]
		if digest == "" {
			digest = state.Digest
		}
		body := func(dry bool) string {
			return fmt.Sprintf(`{"path":%q,"digest":%q,"action":%q,"expected_revision":%d,"reason":"by hand","dry_run":%t}`, path, digest, action, state.Revision, dry)
		}
		var preview struct{ Releases int }
		decode(send(200, "PUT", "repositories/"+repo+"/artifacts/lifecycle", body(true)), &preview)
		if preview.Releases != releases {
			t.Error(action, repo, path, "names", preview.Releases, "releases, want", releases)
		}
		send(200, "PUT", "repositories/"+repo+"/artifacts/lifecycle", body(false))
	}
	digests["live/tool-1.0.txt"], digests["live/tool-1.1.txt"] = digests["builds/tool-1.0.txt"], digests["builds/tool-1.1.txt"]
	lifecycle("builds", "tool-1.0.txt", "delete", 1)
	lifecycle("live", "tool-1.0.txt", "delete", 1)
	lifecycle("images", image, "delete", 1)
	for _, suffix := range []string{".info", ".mod", ".zip"} {
		lifecycle("modules", prefix["v1.0.0"]+suffix, "delete", 1)
	}
	if got := send(200, "GET", "releases/tool/stages/live", ""); !strings.Contains(got, `"at_risk"`) || !strings.Contains(got, "live/tool-1.0.txt") {
		t.Error("the stage does not say that a file of its release is gone", got)
	}

	// Purges take the rest for good.
	sql(`UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant='schema-http'`)
	for repo, want := range map[string]struct {
		purged  []string
		skipped int
	}{"builds": {[]string{"tool-0.9.txt"}, 1}, "live": {nil, 2}, "images": {nil, 1}, "modules": {nil, 3}} {
		var plan store.PurgePlan
		decode(send(200, "POST", "repositories/"+repo+"/purges", `{"retired_seconds":3600,"max_targets":100,"reason":"for good","dry_run":true}`), &plan)
		var paths []string
		for _, item := range plan.Items {
			paths = append(paths, item.Path)
		}
		if !slices.Equal(paths, want.purged) || plan.Skipped["referenced"] != want.skipped {
			t.Error("the purge of", repo, "takes", paths, "and skips", plan.Skipped, "want", want)
		}
		send(200, "POST", "repositories/"+repo+"/purges", `{"retired_seconds":3600,"max_targets":100,"reason":"for good","preview_digest":"`+plan.Digest+`"}`)
	}

	// The releases can be used again once their files are restored.
	send(409, "POST", "releases/tool/stages/live/rollback", `{"version":"1.1"}`)
	lifecycle("live", "tool-1.1.txt", "restore", 0)
	send(200, "POST", "releases/tool/stages/live/rollback", `{"version":"1.1"}`)
	lifecycle("live", "tool-1.0.txt", "restore", 0)
	send(200, "POST", "releases/tool/stages/live/rollback", `{"version":"1.0"}`)
	for _, file := range [][2]string{{"builds", "tool-1.0.txt"}, {"images", image}, {"modules", prefix["v1.0.0"] + ".info"}, {"modules", prefix["v1.0.0"] + ".mod"}, {"modules", prefix["v1.0.0"] + ".zip"}} {
		lifecycle(file[0], file[1], "restore", 0)
	}
	for _, name := range []string{"tool/1.0", "picture/1.0", "module/1.0.0"} {
		send(200, "GET", "releases/"+name+"/bundle-document", "")
	}
}
