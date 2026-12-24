//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Maven versions are the files of a release directory. Every snapshot version
// ranks its own builds, and what is not named after its version is left alone.
// A hold placed after a run was approved keeps every file of that version.
func TestRetentionGroupsMavenFilesAndHonorsALateHold(t *testing.T) {
	_, db, _, token, workerToken := schemaFixture(t)
	ctx := context.Background()
	admin, err := db.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := db.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		return CreateRepository(ctx, tx, admin, Repository{Name: "retained", Format: "maven"})
	}); err != nil {
		t.Fatal(err)
	}
	const app, bom, build = "org/example/app/", "org/example/app-bom/", "org/example/app/2.0-SNAPSHOT/app-2.0-20261201.10"
	want := map[string]string{}
	add := func(age int, status string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			want[path] = status
			if err := db.Tx(ctx, admin, true, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata,created_at)VALUES($1,'retained',$2,$3,3,'application/java-archive','{}',clock_timestamp()-$4*interval '1 hour')`, admin.Tenant, path, crypt.Digest([]byte(path)), age)
				return err
			}); err != nil {
				t.Fatal(path, err)
			}
		}
	}
	// A late signature does not make 1.0 newer than 1.1.
	add(9, "eligible", app+"1.0/app-1.0.pom", app+"1.0/app-1.0.jar", app+"1.0/app-1.0-sources.jar")
	add(2, "eligible", app+"1.0/app-1.0.jar.asc")
	add(8, "eligible", app+"1.1/app-1.1.pom", app+"1.1/app-1.1.jar")
	add(7, "newest", app+"1.2/app-1.2.pom", app+"1.2/app-1.2.jar")
	// Another artifact, whose name begins like the first.
	add(9, "newest", bom+"1.0/app-bom-1.0.pom")
	add(6, "eligible", build+"0000-1.pom", build+"0000-1.jar", build+"0000-1-tests.jar")
	add(5, "newest", build+"0500-2.pom", build+"0500-2.jar")
	add(9, "newest", app+"3.0-SNAPSHOT/app-3.0-SNAPSHOT.pom", app+"3.0-SNAPSHOT/app-3.0-SNAPSHOT.jar")
	add(9, "", app+"maven-metadata.xml", app+"2.0-SNAPSHOT/maven-metadata.xml", app+"1.0/notes.txt", app+"1.0/app-1.0.jar.sha1", app+"1.0/app-1.0.jar.SHA-512", app+"1.0/app-1.00.jar", "app/1.0/app-1.0.jar", "settings.xml")

	input := retentionPolicyInput()
	input.KeepLast = 1
	retentionConfigure(t, db, ctx, admin, input)
	plan := retentionPreviewFixture(t, db, ctx, admin)
	digests := map[string]Artifact{}
	for _, item := range plan.Items {
		if want[item.Path] != item.Status || item.Status == "" {
			t.Fatal(item.Path, "is", item.Status, "want", want[item.Path])
		}
		digests[item.Path] = Artifact{Path: item.Path, Digest: item.Digest}
	}
	for path, status := range want {
		if _, listed := digests[path]; listed != (status != "") {
			t.Fatal("listed", path, listed)
		}
	}
	id := retentionAdmit(t, db, ctx, admin, plan, "maven-run")
	if _, err := db.ChangeArtifactState(ctx, admin, "retained", "late-hold", "late-hold", lifecycleInput(digests[app+"1.0/app-1.0.jar"], "hold", 0), 100, nil); err != nil {
		t.Fatal(err)
	}
	retentionDrain(t, db, ctx, worker, id)
	outcomes, _, err := db.RetentionItems(ctx, admin, id, 0, 100)
	if err != nil || len(outcomes) != len(plan.Items) {
		t.Fatal(len(outcomes), err)
	}
	for _, item := range outcomes {
		status := want[item.Path]
		if status == "eligible" {
			status = "retired"
			if item.Path[:len(app)+4] == app+"1.0/" {
				status = "held"
			}
		}
		if item.Outcome != status {
			t.Fatal(item.Path, "ended", item.Outcome, "want", status)
		}
	}
}
