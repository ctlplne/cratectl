//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A group that protects hosted names asks no proxy for a name that a hosted
// member has published, even if its versions were retired, denied or purged.
// Other names, those that only begin alike and a Maven group of artifacts
// still reach the proxy, and a caller who may not read the hosted member gets
// no answer instead of the proxy's.
func TestGroupsProtectHostedNames(t *testing.T) {
	database, db, _, token, _ := schemaFixture(t)
	ctx := context.Background()
	admin, err := db.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	outsiderToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := Provision(ctx, database.OwnerDSN, admin.Tenant, "outsider", "reader", outsiderToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	outsider, err := db.Authenticate(ctx, outsiderToken)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string][][2]string{
		"npm":   {{"greeter/-/greeter-1.0.0.tgz", `{"name":"greeter"}`}, {"@own/tool/-/@own/tool-1.0.0.tgz", `{"name":"@own/tool"}`}},
		"pypi":  {{"greeter-1.0.0-py3-none-any.whl", `{"name":"greeter"}`}},
		"maven": {{"org/example/greeter/1.0/greeter-1.0.jar", `{}`}, {"org/example/greeter/2.0-SNAPSHOT/greeter-2.0-20261201.100000-1.pom", `{}`}},
		"go":    {{"example.test/greeter/@v/v1.0.0.zip", `{}`}},
		"oci":   {{"team/greeter/manifests/sha256:" + crypt.Digest([]byte("image")), `{}`}, {"team/upload/blobs/sha256:" + crypt.Digest([]byte("layer")), `{}`}},
	}
	names := map[string]map[string]bool{ // name: whether a hosted member holds it
		"npm":   {"greeter": true, "@own/tool": true, "greeter-extra": false, "tool": false, "@own": false},
		"pypi":  {"greeter": true, "greet": false},
		"maven": {"org/example/greeter": true, "org/example/greeter/2.0-SNAPSHOT": true, "org/example/greeter/3.0-SNAPSHOT": true, "org/example": false, "org/example/greet": false, "org/example/greeter-bom": false},
		"go":    {"example.test/greeter": true, "example.test/greeter/v2": false, "example.test": false},
		"oci":   {"team/greeter": true, "team": false, "team/greeter/extra": false, "team/upload": false},
	}
	paths := map[string]map[string]bool{
		"npm":   {"greeter/-/greeter-99.0.0.tgz": true, "other/-/other-1.0.0.tgz": false},
		"maven": {"org/example/greeter/99.0/greeter-99.0.jar": true, "org/example/greeter/99.0/greeter-99.0.jar.sha1": true, "org/example/greeter/maven-metadata.xml": true, "org/example/greeter/3.0-SNAPSHOT/maven-metadata.xml.md5": true, "org/example/maven-metadata.xml": false, "org/example/other/1.0/other-1.0.pom": false},
		"go":    {"example.test/greeter/@v/v99.0.0.zip": true, "example.test/greeter/@latest": true, "example.test/other/@v/v1.0.0.mod": false},
	}
	for format, artifacts := range stored {
		t.Run(format, func(t *testing.T) {
			own, public := format+"-own", format+"-public"
			members := []string{public, own}
			if err := db.Tx(ctx, admin, true, func(tx pgx.Tx) error {
				if err := CreateRepository(ctx, tx, admin, Repository{Name: own, Format: format, Access: "restricted"}); err != nil {
					return err
				}
				settings := RepositorySettings{Upstream: &upstream.Config{URL: "https://packages.example.test/", Networks: []string{"0.0.0.0/0"}}}
				if format == "go" {
					// Go proxies are not open to configuration yet.
					if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repositories(tenant,name,format,mode,require_review,access,settings) VALUES($1,$2,'go','proxy',false,'tenant','{"upstream":{"url":"https://packages.example.test/","networks":["0.0.0.0/0"]}}')`, admin.Tenant, public); err != nil {
						return err
					}
				} else if err := CreateRepository(ctx, tx, admin, Repository{Name: public, Format: format, Mode: "proxy", Access: "tenant", Settings: settings}); err != nil {
					return err
				}
				for name, protect := range map[string]bool{"plain": false, "safe": true} {
					if err := CreateRepository(ctx, tx, admin, Repository{Name: format + "-" + name, Format: format, Mode: "group", Access: "tenant", Settings: RepositorySettings{Members: members, ProtectHostedNames: protect}}); err != nil {
						return err
					}
				}
				for _, a := range artifacts {
					if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata)VALUES($1,$2,$3,$4,3,'application/octet-stream',$5)`, admin.Tenant, own, a[0], crypt.Digest([]byte(a[0])), a[1]); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			check := func(stage string) {
				t.Helper()
				for name, held := range names[format] {
					for group, protects := range map[string]bool{"plain": false, "safe": true} {
						sources, err := db.NativeRepositories(ctx, admin, format+"-"+group, name, format)
						if err != nil {
							t.Fatal(stage, group, name, err)
						}
						asked := []string{}
						for _, source := range sources {
							asked = append(asked, source.Name)
						}
						want := members
						if protects && held {
							want = []string{own}
						}
						if !slices.Equal(asked, want) {
							t.Fatal(stage, group, name, "asks", asked, "want", want)
						}
					}
				}
				for path, held := range paths[format] {
					asked, err := db.GroupPathMembers(ctx, admin, format+"-safe", path)
					if want := map[bool][]string{true: {own}, false: members}[held]; err != nil || !slices.Equal(asked, want) {
						t.Fatal(stage, path, "asks", asked, "want", want, err)
					}
				}
			}
			check("published")
			if err := db.Tx(ctx, admin, true, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `UPDATE cratectl.artifacts SET decision='denied' WHERE repository=$1`, own); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_lifecycle(tenant,repository,path,digest,deleted,revision,hold_reason,reason,actor,change_sequence,purged_at) SELECT tenant,repository,path,digest,true,1,'','Retired','operator',1,clock_timestamp() FROM cratectl.artifacts WHERE repository=$1`, own)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			check("denied, retired and purged")
			for name := range names[format] {
				if _, err := db.NativeRepositories(ctx, outsider, format+"-safe", name, format); !errors.Is(err, ErrDenied) {
					t.Fatal("a caller without the hosted member was answered about", name, err)
				}
			}
			for path := range paths[format] {
				if _, err := db.GroupPathMembers(ctx, outsider, format+"-safe", path); !errors.Is(err, ErrDenied) {
					t.Fatal("a caller without the hosted member was answered about", path, err)
				}
			}
		})
	}
	for _, r := range []Repository{{Name: "x", Format: "npm", Mode: "hosted"}, {Name: "x", Format: "cargo", Mode: "group", Settings: RepositorySettings{Members: []string{"y"}}}, {Name: "x", Format: "generic", Mode: "group", Settings: RepositorySettings{Members: []string{"y"}}}} {
		if err := ValidateRepository(&r); err != nil {
			t.Fatal("the same repository without the protection", r.Format, r.Mode, err)
		}
		r.Settings.ProtectHostedNames = true
		if ValidateRepository(&r) == nil {
			t.Fatal("protection accepted", r.Format, r.Mode)
		}
	}
}
