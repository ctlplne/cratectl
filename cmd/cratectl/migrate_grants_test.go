// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Named roles translate into grants on mapped repositories only, through
// nested roles; every privilege left out is reported, and none widens.
func TestTranslateRolesNeverGrantsMoreThanTheRole(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/service/rest/v1/security/roles":
			w.Write([]byte(`[
 {"id":"readers","privileges":["nx-repository-view-npm-npm-src-read","nx-repository-view-*-*-browse","nx-repository-view-raw-other-read"],"roles":["browsers"]},
 {"id":"browsers","privileges":["nx-repository-view-pypi-pypi-src-browse"],"roles":[]},
 {"id":"publishers","privileges":["nx-repository-view-npm-npm-src-add","nx-repository-view-npm-npm-src-read","nx-repository-view-npm-npm-src-delete","nx-admin"],"roles":[]},
 {"id":"adders","privileges":["nx-repository-view-pypi-pypi-src-add"],"roles":[]}]`))
		case "/service/rest/v1/security/privileges":
			w.Write([]byte(`[
 {"name":"nx-repository-view-npm-npm-src-read","type":"repository-view","format":"npm","repository":"npm-src","actions":["READ"]},
 {"name":"nx-repository-view-npm-npm-src-add","type":"repository-view","format":"npm","repository":"npm-src","actions":["ADD"]},
 {"name":"nx-repository-view-npm-npm-src-delete","type":"repository-view","format":"npm","repository":"npm-src","actions":["DELETE"]},
 {"name":"nx-repository-view-*-*-browse","type":"repository-view","format":"*","repository":"*","actions":["BROWSE"]},
 {"name":"nx-repository-view-raw-other-read","type":"repository-view","format":"raw","repository":"other","actions":["READ"]},
 {"name":"nx-repository-view-pypi-pypi-src-browse","type":"repository-view","format":"pypi","repository":"pypi-src","actions":["BROWSE"]},
 {"name":"nx-repository-view-pypi-pypi-src-add","type":"repository-view","format":"pypi","repository":"pypi-src","actions":["ADD"]},
 {"name":"nx-admin","type":"application","actions":["ALL"]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()
	n := nexusSource{client: source.Client(), base: source.URL, user: "admin", password: "x", kind: "nexus"}
	pairs := [][2]string{{"npm-src", "npm-libs"}, {"pypi-src", "pypi-libs"}}
	grants, untranslated, err := translateRoles(context.Background(), n, pairs, map[string]string{"readers": "consumer", "publishers": "publisher", "adders": "adder"})
	if err != nil {
		t.Fatal(err)
	}
	want := []migrationGrant{
		{Role: "publishers", Actor: "publisher", Source: "npm-src", Target: "npm-libs", Read: true, Write: true},
		{Role: "readers", Actor: "consumer", Source: "npm-src", Target: "npm-libs", Read: true},
		{Role: "readers", Actor: "consumer", Source: "pypi-src", Target: "pypi-libs", Read: true},
	}
	if !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants %+v", grants)
	}
	joined := strings.Join(untranslated, "\n")
	for _, reported := range []string{"nx-repository-view-*-*-browse covers every repository", "names unmapped repository other", "allows delete", "nx-admin (application)", "adders: write on pypi-src without read is not granted"} {
		if !strings.Contains(joined, reported) {
			t.Errorf("untranslated privileges omit %q:\n%s", reported, joined)
		}
	}
	if _, _, err := translateRoles(context.Background(), n, pairs, map[string]string{"absent": "x"}); err == nil {
		t.Fatal("a missing role was translated")
	}
	if _, _, err := translateRoles(context.Background(), nexusSource{kind: "pulp"}, pairs, map[string]string{"readers": "x"}); err == nil {
		t.Fatal("roles were translated from a source other than Nexus")
	}
}
