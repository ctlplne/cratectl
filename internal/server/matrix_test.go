// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"maps"
	"testing"
)

func TestSplitMatrixParameters(t *testing.T) {
	for escaped, want := range map[string]struct {
		path       string
		properties map[string]string
	}{
		"/r/libs/app/1.0/app.jar;build.name=app;build.number=7": {"/r/libs/app/1.0/app.jar", map[string]string{"build.name": "app", "build.number": "7"}},
		"/r/libs;team=core/app/1.0/app.jar":                     {"/r/libs/app/1.0/app.jar", map[string]string{"team": "core"}},
		"/r/libs/app/1.0/app.jar;note=a%3Bb%20c":                {"/r/libs/app/1.0/app.jar", map[string]string{"note": "a;b c"}},
		"/r/libs/app/1.0/app.jar;flag":                          {"/r/libs/app/1.0/app.jar", map[string]string{"flag": ""}},
		"/r/libs/app/1.0/a%20b.jar":                             {"/r/libs/app/1.0/a b.jar", map[string]string{}},
	} {
		path, properties, ok := splitMatrixParameters(escaped)
		if !ok || path != want.path || !maps.Equal(properties, want.properties) {
			t.Fatal(escaped, path, properties, ok)
		}
	}
	for _, bad := range []string{
		"/r/libs/app.jar;Bad Key=x",
		"/r/libs/app.jar;k=1;k=2",
		"/r/libs/app.jar;k=%zz",
		"/r/libs/app.jar;k=a%0Ab",
		"/r/libs/app.jar;=value",
	} {
		if _, _, ok := splitMatrixParameters(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
}
