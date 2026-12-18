// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"testing"
)

type member struct {
	name string
	body string
	kind byte
}

func archive(t *testing.T, members ...member) []byte {
	t.Helper()
	var buffer bytes.Buffer
	zip := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(zip)
	for _, m := range members {
		kind := m.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: m.name, Mode: 0o644, Typeflag: kind, Size: int64(len(m.body))}
		if kind == tar.TypeSymlink {
			header.Size, header.Linkname = 0, "../../etc/passwd"
		}
		if kind == tar.TypeDir {
			header.Size = 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeReg {
			if _, err := writer.Write([]byte(m.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zip.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

const manifest = `# A chart like helm create writes
apiVersion: v2
name: web-app
description: A Helm chart for Kubernetes
type: application
version: 1.2.0-rc.1
appVersion: "1.16.0"
keywords: [web, demo]
home: https://example.test/web
maintainers:
  - name: Platform team
    email: platform@example.test
dependencies:
  - name: cache
    version: ">=0.1.0 <1.0.0"
    repository: "@local"
    condition: cache.enabled
annotations:
  example.test/owner: platform
`

func inspect(t *testing.T, data []byte, c Coordinate) (Chart, error) {
	t.Helper()
	return Inspect(context.Background(), bytes.NewReader(data), int64(len(data)), c)
}

func TestInspectReadsBoundedChartMetadata(t *testing.T) {
	coordinate, ok := ParsePath("charts/web-app-1.2.0-rc.1.tgz")
	if !ok || coordinate != (Coordinate{"web-app", "1.2.0-rc.1"}) || coordinate.Path() != "charts/web-app-1.2.0-rc.1.tgz" {
		t.Fatalf("path %#v %v", coordinate, ok)
	}
	data := archive(t, member{name: "web-app/Chart.yaml", body: manifest}, member{name: "web-app/values.yaml", body: "replicas: 1\n"},
		member{name: "web-app/templates/deployment.yaml", body: "{{ .Values.replicas }}"},
		member{name: "web-app/charts/cache-0.1.0.tgz", body: "nested archive bytes are not opened"})
	chart, err := inspect(t, data, coordinate)
	if err != nil {
		t.Fatal(err)
	}
	if chart.AppVersion != "1.16.0" || chart.Type != "application" || len(chart.Dependencies) != 1 || chart.Dependencies[0].Repository != "@local" ||
		chart.Maintainers[0].Email != "platform@example.test" || chart.Annotations["example.test/owner"] != "platform" || len(chart.Keywords) != 2 {
		t.Fatalf("%#v", chart)
	}
}

func TestInspectRefusesUnsafeOrMismatchedArchives(t *testing.T) {
	coordinate := Coordinate{"web-app", "1.2.0-rc.1"}
	chart := member{name: "web-app/Chart.yaml", body: manifest}
	cases := map[string][]byte{
		"missing manifest":  archive(t, member{name: "web-app/values.yaml", body: "a: 1\n"}),
		"second root":       archive(t, chart, member{name: "other/Chart.yaml", body: manifest}),
		"symlink":           archive(t, chart, member{name: "web-app/templates/link", kind: tar.TypeSymlink}),
		"escape":            archive(t, chart, member{name: "web-app/../evil", body: "x"}),
		"duplicate":         archive(t, chart, chart),
		"file parent":       archive(t, chart, member{name: "web-app/values.yaml", body: "a"}, member{name: "web-app/values.yaml/x", body: "a"}),
		"version mismatch":  archive(t, member{name: "web-app/Chart.yaml", body: strings.Replace(manifest, "1.2.0-rc.1", "1.2.0", 1)}),
		"name mismatch":     archive(t, member{name: "web-app/Chart.yaml", body: strings.Replace(manifest, "name: web-app", "name: other", 1)}),
		"alias node":        archive(t, member{name: "web-app/Chart.yaml", body: manifest + "sources: &s [https://example.test]\nx: *s\n"}),
		"two documents":     archive(t, member{name: "web-app/Chart.yaml", body: manifest + "---\nname: other\n"}),
		"credential url":    archive(t, member{name: "web-app/Chart.yaml", body: strings.Replace(manifest, "https://example.test/web", "https://user:pass@example.test/web", 1)}),
		"unknown api":       archive(t, member{name: "web-app/Chart.yaml", body: strings.Replace(manifest, "apiVersion: v2", "apiVersion: v3", 1)}),
		"wrong field shape": archive(t, member{name: "web-app/Chart.yaml", body: strings.Replace(manifest, "keywords: [web, demo]", "keywords: {a: b}", 1)}),
	}
	for name, data := range cases {
		if _, err := inspect(t, data, coordinate); !errors.Is(err, ErrChart) {
			t.Errorf("%s: %v", name, err)
		}
	}
	trailing := append(archive(t, chart), 'x')
	if _, err := inspect(t, trailing, coordinate); !errors.Is(err, ErrChart) {
		t.Fatalf("trailing data: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := archive(t, chart)
	if _, err := Inspect(ctx, bytes.NewReader(data), int64(len(data)), coordinate); err == nil {
		t.Fatal("canceled inspection accepted")
	}
}

func TestParsePathRequiresCanonicalCoordinate(t *testing.T) {
	for _, value := range []string{"charts/web-app.tgz", "charts/Web-1.0.0.tgz", "charts/web-1.0.tgz", "charts/web-v1.0.tgz", "charts/web-v1.tgz",
		"charts/web-V1.0.0.tgz", "charts/web-vv1.0.0.tgz", "charts/web-v01.0.0.tgz",
		"web-1.0.0.tgz", "charts/a/b-1.0.0.tgz", "charts/web-1.0.0.tar.gz", "charts/-1.0.0.tgz", "charts/web..x-1.0.0.tgz"} {
		if c, ok := ParsePath(value); ok {
			t.Errorf("%s accepted as %#v", value, c)
		}
	}
	if c, ok := ParsePath("charts/my.chart-2.0.0+build.5.tgz"); !ok || c.Name != "my.chart" || c.Version != "2.0.0+build.5" {
		t.Fatalf("%#v %v", c, ok)
	}
	// Stock Helm accepts a leading v, as cert-manager's charts carry.
	for value, want := range map[string]Coordinate{
		"charts/cert-manager-v1.19.6.tgz": {Name: "cert-manager", Version: "v1.19.6"},
		"charts/web-v2.0.0-rc.1.tgz":      {Name: "web", Version: "v2.0.0-rc.1"},
		"charts/web-v-1.0.0.tgz":          {Name: "web-v", Version: "1.0.0"},
	} {
		if c, ok := ParsePath(value); !ok || c != want {
			t.Errorf("%s: %#v %v", value, c, ok)
		}
	}
}

func TestPinnedPathBindsDigestAndCoordinate(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	c := Coordinate{"web-app", "1.2.0-rc.1"}
	got, pinned, ok := ParsePinnedPath(c.PinnedPath(digest))
	if !ok || got != c || pinned != digest || c.PinnedPath(digest) != "sha256/"+digest+"/web-app-1.2.0-rc.1.tgz" {
		t.Fatalf("%#v %s %v", got, pinned, ok)
	}
	for _, value := range []string{"sha256/" + digest[:63] + "/web-1.0.0.tgz", "sha256/" + strings.ToUpper(digest) + "/web-1.0.0.tgz",
		"sha256/" + digest + "/web.tgz", "sha256/" + digest + "/a/web-1.0.0.tgz", "charts/web-1.0.0.tgz", "sha256/" + digest} {
		if _, _, ok := ParsePinnedPath(value); ok {
			t.Errorf("%s accepted", value)
		}
	}
}

func TestChartCoordinateReadsTheDeclaredRootChart(t *testing.T) {
	read := func(data []byte) (Coordinate, error) {
		return ChartCoordinate(context.Background(), bytes.NewReader(data), int64(len(data)))
	}
	data := archive(t, member{name: "web-app/values.yaml", body: "replicas: 1\n"}, member{name: "web-app/Chart.yaml", body: manifest})
	if c, err := read(data); err != nil || c != (Coordinate{"web-app", "1.2.0-rc.1"}) {
		t.Fatal(c, err)
	}
	if c, err := read(archive(t, member{name: "cert-manager/Chart.yaml", body: "apiVersion: v2\nname: cert-manager\nversion: v1.19.6\n"})); err != nil ||
		c != (Coordinate{"cert-manager", "v1.19.6"}) {
		t.Fatal("leading v", c, err)
	}
	for name, bad := range map[string][]byte{
		"other root name":   archive(t, member{name: "web/Chart.yaml", body: manifest}),
		"second root":       archive(t, member{name: "web-app/values.yaml", body: "a: 1\n"}, member{name: "other/x", body: "x"}, member{name: "web-app/Chart.yaml", body: manifest}),
		"no Chart.yaml":     archive(t, member{name: "web-app/values.yaml", body: "a: 1\n"}),
		"nested Chart.yaml": archive(t, member{name: "web-app/sub/Chart.yaml", body: manifest}),
		"loose version":     archive(t, member{name: "web/Chart.yaml", body: "apiVersion: v2\nname: web\nversion: \"1.2\"\n"}),
		"linked manifest":   archive(t, member{name: "web-app/Chart.yaml", kind: tar.TypeSymlink}),
		"not gzip":          []byte(strings.Repeat("x", 64)),
	} {
		if c, err := read(bad); err == nil {
			t.Error(name, "accepted as", c)
		}
	}
}
