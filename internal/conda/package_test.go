// SPDX-License-Identifier: BUSL-1.1
package conda

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestInspectMatchesCoordinateAndKeepsDependencySpecs(t *testing.T) {
	data, err := os.ReadFile("testdata/cratectl-conda-valid.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	const path = "noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2"
	coordinate, ok := ParsePath(path)
	if !ok || coordinate.Path() != path {
		t.Fatalf("coordinate did not round trip: %+v", coordinate)
	}
	metadata, err := Inspect(context.Background(), bytes.NewReader(data), int64(len(data)), coordinate)
	if err != nil || metadata.BuildNumber == nil || *metadata.BuildNumber != 1 ||
		!slices.Equal(metadata.Depends, []string{"cratectl-conda-dependency >=1.0"}) ||
		!slices.Equal(metadata.Constrains, []string{"cratectl-conda-extra >=2.0"}) {
		t.Fatalf("archive index did not preserve its metadata: %+v, %v", metadata, err)
	}
}

func TestInspectRejectsDuplicateIndexMismatchAndTruncation(t *testing.T) {
	valid, err := os.ReadFile("testdata/cratectl-conda-valid.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := os.ReadFile("testdata/cratectl-conda-duplicate.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name   string
		path   string
		binary []byte
	}{
		{"duplicate index", "noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2", duplicate},
		{"different subdir", "linux-64/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2", valid},
		{"truncated checksum", "noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2", valid[:len(valid)-6]},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			coordinate, ok := ParsePath(candidate.path)
			if !ok {
				t.Fatal("invalid fixture coordinate")
			}
			if _, err := Inspect(context.Background(), bytes.NewReader(candidate.binary), int64(len(candidate.binary)), coordinate); !errors.Is(err, ErrPackage) {
				t.Fatalf("invalid archive: %v", err)
			}
		})
	}
}

func TestDependencySpecsStayWithinConfiguredChannels(t *testing.T) {
	for _, spec := range []string{"__glibc >=2.17,<3.0.a0", "cratectl-dep 1.2.* h_0", "cratectl-dep"} {
		if !validDependency(spec) {
			t.Errorf("unexpectedly rejected %q", spec)
		}
	}
	for _, spec := range []string{"other::cratectl-dep", "cratectl-dep[url=https://example.invalid/pkg]", "cratectl-dep\n1.0", "cratectl-dep 1.0 ../h_0"} {
		if validDependency(spec) {
			t.Errorf("unexpectedly accepted %q", spec)
		}
	}
}

func TestInspectModernCondaArchiveKeepsBoundedZIPAndTarIdentity(t *testing.T) {
	raw, err := os.ReadFile("testdata/cratectl-conda-modern-app.conda")
	if err != nil {
		t.Fatal(err)
	}
	const archivePath = "linux-64/cratectl-conda-app-1.4.0-fixture_3.conda"
	coordinate, valid := ParsePath(archivePath)
	if !valid || !coordinate.Modern || coordinate.Path() != archivePath || coordinate.MediaType() != ModernMedia {
		t.Fatalf("modern package identity did not round trip: %+v", coordinate)
	}
	metadata, err := Inspect(context.Background(), bytes.NewReader(raw), int64(len(raw)), coordinate)
	if err != nil || metadata.BuildNumber == nil || *metadata.BuildNumber != 3 ||
		!slices.Equal(metadata.Depends, []string{"cratectl-conda-data >=1.0,<2"}) {
		t.Fatalf("modern package metadata: %+v, %v", metadata, err)
	}
	wrongPlatform := coordinate
	wrongPlatform.Subdir = "osx-arm64"
	wrongBuild := coordinate
	wrongBuild.Build = "fixture_4"
	legacy := coordinate
	legacy.Modern = false
	for _, candidate := range []struct {
		data       []byte
		coordinate Coordinate
	}{{raw, wrongPlatform}, {raw, wrongBuild}, {raw, legacy}, {raw[:len(raw)-8], coordinate}} {
		if _, err := Inspect(context.Background(), bytes.NewReader(candidate.data), int64(len(candidate.data)), candidate.coordinate); !errors.Is(err, ErrPackage) {
			t.Fatal("unexpected modern archive admission", candidate.coordinate, err)
		}
	}
}

func TestInspectModernCondaRejectsInvalidInnerZstandardChecksum(t *testing.T) {
	original, err := os.ReadFile("testdata/cratectl-conda-modern-app.conda")
	if err != nil {
		t.Fatal(err)
	}
	coordinate, valid := ParsePath("linux-64/cratectl-conda-app-1.4.0-fixture_3.conda")
	if !valid {
		t.Fatal("invalid fixture coordinate")
	}
	for _, component := range []string{"info-", "pkg-"} {
		t.Run(component, func(t *testing.T) {
			archive, err := zip.NewReader(bytes.NewReader(original), int64(len(original)))
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			writer := zip.NewWriter(&output)
			for _, file := range archive.File {
				reader, err := file.Open()
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(reader)
				reader.Close()
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(file.Name, component) {
					body[len(body)-1] ^= 1
				}
				member, err := writer.CreateHeader(&zip.FileHeader{Name: file.Name, Method: zip.Store})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := member.Write(body); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			invalid := output.Bytes()
			if _, err := Inspect(context.Background(), bytes.NewReader(invalid), int64(len(invalid)), coordinate); !errors.Is(err, ErrPackage) {
				t.Fatalf("accepted an archive with an invalid %s checksum: %v", component, err)
			}
		})
	}
}
