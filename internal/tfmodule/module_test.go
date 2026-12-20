// SPDX-License-Identifier: BUSL-1.1
package tfmodule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"slices"
	"testing"
)

type member struct {
	name string
	kind byte
	body string
}

func archive(t *testing.T, members ...member) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, m := range members {
		kind := m.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: m.name, Typeflag: kind, Mode: 0o644, Size: int64(len(m.body))}
		switch kind {
		case tar.TypeSymlink:
			header.Size, header.Linkname = 0, "/etc/passwd"
		case tar.TypeXGlobalHeader:
			// GitHub's archives start with the commit ID in a global header.
			header = &tar.Header{Typeflag: kind, PAXRecords: map[string]string{"comment": m.body}}
		}
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeXGlobalHeader {
			continue
		}
		if _, err := w.Write([]byte(m.body)); err != nil && kind == tar.TypeReg {
			t.Fatal(err)
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

func TestInspectFindsRootConfigurationAndRefusesUnsafeArchives(t *testing.T) {
	good := archive(t, member{name: "./", kind: tar.TypeDir}, member{name: "main.tf", body: "output \"x\" { value = 1 }"},
		member{name: "variables.tf.json", body: "{}"}, member{name: "modules", kind: tar.TypeDir}, member{name: "modules/inner/main.tf", body: "#"})
	root, err := Inspect(context.Background(), bytes.NewReader(good), int64(len(good)))
	if err != nil || !slices.Equal(root, []string{"main.tf", "variables.tf.json"}) {
		t.Fatal(root, err)
	}
	for name, bad := range map[string][]byte{
		"no root configuration": archive(t, member{name: "modules/inner/main.tf", body: "#"}),
		"link":                  archive(t, member{name: "main.tf", body: "#"}, member{name: "secret", kind: tar.TypeSymlink}),
		"escape":                archive(t, member{name: "main.tf", body: "#"}, member{name: "../outside.tf", body: "#"}),
		"case collision":        archive(t, member{name: "main.tf", body: "#"}, member{name: "Main.tf", body: "#"}),
		"not gzip":              []byte("plain text that is long enough to pass the size floor"),
		"truncated":             good[:len(good)/2],
	} {
		if _, err := Inspect(context.Background(), bytes.NewReader(bad), int64(len(bad))); !errors.Is(err, ErrModule) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAddressesAndVersions(t *testing.T) {
	a, ok := ParseAddress("Example", "Greeter", "null")
	if !ok || a.Key() != "example/greeter/null" || ArchivePath(a, "1.1.0") != "modules/example/greeter/null/1.1.0.tar.gz" {
		t.Fatal(a, ok)
	}
	if back, version, ok := ParseArchivePath("modules/example/greeter/null/1.1.0.tar.gz"); !ok || back.Key() != a.Key() || version != "1.1.0" {
		t.Fatal("archive path", back, version)
	}
	for _, bad := range []string{"modules/Example/greeter/null/1.1.0.tar.gz", "modules/example/greeter/null/v1.1.0.tar.gz", "modules/example/greeter/1.1.0.tar.gz"} {
		if _, _, ok := ParseArchivePath(bad); ok {
			t.Error("accepted", bad)
		}
	}
	if _, ok := ParseAddress("a__b", "x", "aws"); !ok {
		t.Fatal("underscore namespace refused")
	}
	if _, ok := ParseAddress("-a", "x", "aws"); ok || ValidVersion("v1.0.0") || ValidVersion("1.0") || !ValidVersion("1.0.0-beta.1") {
		t.Fatal("address/version rules")
	}
}

func TestGitSourceArchivesTagsAndCommitsUnderApprovedHosts(t *testing.T) {
	hosts := []string{"https://github.com/", "https://git.example.test/infra/"}
	commit := "e226cc15a7b8f62fd0e108792fea66fa85bcb4b9"
	for _, c := range []struct{ location, archive, dir string }{
		// What registry.terraform.io and registry.opentofu.org answer.
		{"git::https://github.com/terraform-aws-modules/terraform-aws-vpc?ref=" + commit,
			"https://github.com/terraform-aws-modules/terraform-aws-vpc/archive/" + commit + ".tar.gz", ""},
		{"git::https://github.com/acme/network.git?ref=v1.2.0", "https://github.com/acme/network/archive/refs/tags/v1.2.0.tar.gz", ""},
		{"git::https://GitHub.com/acme/network.git//modules/subnet?ref=" + commit,
			"https://github.com/acme/network/archive/" + commit + ".tar.gz", "modules/subnet"},
		{"git::https://git.example.test/infra/vpc//aws?ref=1.0.0", "https://git.example.test/infra/vpc/archive/refs/tags/1.0.0.tar.gz", "aws"},
		// Another host or owner, ssh, http, no ref or other parameters,
		// credentials, unsafe refs and directories, plain archives and
		// other getters are not git sources.
		{"git::https://gitlab.com/acme/network.git?ref=v1.2.0", "", ""},
		{"git::https://git.example.test/web/vpc?ref=1.0.0", "", ""},
		{"git::ssh://git@github.com/acme/network.git?ref=v1.2.0", "", ""},
		{"git::git@github.com:acme/network.git?ref=v1.2.0", "", ""},
		{"git::http://github.com/acme/network.git?ref=v1.2.0", "", ""},
		{"git::https://github.com/acme/network.git", "", ""},
		{"git::https://github.com/acme/network.git?ref=v1.2.0&depth=1", "", ""},
		{"git::https://github.com/acme/network.git?ref=v1&ref=v2", "", ""},
		{"git::https://user:secret@github.com/acme/network.git?ref=v1.2.0", "", ""},
		{"git::https://github.com/acme/network.git?ref=release/1.0", "", ""},
		{"git::https://github.com/acme/network.git?ref=1..2", "", ""},
		{"git::https://github.com/acme/network.git//../outside?ref=v1.2.0", "", ""},
		{"git::https://github.com/acme/network.git//modules/.hidden?ref=v1.2.0", "", ""},
		{"git::https://github.com/acme/network/extra?ref=v1.2.0", "", ""},
		{"git::https://github.com/acme/network.git?ref=v1.2.0#frag", "", ""},
		{"https://github.com/acme/network/archive/v1.2.0.tar.gz", "", ""},
		{"hg::https://github.com/acme/network?ref=v1.2.0", "", ""},
	} {
		archive, dir, ok := GitSource(hosts, c.location)
		if archive != c.archive || dir != c.dir || ok != (c.archive != "") {
			t.Fatal("GitSource", c.location, archive, dir, ok)
		}
	}
}

func TestInspectGitArchiveFindsTheModuleUnderTheTopDirectory(t *testing.T) {
	top := "terraform-aws-vpc-e226cc15a7b8f62fd0e108792fea66fa85bcb4b9"
	github := archive(t, member{name: "pax_global_header", kind: tar.TypeXGlobalHeader, body: "e226cc15a7b8f62fd0e108792fea66fa85bcb4b9"},
		member{name: top + "/", kind: tar.TypeDir}, member{name: top + "/main.tf", body: "#"}, member{name: top + "/outputs.tf", body: "#"},
		member{name: top + "/modules/", kind: tar.TypeDir}, member{name: top + "/modules/endpoints/", kind: tar.TypeDir},
		member{name: top + "/modules/endpoints/main.tf", body: "#"}, member{name: top + "/README.md", body: "# vpc"})
	ctx := context.Background()
	root, dir, err := InspectGitArchive(ctx, bytes.NewReader(github), int64(len(github)), "")
	if err != nil || dir != top || !slices.Equal(root, []string{"main.tf", "outputs.tf"}) {
		t.Fatal("repository root", root, dir, err)
	}
	root, dir, err = InspectGitArchive(ctx, bytes.NewReader(github), int64(len(github)), "modules/endpoints")
	if err != nil || dir != top+"/modules/endpoints" || !slices.Equal(root, []string{"main.tf"}) {
		t.Fatal("module directory", root, dir, err)
	}
	if _, err := Inspect(ctx, bytes.NewReader(github), int64(len(github))); !errors.Is(err, ErrModule) {
		t.Fatal("an uploaded module archive with a global header", err)
	}
	for name, c := range map[string]struct {
		archive []byte
		dir     string
	}{
		"missing directory":   {github, "modules/absent"},
		"unsafe directory":    {github, "../" + top},
		"two top directories": {archive(t, member{name: top + "/main.tf", body: "#"}, member{name: "other/main.tf", body: "#"}), ""},
		"loose root file":     {archive(t, member{name: "main.tf", body: "#"}, member{name: top + "/main.tf", body: "#"}), ""},
		"link":                {archive(t, member{name: top + "/main.tf", body: "#"}, member{name: top + "/secret", kind: tar.TypeSymlink}), ""},
		"escape":              {archive(t, member{name: top + "/main.tf", body: "#"}, member{name: top + "/../x.tf", body: "#"}), ""},
	} {
		if _, _, err := InspectGitArchive(ctx, bytes.NewReader(c.archive), int64(len(c.archive)), c.dir); !errors.Is(err, ErrModule) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
