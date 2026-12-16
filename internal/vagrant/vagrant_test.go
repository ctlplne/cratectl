// SPDX-License-Identifier: BUSL-1.1
package vagrant

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"testing"
)

func box(t *testing.T, provider string, gz, asZip bool) []byte {
	t.Helper()
	meta := []byte(`{"provider":"` + provider + `"}`)
	var out bytes.Buffer
	if asZip {
		z := zip.NewWriter(&out)
		w, _ := z.Create("metadata.json")
		w.Write(meta)
		w2, _ := z.Create("box-disk1.vmdk")
		w2.Write(bytes.Repeat([]byte{1}, 64))
		z.Close()
		return out.Bytes()
	}
	var tw *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&out)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&out)
	}
	tw.WriteHeader(&tar.Header{Name: "./Vagrantfile", Mode: 0o644, Size: 2})
	tw.Write([]byte("#\n"))
	tw.WriteHeader(&tar.Header{Name: "./metadata.json", Mode: 0o644, Size: int64(len(meta))})
	tw.Write(meta)
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return out.Bytes()
}

func TestInspect(t *testing.T) {
	for _, form := range []struct{ gz, zip bool }{{false, false}, {true, false}, {false, true}} {
		raw := box(t, "virtualbox", form.gz, form.zip)
		if err := Inspect(bytes.NewReader(raw), int64(len(raw)), "virtualbox"); err != nil {
			t.Fatal(form, err)
		}
		if err := Inspect(bytes.NewReader(raw), int64(len(raw)), "libvirt"); err == nil {
			t.Fatal("a box named another provider")
		}
	}
	junk := bytes.Repeat([]byte{7}, 100)
	if err := Inspect(bytes.NewReader(junk), int64(len(junk)), "virtualbox"); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestCatalog(t *testing.T) {
	files := []File{{Coordinate{"acme", "base", "1.10.0", "virtualbox"}, "aa"}, {Coordinate{"acme", "base", "1.2.0", "virtualbox"}, "bb"},
		{Coordinate{"acme", "base", "1.2.0", "virtualbox"}, "shadowed"}, {Coordinate{"acme", "base", "1.2.0", "libvirt"}, "cc"}, {Coordinate{"acme", "other", "1.0", "virtualbox"}, "dd"}}
	c := BuildCatalog("acme", "base", "https://r/vagrant/x/", files)
	if c.Name != "acme/base" || len(c.Versions) != 2 || c.Versions[0].Version != "1.2.0" || c.Versions[1].Version != "1.10.0" {
		t.Fatal(c)
	}
	if p := c.Versions[0].Providers; len(p) != 2 || p[0].Name != "libvirt" || p[1].Checksum != "bb" || p[1].URL != "https://r/vagrant/x/acme/base/1.2.0/virtualbox.box" {
		t.Fatal(p)
	}
	if _, ok := ParsePath("acme/base/1.0/virtualbox.box"); !ok {
		t.Fatal("path")
	}
	for _, bad := range []string{"acme/base/v1/virtualbox.box", "acme/base/1.0/../x.box", "acme/base/1.0/VirtualBox.box", "acme/1.0/virtualbox.box"} {
		if _, ok := ParsePath(bad); ok {
			t.Fatal("parsed", bad)
		}
	}
}
