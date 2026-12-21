// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/nuget"
)

func TestNuGetRegistrationCatalogBinding(t *testing.T) {
	const id, url = "fixture.words", "https://registry.example/registration/"
	coord, err := ParseNuGetProxyCoordinate(NuGetRegistrationPath(id))
	if err != nil || !coord.Registration || coord.ID != id || coord.Version != "" {
		t.Fatal("registration coordinate", coord, err)
	}
	for _, path := range []string{NuGetRegistrationPath(""), NuGetRegistrationPath("Fixture.Words"), NuGetRegistrationPath(id + "/index.json")} {
		if _, err := ParseNuGetProxyCoordinate(path); err == nil {
			t.Fatal("accepted noncanonical registration", path)
		}
	}
	index := NuGetRegistrationIndex{ID: id, Authority: url, Entries: map[string]nuget.RemoteCatalog{
		"1.0.0": {ID: "Fixture.Words", Version: "1.0.0"},
	}}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeNuGetRegistration(data, id, url, 1, int64(len(data))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, authority string
		limit         int
		budget        int64
	}{
		{"other", url, 1, 1024},
		{id, url + "other/", 1, 1024},
		{id, url, 0, 1024},
		{id, url, 1, int64(len(data)) - 1},
	} {
		if _, err := decodeNuGetRegistration(data, tc.id, tc.authority, tc.limit, tc.budget); err == nil {
			t.Fatal("registration escaped its scope", tc)
		}
	}
	index.Entries["2.0.0"] = index.Entries["1.0.0"]
	data, err = json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeNuGetRegistration(data, id, url, 2, NuGetRegistrationLimit); err == nil {
		t.Fatal("mismatched version retained")
	}
}

func TestNuGetManifestBindingFailsClosed(t *testing.T) {
	m := NuGetPackage{ID: "Owned.Package", IDKey: "owned.package", IDProfile: nuget.IDKeyProfile, RawVersion: "1.0+owned", VersionKey: "1.0.0", NuspecPath: "Owned.Package.nuspec", Validated: true}
	m.Nuspec = []byte(`<package><metadata><id>Owned.Package</id><version>1.0+owned</version></metadata></package>`)
	m.NuspecSHA256 = crypt.Digest(m.Nuspec)
	a := Artifact{Path: NuGetPath(m.IDKey, m.VersionKey), Digest: crypt.Digest([]byte("parent bytes")), Size: 12, MediaType: "application/octet-stream"}
	a.Metadata, _ = json.Marshal(m)
	if _, e := ValidateNuGetArtifact(context.Background(), a); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*NuGetPackage){
		func(m *NuGetPackage) { m.Validated = false },
		func(m *NuGetPackage) { m.ID = "Different.Package" },
		func(m *NuGetPackage) { m.IDKey = "Owned.Package" },
		func(m *NuGetPackage) { m.IDProfile = "host-unicode" },
		func(m *NuGetPackage) { m.RawVersion = "2.0" },
		func(m *NuGetPackage) { m.VersionKey = "1.0" },
		func(m *NuGetPackage) { m.Nuspec = append([]byte(nil), m.Nuspec...); m.Nuspec[0] = 'X' },
		func(m *NuGetPackage) { m.NuspecSHA256 = crypt.Digest(nil) },
		func(m *NuGetPackage) { m.NuspecPath = "../owned.nuspec" },
	} {
		bad := m
		change(&bad)
		a.Metadata, _ = json.Marshal(bad)
		if _, e := ValidateNuGetArtifact(context.Background(), a); e == nil {
			t.Fatal("inconsistent manifest identity admitted")
		}
	}
}

func TestNuGetListingDefaultsAndRejectsInvalidState(t *testing.T) {
	var m NuGetPackage
	if !m.IsListed() {
		t.Fatal("existing package became unlisted")
	}
	for _, listed := range []bool{false, true} {
		if e := json.Unmarshal([]byte(`{"listed":`+map[bool]string{true: "true", false: "false"}[listed]+`}`), &m); e != nil || m.IsListed() != listed {
			t.Fatal("listing boolean changed", e)
		}
	}
	for _, bad := range []string{`{"listed":"false"}`, `{"listed":0}`, `{"listed":{}}`} {
		if json.Unmarshal([]byte(bad), &m) == nil {
			t.Fatal("nonboolean listing accepted")
		}
	}
}
