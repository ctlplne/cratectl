// SPDX-License-Identifier: BUSL-1.1
package debian

import "testing"

func TestUpstreamDigests(t *testing.T) {
	digest := "0000000000000000000000000000000000000000000000000000000000000001"
	valid := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nMD5Sum:\n 00000000000000000000000000000000 10 main/binary-amd64/Packages\nSHA256:\n " + digest + " 10 main/binary-amd64/Packages\n " + digest + " 7 main/binary-amd64/Packages.xz\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"
	got, err := UpstreamDigests([]byte(valid))
	if err != nil || len(got) != 2 || got["main/binary-amd64/Packages.xz"] != (IndexDigest{SHA256: digest, Size: 7}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "Origin: x\n", valid[:60], "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nSHA256:\n " + digest + " 1 ../etc/passwd\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"} {
		if _, err := UpstreamDigests([]byte(bad)); err == nil {
			t.Fatal("parsed", bad)
		}
	}
	if (Control{Package: "hello", Version: "1:2.0-1", Architecture: "amd64"}).PoolFileName() != "hello_2.0-1_amd64.deb" {
		t.Fatal("pool file name")
	}
}
