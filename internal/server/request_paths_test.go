// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

func TestRequestPathsNameOnePackage(t *testing.T) {
	for _, c := range []struct{ method, format, request, want string }{
		{"GET", "composer", "packages.json", store.ServiceDocument},
		{"GET", "composer", "p2/acme/words.json", "acme/words/"},
		{"GET", "composer", "p2/acme/words~dev.json", "acme/words/"},
		{"PUT", "composer", "dist/acme/words/1.0.0.zip", "acme/words/1.0.0"},
		{"GET", "composer", "search.json", ""},
		{"GET", "composer", "list.json", ""},
		{"GET", "composer", "p2/acme/words/more.json", ""},
		{"GET", "composer", "p2/acme/../words.json", ""},

		{"GET", "conan", "v1/ping", store.ServiceDocument},
		{"GET", "conan", "v2/users/authenticate", store.ServiceDocument},
		{"GET", "conan", "v2/conans/words/1.0.0/_/_/latest", "words/1.0.0/_/_"},
		{"PUT", "conan", "v2/conans/words/1.0.0/acme/stable/revisions/abc/files/conanfile.py", "words/1.0.0/acme/stable"},
		{"DELETE", "conan", "v2/conans/words/1.0.0/_/_", "words/1.0.0/_/_"},
		{"GET", "conan", "v2/conans/search", ""},
		{"GET", "conan", "v2/conans/words/../_/_/latest", ""},

		{"GET", "huggingface", "api/whoami-v2", store.ServiceDocument},
		{"POST", "huggingface", "api/repos/create", store.UnnamedUpload},
		{"POST", "huggingface", "api/validate-yaml", store.UnnamedUpload},
		{"GET", "huggingface", "api/models/acme/words", "models/acme/words/"},
		{"GET", "huggingface", "api/datasets/acme/words/tree/main", "datasets/acme/words/"},
		{"GET", "huggingface", "acme/words/resolve/main/config.json", "models/acme/words/"},
		{"GET", "huggingface", "datasets/acme/words/resolve/main/data.csv", "datasets/acme/words/"},
		{"POST", "huggingface", "acme/words.git/info/lfs/objects/batch", "models/acme/words/"},
		{"POST", "huggingface", "datasets/acme/words.git/info/lfs/objects/batch", "datasets/acme/words/"},
		{"GET", "huggingface", "acme/words-git/resolve/main/config.json", "models/acme/words-git/"},
		{"GET", "huggingface", "api/models", ""},
		{"GET", "huggingface", "api/datasets", ""},
		{"GET", "huggingface", "api/spaces/acme/words", ""},
		{"GET", "huggingface", "api/models/acme", ""},

		{"GET", "terraform", "v1/modules/Acme/words/aws/versions", "modules/acme/words/aws/"},
		{"GET", "terraform", "v1/modules/acme/words/aws/1.0.0/download", "modules/acme/words/aws/1.0.0"},
		{"PUT", "terraform", "v1/modules/acme/words/aws/1.0.0", "modules/acme/words/aws/1.0.0"},
		{"GET", "terraform", "modules/acme/words/aws/1.0.0.tar.gz", "modules/acme/words/aws/1.0.0"},
		{"GET", "terraform", "v1/providers/vault/words/versions", "providers/words/"},
		{"GET", "terraform", "v1/providers/all/words/1.0.0/download/linux/amd64", "providers/words/1.0.0"},
		{"GET", "terraform", "mirror/registry.example.test/vault/words/index.json", "providers/words/"},
		{"GET", "terraform", "v1/modules/search", ""},
		{"GET", "terraform", "v1/modules/acme/words/aws/latest/download", ""},
	} {
		got := repositoryPath(c.method, []string{c.format, "vault", c.request})
		if got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.method, c.format, c.request, got, c.want)
		}
		if got != "" && got[0] != 0 && !store.ValidSelector(got) {
			t.Errorf("%s cannot be selected as %q", c.request, got)
		}
	}
}
