// SPDX-License-Identifier: BUSL-1.1
package gitarchive

import "testing"

func TestURLArchivesTagsAndCommitsUnderApprovedHosts(t *testing.T) {
	hosts := []string{"https://github.com/", "https://git.example.test/mobile/"}
	commit := "0123456789abcdef0123456789abcdef01234567"
	for _, c := range []struct{ repository, tag, commit, want string }{
		{"https://github.com/Moya/Moya.git", "15.0.0", "", "https://github.com/Moya/Moya/archive/refs/tags/15.0.0.tar.gz"},
		{"https://GitHub.com/devxoul/Then", "v3.0.0", "", "https://github.com/devxoul/Then/archive/refs/tags/v3.0.0.tar.gz"},
		{"https://github.com/a/b.git", "", commit, "https://github.com/a/b/archive/" + commit + ".tar.gz"},
		{"https://git.example.test/mobile/kit.git", "1.0", "", "https://git.example.test/mobile/kit/archive/refs/tags/1.0.tar.gz"},
		{"https://gitlab.com/a/b.git", "1.0", "", ""},
		{"https://git.example.test/web/kit.git", "1.0", "", ""},
		{"http://github.com/a/b.git", "1.0", "", ""},
		{"https://github.com/a/b.git", "1.0", commit, ""},
		{"https://github.com/a/b.git", "", "", ""},
		{"https://github.com/a/b.git", "", "0123456", ""},
		{"https://github.com/a/b.git", "release/1.0", "", ""},
		{"https://github.com/a/b.git", "1..0", "", ""},
		{"https://github.com/a/b/c.git", "1.0", "", ""},
		{"https://user@github.com/a/b.git", "1.0", "", ""},
		{"https://github.com/a/b.git?x=1", "1.0", "", ""},
	} {
		got, ok := URL(hosts, c.repository, c.tag, c.commit)
		if got != c.want || ok != (c.want != "") {
			t.Fatal("URL", c, got, ok)
		}
	}
	if !Commit(commit) || Commit("v1.0.0") || Commit(commit[:39]) {
		t.Fatal("Commit")
	}
}
