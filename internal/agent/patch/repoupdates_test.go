package agent

import "testing"

func TestRepoUpdateParsers(t *testing.T) {
	cases := []struct {
		name  string
		parse func(string) []repoUpdate
		in    string
		want  []repoUpdate
	}{
		{"apt", parseAptUpgradable, "Listing...\nopenssl/jammy-updates 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]\n",
			[]repoUpdate{{"openssl", "3.0.2-0ubuntu1.15"}}},
		{"dnf", parseCheckUpdate, "\nopenssl-libs.x86_64   1:3.0.7-27.el9   baseos\nObsoleting Packages\n",
			[]repoUpdate{{"openssl-libs", "1:3.0.7-27.el9"}}},
		{"zypper", parseZypper, "S | Repository | Name | Current Version | Available Version | Arch\n--+---\nv | Update | openssl | 3.0.8-1.1 | 3.0.8-1.2 | x86_64\n",
			[]repoUpdate{{"openssl", "3.0.8-1.2"}}},
		{"apk", parseApkVersion, "musl-1.2.4-r1 < 1.2.4-r2\n", []repoUpdate{{"musl", "1.2.4-r2"}}},
		{"pacman", parsePacmanQu, "openssl 3.1.4-1 -> 3.2.0-1\n", []repoUpdate{{"openssl", "3.2.0-1"}}},
	}
	for _, c := range cases {
		got := c.parse(c.in)
		if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	items := repoItems("apt", []repoUpdate{{"a", "1"}, {"", "2"}})
	if len(items) != 1 || items[0].Kind != RepoUpdateKind || items[0].Source != "apt" {
		t.Errorf("items = %+v", items)
	}
}
