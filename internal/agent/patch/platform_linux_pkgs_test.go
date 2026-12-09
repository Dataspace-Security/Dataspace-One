//go:build linux

package agent

import "testing"

func TestLinuxInventoryParsers(t *testing.T) {
	if got := parseApk("musl-1.2.4-r2\nbusybox-1.36.1-r15\n"); len(got) != 2 || got[0].ID != "musl" || got[0].Version != "1.2.4-r2" {
		t.Errorf("apk = %+v", got)
	}
	if got := parsePacman("openssl 3.2.0-1\n"); len(got) != 1 || got[0].ID != "openssl" || got[0].Kind != "pkg" {
		t.Errorf("pacman = %+v", got)
	}
	if got := parseSnap("Name Version Rev Tracking Publisher Notes\nfirefox 120.0 3358 latest/stable mozilla -\n"); len(got) != 1 || got[0].Kind != "snap" || got[0].Version != "120.0" {
		t.Errorf("snap = %+v", got)
	}
	if got := parseFlatpak("org.mozilla.firefox\t120.0\n"); len(got) != 1 || got[0].Kind != "flatpak" {
		t.Errorf("flatpak = %+v", got)
	}
	if got := parseTabbed("ii \topenssl\t3.0\nrc \told\t1\n"); len(got) != 1 {
		t.Errorf("dpkg = %+v", got)
	}
}
