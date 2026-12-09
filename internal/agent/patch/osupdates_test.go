package agent

import "testing"

func TestWindowsUpdateSearchIsRead(t *testing.T) {
	out := []byte(`[{"title":"2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5048667)","kbs":["5048667"],"id":"a1"},` +
		`{"title":"Security Intelligence Update for Microsoft Defender Antivirus","kbs":[],"id":"d3f0"},{"title":"","kbs":["1"],"id":"x"}]`)
	got := parseWUSearch(out)
	if len(got) != 2 || got[0].version != "KB5048667" || got[1].version != "d3f0" {
		t.Fatalf("got %+v", got)
	}
	// PowerShell unwraps a one-item array into an object.
	one := parseWUSearch([]byte(`{"title":"Update","kbs":["5000001"],"id":"u1"}`))
	if len(one) != 1 || one[0].version != "KB5000001" {
		t.Fatalf("single: %+v", one)
	}
	if parseWUSearch([]byte("not json")) != nil {
		t.Fatal("garbage read as updates")
	}
	items := repoItems(sourceWindowsUpdate, got)
	if items[0].Source != "windows_update" || items[0].Kind != RepoUpdateKind {
		t.Fatalf("items %+v", items)
	}
}

func TestSoftwareUpdateListIsRead(t *testing.T) {
	out := "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n" +
		"* Label: macOS Sonoma 14.5-23F79\n\tTitle: macOS Sonoma 14.5, Version: 14.5, Size: 3612385K, Recommended: YES, Action: restart,\n" +
		"* Label: Safari17.5SonomaAuto-17.5\n\tTitle: Safari, Version: 17.5, Size: 155385K, Recommended: YES, \n"
	got := parseSoftwareUpdateList(out)
	if len(got) != 2 || got[0] != (repoUpdate{name: "macOS Sonoma 14.5", version: "14.5"}) || got[1] != (repoUpdate{name: "Safari", version: "17.5"}) {
		t.Fatalf("got %+v", got)
	}
	if len(parseSoftwareUpdateList("No new software available.\n")) != 0 {
		t.Fatal("nothing to report")
	}
}
