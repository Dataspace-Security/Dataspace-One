package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func kinds(items []patchtypes.InventoryItem, kind string) []patchtypes.InventoryItem {
	var out []patchtypes.InventoryItem
	for _, it := range items {
		if it.Kind == kind {
			out = append(out, it)
		}
	}
	return out
}

func TestCanonicalLivepatchReportsFixedCVEsOnlyWhenApplied(t *testing.T) {
	applied := `{"Status":[{"Kernel":"5.15.0-91.101-generic","Running":true,"Livepatch":{"CheckState":"checked","State":"applied","Version":"101.1","Fixes":"* cve-2023-1234 netfilter\n* CVE-2023-5678 io_uring"}}]}`
	items := parseCanonicalLivepatch([]byte(applied))
	lp := kinds(items, kindLivepatch)
	if len(lp) != 1 || lp[0].Version != "applied" || lp[0].Name != "5.15.0-91.101-generic" {
		t.Fatalf("livepatch = %+v", lp)
	}
	if cves := kinds(items, kindLivepatchCVE); len(cves) != 2 || cves[0].ID != "CVE-2023-1234" || cves[1].ID != "CVE-2023-5678" {
		t.Fatalf("cves = %+v", cves)
	}
	pending := strings.Replace(applied, `"State":"applied"`, `"State":"nothing-to-apply"`, 1)
	if cves := kinds(parseCanonicalLivepatch([]byte(pending)), kindLivepatchCVE); len(cves) != 0 {
		t.Fatalf("cves reported for a live patch that is not applied: %+v", cves)
	}
	if parseCanonicalLivepatch([]byte("not json")) != nil {
		t.Fatal("garbage parsed")
	}
}

func TestCVEsInText(t *testing.T) {
	got := cvesIn("CVE-2023-1,cve_2023_12345,xCVE-2024-1111 CVE-2024-22223 CVE-2024-333333333")
	if strings.Join(got, " ") != "CVE-2023-12345 CVE-2024-22223" {
		t.Fatalf("got %v", got)
	}
}

func TestKpatchList(t *testing.T) {
	out := "Loaded patch modules:\nkpatch_cve_2023_1234 [enabled]\n\nInstalled patch modules:\nkpatch_cve_2023_1234 (5.14.0-284.el9.x86_64)\n"
	items := parseKpatchList(out)
	if lp := kinds(items, kindLivepatch); len(lp) != 1 || lp[0].Version != "applied" {
		t.Fatalf("kpatch = %+v", items)
	}
	if cves := kinds(items, kindLivepatchCVE); len(cves) != 1 || cves[0].ID != "CVE-2023-1234" {
		t.Fatalf("cves = %+v", cves)
	}
	if lp := kinds(parseKpatchList("Loaded patch modules:\n\nInstalled patch modules:\n"), kindLivepatch); lp[0].Version != "none" {
		t.Fatalf("empty = %+v", lp)
	}
}

func TestKernelModulesAndDKMS(t *testing.T) {
	mods := parseProcModules("nvidia 56823808 0 - Live 0x0000000000000000 (POE)\nloop 32768 0 - Unloading 0x0\nbad line\n")
	if len(mods) != 1 || mods[0].ID != "nvidia" || mods[0].Kind != kindKmod {
		t.Fatalf("modules = %+v", mods)
	}
	dk := parseDKMSStatus("nvidia/535.129.03, 6.5.0-14-generic, x86_64: installed\nzfs, 2.1.5, 5.15.0-91-generic, x86_64: built\nvirtualbox/7.0.12: added\n")
	if len(dk) != 3 || dk[0].ID != "nvidia/535.129.03" || dk[0].Version != "6.5.0-14-generic" || dk[0].Name != "installed" ||
		dk[1].ID != "zfs/2.1.5" || dk[2].Name != "added" {
		t.Fatalf("dkms = %+v", dk)
	}
}

func TestFwupdInventoryAndUpdates(t *testing.T) {
	devs := `{"Devices":[{"DeviceId":"` + fwDev + `","Name":"Thunderbolt Controller","Vendor":"Intel","Version":"1.4.1","Flags":["updatable","dual-image"]},{"Name":"no id"}]}`
	items := fwupdFirmwareItems(parseFwupdDevices([]byte(devs)))
	if len(items) != 1 || items[0].ID != "fwupd:"+fwDev || items[0].Version != "1.4.1" || items[0].Source != "fwupd" {
		t.Fatalf("firmware = %+v", items)
	}
	ups := parseFwupdUpdates([]byte(`{"Devices":[{"DeviceId":"` + fwDev + `","Name":"Thunderbolt Controller","Releases":[{"Version":"1.4.2"},{"Version":"1.4.0"}]}]}`))
	if len(ups) != 1 || ups[0].Kind != RepoUpdateKind || ups[0].ID != fwDev || ups[0].Version != "1.4.2" || ups[0].Source != "fwupd" {
		t.Fatalf("updates = %+v", ups)
	}
}

func TestLinuxExtraInventoryIsBestEffort(t *testing.T) {
	r := newFakeRunner("kpatch", "dkms").
		on("kpatch list", fakeAnswer{out: "Loaded patch modules:\n\nInstalled patch modules:\n"}).
		on("dkms status", fakeAnswer{out: "", code: 1})
	read := func(string) ([]byte, error) { return nil, errors.New("no /proc") }
	items := linuxExtraInventory(context.Background(), r, read)
	if len(items) != 1 || items[0].Kind != kindLivepatch {
		t.Fatalf("items = %+v", items)
	}
}

func TestMacFirmwareIsInventoryOnly(t *testing.T) {
	out := "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Pro\n      Model Identifier: Mac15,3\n      System Firmware Version: 10151.121.1\n      OS Loader Version: 10151.121.1\n"
	items := parseMacFirmware(out)
	if len(items) != 2 || items[0].ID != "apple:system-firmware" || items[0].Version != "10151.121.1" || !strings.Contains(items[0].Name, "Mac15,3") {
		t.Fatalf("items = %+v", items)
	}
}

func TestConfigMgrClientAndManagedUpdates(t *testing.T) {
	out := `{"client":true,"version":"5.00.9122.1000","site":"SMS:P01","updates":[{"kb":"5043080","name":"2024-09 Cumulative Update","state":0},{"kb":"KB5043080","name":"dup","state":0},{"kb":"","name":"x","state":0},{"kb":"890830","name":"MSRT","state":13}]}`
	items := parseConfigMgr([]byte(out))
	if c := kinds(items, kindConfigMgr); len(c) != 1 || c[0].Version != "5.00.9122.1000" || c[0].Name != "SMS:P01" {
		t.Fatalf("client = %+v", c)
	}
	ups := kinds(items, kindConfigMgrUpd)
	if len(ups) != 2 || ups[0].ID != "KB5043080" || ups[0].Version != "available" || ups[1].ID != "KB890830" || ups[1].Version != "installed" {
		t.Fatalf("updates = %+v", ups)
	}
	if parseConfigMgr([]byte(`{"client":false}`)) != nil {
		t.Fatal("no client reported items")
	}
}

func TestWindowsUpdateItemsCarryTheUpdateID(t *testing.T) {
	got := parseWUSearch([]byte(`[{"title":"2024-09 Cumulative Update","kbs":["5043080"],"id":"0B6F3E52-6C1F-4E8A-9D1B-3F2A5C7E9B10"}]`))
	if len(got) != 1 || got[0].version != "KB5043080" || got[0].ref != "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10" {
		t.Fatalf("got %+v", got)
	}
	if items := repoItems(sourceWindowsUpdate, got); items[0].Ref != got[0].ref {
		t.Fatalf("items = %+v", items)
	}
}

// --- Windows Update for Business ----------------------------------------------

type fakeReg map[string]uint32

func (f fakeReg) GetDWORD(key, name string) (uint32, bool)  { v, ok := f[key+`\`+name]; return v, ok }
func (f fakeReg) SetDWORD(key, name string, v uint32) error { f[key+`\`+name] = v; return nil }
func (f fakeReg) DeleteValue(key, name string) error        { delete(f, key+`\`+name); return nil }

func TestWUfBWritesTheRingDeferralsAndReportsThem(t *testing.T) {
	reg := fakeReg{}
	item, err := applyWUfB(reg, &protocol.WUfBPolicy{Ring: "broad", QualityDeferralDays: 7, FeatureDeferralDays: 90})
	if err != nil {
		t.Fatal(err)
	}
	if reg[wufbPolicyKey+`\DeferQualityUpdatesPeriodInDays`] != 7 || reg[wufbPolicyKey+`\DeferFeatureUpdates`] != 1 ||
		reg[wufbPolicyKey+`\DeferFeatureUpdatesPeriodInDays`] != 90 {
		t.Fatalf("registry = %v", reg)
	}
	if item.Kind != kindWUfB || item.Source != "dssone" || item.Version != "quality=7;feature=90" || item.Name != "broad" {
		t.Fatalf("report = %+v", item)
	}
	// Out of the range Windows accepts: nothing written.
	if _, err := applyWUfB(fakeReg{}, &protocol.WUfBPolicy{QualityDeferralDays: 31}); err == nil {
		t.Fatal("a 31-day quality deferral was accepted")
	}
}

func TestWUfBOffRemovesOnlyWhatTheAgentWrote(t *testing.T) {
	reg := fakeReg{}
	if _, err := applyWUfB(reg, &protocol.WUfBPolicy{QualityDeferralDays: 4, FeatureDeferralDays: 60}); err != nil {
		t.Fatal(err)
	}
	// Group Policy changes the feature deferral afterwards.
	reg[wufbPolicyKey+`\DeferFeatureUpdatesPeriodInDays`] = 180
	item, err := applyWUfB(reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg[wufbPolicyKey+`\DeferQualityUpdatesPeriodInDays`]; ok {
		t.Fatal("the agent's own value was left behind")
	}
	if reg[wufbPolicyKey+`\DeferFeatureUpdatesPeriodInDays`] != 180 {
		t.Fatal("a value someone else set was removed")
	}
	for k := range reg {
		if strings.HasPrefix(k, wufbMarkerKey) {
			t.Fatalf("marker left: %s", k)
		}
	}
	if item.Source != "other" {
		t.Fatalf("report = %+v, want source other", item)
	}
	if item := wufbReport(fakeReg{}, nil); item.Source != "none" || item.Version != "quality=off;feature=off" {
		t.Fatalf("empty report = %+v", item)
	}
}
