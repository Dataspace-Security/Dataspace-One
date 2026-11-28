package coverage

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

var now = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

func healthy() store.DeviceCoverage {
	seen := now.Add(-5 * time.Minute)
	return store.DeviceCoverage{
		Hostname: "pune-fin-07", OS: OSWindows, Mode: "enforce",
		EnrolledAt: now.Add(-30 * 24 * time.Hour), LastSeenAt: &seen, HealthReportedAt: &seen,
		ExtensionOK: true, ShimHealthy: true,
	}
}

func kinds(d store.DeviceCoverage, opt Options) []string {
	return KindsOf(Derive(d, now, opt))
}

func TestAHealthyDeviceHasNoGaps(t *testing.T) {
	if got := kinds(healthy(), DefaultOptions()); len(got) != 0 {
		t.Fatalf("gaps = %v", got)
	}
	// Monitor mode without a hook is doing what it was told.
	d := healthy()
	d.Mode, d.ShimHealthy = "monitor", false
	if got := kinds(d, DefaultOptions()); len(got) != 0 {
		t.Fatalf("monitor mode without a hook: gaps = %v", got)
	}
}

func TestEachReportedFactIsItsOwnGap(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*store.DeviceCoverage)
		want   string
	}{
		"extension": {func(d *store.DeviceCoverage) { d.ExtensionOK = false }, GapExtension},
		"user mode": {func(d *store.DeviceCoverage) { d.UserMode = true }, GapUserMode},
		"insecure":  {func(d *store.DeviceCoverage) { d.InsecureTransport = true }, GapInsecure},
		"content":   {func(d *store.DeviceCoverage) { d.ContentRejected = true }, GapContentRejected},
		// A hook that exists on the platform but is not attached: only Linux
		// has a shipping hook (fanotify), so "cannot block" is a Linux fact.
		"no hook": {func(d *store.DeviceCoverage) { d.OS, d.ShimHealthy = OSLinux, false }, GapCannotBlock},
		"macOS":   {func(d *store.DeviceCoverage) { d.OS, d.ShimHealthy = OSMac, false }, GapPlatformCannotBlock},
		"Windows": {func(d *store.DeviceCoverage) { d.OS, d.ShimHealthy = OSWindows, false }, GapPlatformCannotBlock},
		"no OCR":  {func(d *store.DeviceCoverage) { d.OCR = "unavailable" }, GapOCRUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			d := healthy()
			tc.mutate(&d)
			gaps := Derive(d, now, DefaultOptions())
			if len(gaps) != 1 || gaps[0].Kind != tc.want {
				t.Fatalf("gaps = %v, want [%s]", KindsOf(gaps), tc.want)
			}
			// Every gap says what to do, in words.
			if gaps[0].Title == "" || gaps[0].Fix == "" || gaps[0].Detail == "" {
				t.Errorf("gap %s is missing words: %+v", tc.want, gaps[0])
			}
		})
	}
}

func TestGapsAreOrderedMostSeriousFirst(t *testing.T) {
	d := healthy()
	d.ExtensionOK, d.UserMode, d.ShimHealthy, d.InsecureTransport = false, true, false, true
	got := kinds(d, DefaultOptions())
	// healthy() is a Windows device, and Windows has no shipping enforcement
	// hook (the minifilter is source only), so an unhealthy shim is the
	// platform_cannot_block gap, not the Linux-specific cannot_block.
	want := []string{GapPlatformCannotBlock, GapInsecure, GapExtension, GapUserMode}
	if !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

// A silent device's other facts are as old as its last heartbeat; only the
// silence is reported, and the threshold is the tenant's.
func TestSilenceUsesTheTenantThresholdAndHidesStaleFacts(t *testing.T) {
	d := healthy()
	seen := now.Add(-30 * time.Hour)
	d.LastSeenAt, d.ExtensionOK, d.UserMode = &seen, false, true

	if got := kinds(d, DefaultOptions()); !slices.Equal(got, []string{GapSilent}) {
		t.Fatalf("30h silent, 24h limit: %v", got)
	}
	week := Options{SilentAfter: 72 * time.Hour}
	if got := kinds(d, week); slices.Contains(got, GapSilent) || len(got) != 2 {
		t.Fatalf("30h silent, 72h limit: %v, want the two reported gaps and no silence", got)
	}
	if !strings.Contains(Derive(d, now, DefaultOptions())[0].Title, "30 hours") {
		t.Errorf("title = %q", Derive(d, now, DefaultOptions())[0].Title)
	}
}

func TestANewDeviceIsNotAGapUntilItIsOverdue(t *testing.T) {
	d := store.DeviceCoverage{EnrolledAt: now.Add(-time.Hour), OS: OSWindows}
	if got := kinds(d, DefaultOptions()); len(got) != 0 {
		t.Fatalf("enrolled an hour ago: %v", got)
	}
	d.EnrolledAt = now.Add(-48 * time.Hour)
	gaps := Derive(d, now, DefaultOptions())
	if len(gaps) != 1 || gaps[0].Kind != GapSilent || gaps[0].Title != "Never checked in" {
		t.Fatalf("never checked in: %+v", gaps)
	}
}

// An old agent that heartbeats without health leaves every health column at
// its default. Reading "extension_ok = false" from that as a gap would be
// inventing a fact.
func TestNoHealthReportMeansNoHealthGaps(t *testing.T) {
	d := healthy()
	d.HealthReportedAt, d.ExtensionOK = nil, false
	if got := kinds(d, DefaultOptions()); len(got) != 0 {
		t.Fatalf("gaps = %v", got)
	}
}

func TestRetiredDevicesHaveNoGaps(t *testing.T) {
	d := healthy()
	d.Retired, d.InsecureTransport = true, true
	if got := Derive(d, now, DefaultOptions()); got != nil {
		t.Fatalf("gaps = %v", got)
	}
}

// The inventory can say there is no browser to put an extension in -- a build
// server -- but only an inventory that was reported can say so.
func TestExtensionGapReadsTheSoftwareInventory(t *testing.T) {
	d := healthy()
	d.ExtensionOK = false
	reported := now.Add(-time.Hour)

	d.SoftwareReportedAt, d.Browsers = &reported, []string{"Microsoft Edge WebView2 Runtime"}
	if got := kinds(d, DefaultOptions()); len(got) != 0 {
		t.Fatalf("no real browser installed: %v", got)
	}

	d.Browsers = []string{"Google Chrome", "Microsoft Edge"}
	gaps := Derive(d, now, DefaultOptions())
	if len(gaps) != 1 || !strings.Contains(gaps[0].Fix, "Chrome and Edge") {
		t.Fatalf("fix should name the browsers: %+v", gaps)
	}

	d.SoftwareReportedAt, d.Browsers = nil, nil
	if got := kinds(d, DefaultOptions()); !slices.Equal(got, []string{GapExtension}) {
		t.Fatalf("no inventory says nothing: %v", got)
	}
}

// When the agent reports what it set up for the extension, the fix says why
// the extension is not there rather than only "install it".
func TestExtensionGapExplainsTheInstallState(t *testing.T) {
	fixFor := func(os string, b *store.BrowserInstall) string {
		d := healthy()
		d.OS, d.ExtensionOK, d.BrowserInstall = os, false, b
		for _, g := range Derive(d, now, DefaultOptions()) {
			if g.Kind == GapExtension {
				return g.Fix
			}
		}
		t.Fatal("no extension gap")
		return ""
	}
	full := []string{"brave", "chrome", "chromium", "edge"}

	unmanaged := fixFor(OSWindows, &store.BrowserInstall{Policy: []string{"chrome", "edge"}, NativeHost: full, Managed: "no"})
	if !strings.HasPrefix(unmanaged, "Not domain/MDM-managed: Chrome ignores off-store force-install") ||
		!strings.Contains(unmanaged, "Chrome Web Store listing (pending) or enrol the machine") ||
		!strings.Contains(unmanaged, "Chrome and Edge") {
		t.Errorf("unmanaged Windows: %q", unmanaged)
	}
	if got := fixFor(OSWindows, &store.BrowserInstall{Policy: []string{"chrome"}, NativeHost: full}); !strings.Contains(got, "If this machine is not domain- or MDM-managed") {
		t.Errorf("unknown management: %q", got)
	}
	if got := fixFor(OSWindows, &store.BrowserInstall{NativeHost: full, UserScope: true}); !strings.Contains(got, "per-user install") {
		t.Errorf("per-user: %q", got)
	}
	if got := fixFor(OSWindows, &store.BrowserInstall{NativeHost: full}); !strings.Contains(got, "EXTENSION_UPDATE_URL") {
		t.Errorf("no policy: %q", got)
	}
	if got := fixFor(OSMac, &store.BrowserInstall{NativeHost: []string{"chrome"}}); !strings.Contains(got, "mobileconfig") {
		t.Errorf("macOS without a profile: %q", got)
	}
	if got := fixFor(OSWindows, &store.BrowserInstall{Policy: []string{"chrome"}, Managed: "yes"}); !strings.Contains(got, "native host is not registered") {
		t.Errorf("no native host: %q", got)
	}
	// Managed, policy and host in place: nothing specific to say, so the
	// general fix stands.
	if got := fixFor(OSWindows, &store.BrowserInstall{Policy: []string{"chrome"}, NativeHost: full, Managed: "yes"}); !strings.HasPrefix(got, "Install the DSS ONE extension") {
		t.Errorf("all in place: %q", got)
	}
	// An agent that does not report it: unchanged.
	if got := fixFor(OSWindows, nil); !strings.HasPrefix(got, "Install the DSS ONE extension") {
		t.Errorf("not reported: %q", got)
	}
}

func TestCannotBlockFixDependsOnThePlatform(t *testing.T) {
	d := healthy()
	d.OS, d.ShimHealthy = OSLinux, false
	if fix := Derive(d, now, DefaultOptions())[0].Fix; !strings.Contains(fix, "fanotify") {
		t.Errorf("linux fix = %q", fix)
	}
	d.OS = OSMac
	g := Derive(d, now, DefaultOptions())[0]
	if g.Severity != "warning" || !strings.Contains(g.Fix, "Nothing to fix") {
		t.Errorf("macOS gap = %+v", g)
	}
	if ok, _ := CanBlockOn("darwin"); ok {
		t.Error("macOS reported able to block")
	}
	// The minifilter is source only: Windows records, it does not block, and
	// the gap says so rather than pointing at a driver nobody can install.
	if ok, why := CanBlockOn("windows"); ok || !strings.Contains(why, "minifilter") {
		t.Errorf("windows: ok=%v why=%q, want unable with the minifilter named", ok, why)
	}
	// Linux can block (fanotify), so an enforce-mode Linux device without a
	// hook gets the fixable cannot_block gap, not the platform one.
	d.OS, d.ShimHealthy = OSLinux, false
	g = Derive(d, now, DefaultOptions())[0]
	if g.Kind != GapCannotBlock || !strings.Contains(g.Fix, "fanotify") {
		t.Errorf("linux gap = %+v, want the fixable cannot_block gap", g)
	}
}

func TestBrowsersPicksBrowsersOnly(t *testing.T) {
	got := Browsers([]string{
		"Google Chrome", "Microsoft Edge", "Microsoft Edge Update", "Microsoft Edge WebView2 Runtime",
		"Chrome Remote Desktop Host", "Mozilla Firefox (x64 en-US)", "Mozilla Maintenance Service",
		"Brave", "Google Chrome",
	})
	want := []string{"Brave", "Chrome", "Edge", "Firefox"}
	if !slices.Equal(got, want) {
		t.Fatalf("browsers = %v, want %v", got, want)
	}
}

// OCR is optional: a device without tesseract shows it, and is not a device
// with a problem. An agent that does not report OCR shows nothing.
func TestOCRUnavailableIsInformationOnly(t *testing.T) {
	d := healthy()
	d.OCR = "unavailable"
	gaps := Derive(d, now, DefaultOptions())
	if len(gaps) != 1 || gaps[0].Severity != SeverityInfo {
		t.Fatalf("gaps = %+v", gaps)
	}
	if got := Actionable(gaps); len(got) != 0 {
		t.Errorf("actionable = %v, want none", KindsOf(got))
	}
	d.UserMode = true
	if got := KindsOf(Actionable(Derive(d, now, DefaultOptions()))); !slices.Equal(got, []string{GapUserMode}) {
		t.Errorf("actionable = %v", got)
	}
	for _, v := range []string{"", "available"} {
		d := healthy()
		d.OCR = v
		if got := kinds(d, DefaultOptions()); len(got) != 0 {
			t.Errorf("OCR %q: gaps = %v", v, got)
		}
	}
}

func TestEveryKindHasALabel(t *testing.T) {
	for _, k := range Kinds {
		if Label(k) == k || Label(k) == "" {
			t.Errorf("kind %s has no label", k)
		}
	}
}

func TestOptionsForFallsBackToTheDefault(t *testing.T) {
	if got := OptionsFor(store.CoverageSettings{}); got.SilentAfter != 24*time.Hour {
		t.Errorf("zero settings = %v", got.SilentAfter)
	}
	if got := OptionsFor(store.CoverageSettings{SilentHours: 6}); got.SilentAfter != 6*time.Hour {
		t.Errorf("6h = %v", got.SilentAfter)
	}
}

// An uninstalled device (the tombstone) has no coverage gaps -- in
// particular it is not "silent", however long ago it last checked in.
func TestAnUninstalledDeviceHasNoGaps(t *testing.T) {
	d := healthy()
	seen := now.Add(-40 * 24 * time.Hour)
	d.LastSeenAt, d.ExtensionOK, d.Uninstalled = &seen, false, true
	if got := kinds(d, DefaultOptions()); len(got) != 0 {
		t.Fatalf("uninstalled device gaps = %v, want none", got)
	}
}
