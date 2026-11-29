package home

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// One device, one fact at a time: each test flips a single input and checks
// exactly which of the six states comes out, so a future change to the
// definition shows up here rather than on a screen that quietly lies.

func base() Device {
	now := time.Now()
	return Device{
		ID:         uuid.New(),
		Hostname:   "bank-ws-042",
		OS:         "linux",
		Mode:       "enforce",
		LastSeenAt: &now,
		EnrolledAt: now.Add(-time.Hour),
		HasPolicy:  true,
	}
}

func input(d Device, emergency bool, now time.Time) Input {
	return Input{Devices: []Device{d}, EmergencyStop: emergency, Now: now}
}

func TestProtectedHoldsOnlyWhenEverythingHolds(t *testing.T) {
	d := base()
	got := Compute(input(d, false, time.Now()))
	if got.Devices[0].State != StateProtected || got.Devices[0].Reason != "" {
		t.Fatalf("a fully covered device: %+v, want protected with no reason", got.Devices[0])
	}
	if got.Counts.Protected != 1 || got.Counts.Enforcing != 1 || got.Counts.Live != 1 {
		t.Errorf("counts %+v, want one in protected/enforcing/live", got.Counts)
	}
}

func TestOfflineOutranksEverythingAboutTheStaleMachine(t *testing.T) {
	d := base()
	d.LastSeenAt = ptr(time.Now().Add(-48 * time.Hour))
	d.Mode = "monitor" // even a monitor-mode fact is stale: last heartbeat wins
	got := Compute(input(d, false, time.Now()))
	if got.Devices[0].State != StateOffline {
		t.Fatalf("state = %q, want offline", got.Devices[0].State)
	}
	if got.Counts.Offline != 1 || got.Counts.Live != 0 {
		t.Errorf("counts %+v: an offline device is not live", got.Counts)
	}
}

func TestTheEmergencyStopFreezesEveryLiveDevice(t *testing.T) {
	d := base()
	got := Compute(input(d, true, time.Now()))
	if got.Devices[0].State != StateEmergencyStop || !got.EmergencyStop {
		t.Fatalf("state = %q, want emergency_stop (and the flag passed through)", got.Devices[0].State)
	}
}

func TestNoPoliciesIsNamedRatherThanHidden(t *testing.T) {
	d := base()
	d.HasPolicy = false
	got := Compute(input(d, false, time.Now()))
	if got.Devices[0].State != StateNoPolicies || got.Devices[0].Reason == "" {
		t.Fatalf("state = %q reason = %q, want no_policies with the fix sentence", got.Devices[0].State, got.Devices[0].Reason)
	}
}

func TestMonitorModeIsMonitoringOnly(t *testing.T) {
	d := base()
	d.Mode = "monitor"
	got := Compute(input(d, false, time.Now()))
	if got.Devices[0].State != StateMonitoringOnly {
		t.Fatalf("state = %q, want monitoring_only", got.Devices[0].State)
	}
}

// A device on an OS whose enforcement hook does not exist yet: set to enforce,
// online, with a live policy, but its platform cannot carry out the block.
// The state and the reason must name the platform, from one source.
func TestAnOsWithNoHookIsNotProtected(t *testing.T) {
	for _, os := range []string{"darwin", "windows"} {
		d := base()
		d.OS = os
		got := Compute(input(d, false, time.Now()))
		if got.Devices[0].State != StateOSCantBlock || got.Devices[0].Reason == "" {
			t.Errorf("%s: state = %q reason = %q, want os_cannot_block with the platform's fix", os, got.Devices[0].State, got.Devices[0].Reason)
		}
	}
	// Linux has a hook that exists today (fanotify), so the same device is
	// protected: the matrix, not a second copy of it, decides.
	d := base()
	d.OS = "linux"
	if got := Compute(input(d, false, time.Now())); got.Devices[0].State != StateProtected {
		t.Errorf("linux: state = %q, want protected", got.Devices[0].State)
	}
}

// A fresh device that has never heartbeated is not "offline" yet: it was just
// enrolled, so the same 24-hour window that governs silence governs it.
func TestAFreshEnrolledDeviceIsOnline(t *testing.T) {
	d := base()
	d.LastSeenAt = nil
	d.EnrolledAt = time.Now().Add(-time.Hour)
	if got := Compute(input(d, false, time.Now())); got.Devices[0].State != StateProtected {
		t.Fatalf("state = %q, want protected (enrolled an hour ago)", got.Devices[0].State)
	}
	d.EnrolledAt = time.Now().Add(-48 * time.Hour)
	if got := Compute(input(d, false, time.Now())); got.Devices[0].State != StateOffline {
		t.Fatalf("state = %q, want offline (enrolled two days ago, never reported)", got.Devices[0].State)
	}
}

func TestTheLabelsAreTheConsoleWording(t *testing.T) {
	want := map[string]string{
		StateProtected:      "Protected",
		StateOffline:        "Offline",
		StateNoPolicies:     "No policies",
		StateMonitoringOnly: "Monitoring only",
		StateOSCantBlock:    "OS can't block",
		StateEmergencyStop:  "Emergency stop",
	}
	for state, label := range want {
		if got := Label(state); got != label {
			t.Errorf("Label(%q) = %q, want %q", state, got, label)
		}
	}
}

func TestTheFleetFiguresPassThrough(t *testing.T) {
	in := input(base(), false, time.Now())
	in.EventsEnforcedDay = 42
	in.IncidentsOpen = 3
	in.IncidentsOverdue = 1
	in.IncidentsResolvedWeek = 5
	in.PoliciesEnabled = 7
	in.BundleVersion = 9
	got := Compute(in)
	if got.EventsEnforcedDay != 42 || got.IncidentsOpen != 3 || got.IncidentsOverdue != 1 ||
		got.IncidentsResolvedWeek != 5 || got.PoliciesEnabled != 7 || got.BundleVersion != 9 {
		t.Errorf("fleet figures not passed through: %+v", got)
	}
}

func ptr(t time.Time) *time.Time { return &t }

// A device removed with the uninstall code is out of the fleet: its own
// state, counted on its own, and never part of Live, so it does not drag the
// protected share down (it is not "offline") nor prop it up.
func TestAnUninstalledDeviceIsOutOfTheFleet(t *testing.T) {
	gone := base()
	gone.Uninstalled = true
	got := Compute(Input{Devices: []Device{base(), gone}, Now: time.Now()})
	if got.Devices[1].State != StateUninstalled || got.Devices[1].Reason == "" {
		t.Fatalf("uninstalled device: %+v, want state uninstalled with a reason", got.Devices[1])
	}
	if got.Counts.Live != 1 || got.Counts.Protected != 1 || got.Counts.Uninstalled != 1 || got.Counts.Offline != 0 {
		t.Errorf("counts = %+v, want live 1, protected 1, uninstalled 1, offline 0", got.Counts)
	}
	// Even long silent, the tombstone wins over "offline".
	gone.LastSeenAt = ptr(time.Now().Add(-30 * 24 * time.Hour))
	if s, _ := StateOf(gone, false, time.Now()); s != StateUninstalled {
		t.Errorf("a long-silent uninstalled device is %q, want uninstalled", s)
	}
	if Label(StateUninstalled) != "Uninstalled" {
		t.Errorf("label = %q", Label(StateUninstalled))
	}
}

func TestAQuarantinedStaleDeviceStaysInTheFleetAsOffline(t *testing.T) {
	now := time.Now()
	stale := base()
	stale.LastSeenAt = ptr(now.Add(-61 * 24 * time.Hour))
	stale.Quarantined = true
	plainOffline := base()
	plainOffline.LastSeenAt = ptr(now.Add(-48 * time.Hour))
	live := base()
	got := Compute(Input{Devices: []Device{stale, plainOffline, live}, Now: now})
	if got.Devices[0].State != StateOffline {
		t.Fatalf("quarantined device state = %q, want offline", got.Devices[0].State)
	}
	c := got.Counts
	if c.Offline != 2 || c.Quarantined != 1 || c.Live != 1 {
		t.Errorf("counts %+v, want offline 2, quarantined 1 (a subset of offline), live 1", c)
	}
	if c.Live+c.Offline != 3 {
		t.Errorf("fleet = %d, want 3: the quarantined device stays in it", c.Live+c.Offline)
	}
}

// The posture's "Policies enforcing" scale: live devices set to Enforce, with
// the emergency stop off. An offline device's mode is a fact about its last
// heartbeat, and under the stop nothing enforces anywhere.
func TestInEnforceModeCountsLiveDevicesSetToEnforce(t *testing.T) {
	now := time.Now()
	enforce := base()
	monitor := base()
	monitor.Mode = "monitor"
	noPolicy := base()
	noPolicy.HasPolicy = false
	mac := base()
	mac.OS = "darwin"
	offline := base()
	offline.LastSeenAt = ptr(now.Add(-48 * time.Hour))
	devices := []Device{enforce, monitor, noPolicy, mac, offline}

	got := Compute(Input{Devices: devices, Now: now})
	if got.Counts.InEnforceMode != 3 || got.Counts.Live != 4 {
		t.Errorf("in enforce mode %d of live %d, want 3 of 4 (enforce, no policy, macOS; not monitor, not offline)",
			got.Counts.InEnforceMode, got.Counts.Live)
	}
	stopped := Compute(Input{Devices: devices, EmergencyStop: true, Now: now})
	if stopped.Counts.InEnforceMode != 0 {
		t.Errorf("under the emergency stop in enforce mode = %d, want 0", stopped.Counts.InEnforceMode)
	}
}

// P-2: an offline fleet set to monitor is still a fleet that blocks nothing.
// The enrolled counts read the setting of every device still in the fleet,
// online or not, and leave an uninstalled one out.
func TestEnrolledCountsReadTheSettingOfOfflineDevicesToo(t *testing.T) {
	now := time.Now()
	offlineMonitor := base()
	offlineMonitor.Mode = "monitor"
	offlineMonitor.LastSeenAt = ptr(now.Add(-72 * time.Hour))
	liveMonitor := base()
	liveMonitor.Mode = "monitor"
	gone := base()
	gone.Uninstalled = true
	got := Compute(Input{Devices: []Device{offlineMonitor, liveMonitor, gone}, Now: now})
	if got.Counts.Enrolled != 2 || got.Counts.EnrolledMonitor != 2 {
		t.Fatalf("enrolled %d / monitor %d, want 2 / 2", got.Counts.Enrolled, got.Counts.EnrolledMonitor)
	}
	if got.Counts.Live != 1 || got.Counts.Monitoring != 1 {
		t.Fatalf("live %d / monitoring %d, want 1 / 1", got.Counts.Live, got.Counts.Monitoring)
	}
	enforcing := base()
	enforcing.LastSeenAt = ptr(now.Add(-72 * time.Hour))
	got = Compute(Input{Devices: []Device{offlineMonitor, enforcing}, Now: now})
	if got.Counts.Enrolled != 2 || got.Counts.EnrolledMonitor != 1 {
		t.Fatalf("enrolled %d / monitor %d, want 2 / 1", got.Counts.Enrolled, got.Counts.EnrolledMonitor)
	}
}
