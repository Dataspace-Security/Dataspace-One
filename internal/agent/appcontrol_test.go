package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
	agentexc "github.com/dataspace-security/dssone/internal/agent/exceptions"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestAppLaunchEvent(t *testing.T) {
	a, _, _ := opsAgent(t)
	ev := a.appLaunchEvent(appcontrol.Hit{RuleID: "r", Match: "name", Path: "/usr/bin/nc"}, 1, true)
	if ev.Channel != "app_launch" || ev.Verdict.Action != "block" || !ev.Verdict.Enforced || ev.Object.Path != "/usr/bin/nc" || ev.DeviceID != opsDevice {
		t.Fatalf("event = %+v", ev)
	}
	// Without the exec gate a block is a termination after launch, and the
	// event says so.
	if !strings.Contains(ev.Actor.Process, "terminated after launch") {
		t.Fatalf("process = %q", ev.Actor.Process)
	}
	if ev := a.appLaunchEvent(appcontrol.Hit{Path: "/x"}, 1, false); ev.Verdict.Action != "log" || ev.Verdict.Enforced {
		t.Fatalf("audit event = %+v", ev.Verdict)
	}
	ev = a.appLaunchEvent(appcontrol.Hit{Path: "/x", Match: appcontrol.MatchNotAllowed, Authorized: true}, 1, false)
	if !strings.Contains(ev.Actor.Process, "allow list") || !strings.Contains(ev.Actor.Process, "temporary authorization") {
		t.Fatalf("authorized allow-list event = %q", ev.Actor.Process)
	}
	if a.appMatcher() != nil {
		t.Fatal("a matcher with no ops document")
	}
}

func TestAppAuthorizedReadsExceptionGrants(t *testing.T) {
	a, priv, _ := opsAgent(t)
	a.exceptions = agentexc.Open(agentexc.Options{DeviceID: opsDevice, Pinned: priv.Public().(ed25519.PublicKey)})
	sha := strings.Repeat("ab", 32)
	doc := protocol.ExceptionGrants{DeviceID: opsDevice, Seq: 2, IssuedAt: time.Now().UTC(), Grants: []protocol.ExceptionGrant{
		{ID: "g1", PolicyID: "11111111-1111-1111-1111-111111111111", Channels: []string{protocol.AppAuthorizationChannel}, Expires: time.Now().Add(time.Hour)},
		{ID: "g2", PolicyID: protocol.AppAuthorizationID(sha), Channels: []string{protocol.AppAuthorizationChannel}, Expires: time.Now().Add(time.Hour)},
		// A DLP exception on another channel authorizes no program.
		{ID: "g3", PolicyID: "33333333-3333-3333-3333-333333333333", Channels: []string{"usb"}, Expires: time.Now().Add(time.Hour)},
		{ID: "g4", PolicyID: "44444444-4444-4444-4444-444444444444", Channels: []string{protocol.AppAuthorizationChannel}, Expires: time.Now().Add(-time.Minute)},
	}}
	signed, err := protocol.SignExceptionGrants(doc, func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	if err := a.exceptions.Apply(signed); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rule, sha string
		want      bool
	}{
		{"11111111-1111-1111-1111-111111111111", "", true},
		{"", sha, true},
		{"", strings.Repeat("cd", 32), false},
		{"33333333-3333-3333-3333-333333333333", "", false},
		{"44444444-4444-4444-4444-444444444444", "", false},
	} {
		if got := a.appAuthorized(c.rule, c.sha); got != c.want {
			t.Errorf("appAuthorized(%q, %q) = %v", c.rule, c.sha, got)
		}
	}
}

func TestBuildHostReportCarriesOnlyWhatIsAskedFor(t *testing.T) {
	admins := func() ([]protocol.LocalAdmin, bool) {
		return []protocol.LocalAdmin{{Account: "alice", Group: "sudo"}}, true
	}
	netCalled := false
	network := func() ([]protocol.Listener, []protocol.Connection, bool) {
		netCalled = true
		return []protocol.Listener{{Port: 22}}, nil, true
	}
	mon := appcontrol.NewMonitor(appcontrol.MonitorOptions{List: func() ([]appcontrol.Proc, error) {
		return []appcontrol.Proc{{PID: 9, Exe: "/tmp/tool"}}, nil
	}})
	_ = mon.Tick()
	rep := buildHostReport(&protocol.HostReportSettings{Admins: true, Launches: true}, mon, admins, network)
	if !rep.AdminsKnown || len(rep.Admins) != 1 || len(rep.Launches) != 1 || rep.Launches[0].Kind != protocol.LaunchPortable {
		t.Fatalf("report = %+v", rep)
	}
	if netCalled || rep.NetworkKnown {
		t.Fatal("network read on a device that is not a server")
	}
	rep = buildHostReport(&protocol.HostReportSettings{Network: true}, mon, admins, network)
	if !rep.NetworkKnown || len(rep.Listeners) != 1 || rep.Admins != nil {
		t.Fatalf("server report = %+v", rep)
	}
}

func TestHostReportSettingsFromTheOpsDocument(t *testing.T) {
	a, priv, _ := opsAgent(t)
	if a.ops.HostReport() != nil {
		t.Fatal("host report without a document")
	}
	raw := signOps(t, priv, protocol.OpsSettings{IssuedAt: time.Now().UTC(),
		Capabilities: protocol.OpsCapabilities{AppControl: true},
		AppControl:   &protocol.AppControlSettings{Mode: protocol.AppControlLearning},
		HostReport:   &protocol.HostReportSettings{Admins: true, Launches: true, IntervalMinutes: 5}})
	var signed protocol.SignedOpsSettings
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ops.Apply(context.Background(), signed); err != nil {
		t.Fatal(err)
	}
	if hr := a.ops.HostReport(); hr == nil || !hr.Admins || hr.IntervalMinutes != 5 {
		t.Fatalf("host report = %+v", hr)
	}
	// Learning compiles to no gate; the monitor records launches instead.
	if a.appMatcher() != nil {
		t.Fatal("learning installed a gate")
	}
	a.appParts()
	if st := a.appEnforcement(); st == nil || st.Method != protocol.EnforceNone {
		t.Fatalf("enforcement = %+v", st)
	}
}
