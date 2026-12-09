package agent

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
)

func TestAppLaunchEvent(t *testing.T) {
	a, _, _ := opsAgent(t)
	ev := a.appLaunchEvent(appcontrol.Hit{RuleID: "r", Match: "name", Path: "/usr/bin/nc"}, 1, true)
	if ev.Channel != "app_launch" || ev.Verdict.Action != "block" || !ev.Verdict.Enforced || ev.Object.Path != "/usr/bin/nc" || ev.DeviceID != opsDevice {
		t.Fatalf("event = %+v", ev)
	}
	if ev := a.appLaunchEvent(appcontrol.Hit{Path: "/x"}, 1, false); ev.Verdict.Action != "log" || ev.Verdict.Enforced {
		t.Fatalf("audit event = %+v", ev.Verdict)
	}
	if a.appMatcher() != nil {
		t.Fatal("a matcher with no ops document")
	}
}
