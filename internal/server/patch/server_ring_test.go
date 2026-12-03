package patch

import (
	"testing"
	"time"
)

func TestServerRingIsTaggedServersInsideItsWindow(t *testing.T) {
	n := NewDeployment{PackageID: "p", Name: "srv", RingMode: RingModeServers, WindowStart: "01:00", WindowEnd: "03:00", AdminOnly: true}
	if err := n.validate(); err != nil {
		t.Fatal(err)
	}
	if n.MaxConcurrent != 1 || len(n.Rings) != 1 || n.Rings[0].Groups[0] != ServerRingGroup {
		t.Fatalf("server ring = %+v concurrent %d", n.Rings, n.MaxConcurrent)
	}
	raised := NewDeployment{PackageID: "p", Name: "srv", RingMode: RingModeServers, WindowStart: "01:00", WindowEnd: "03:00", MaxConcurrent: 3, AdminOnly: true}
	if err := raised.validate(); err != nil || raised.MaxConcurrent != 3 {
		t.Fatalf("raised = %v %d", err, raised.MaxConcurrent)
	}
	missing := NewDeployment{PackageID: "p", Name: "srv", RingMode: RingModeServers, AdminOnly: true}
	if err := missing.validate(); err == nil {
		t.Fatal("a server ring without a window was accepted")
	}
	if ringFor(n.Rings, Endpoint{EndpointID: "laptop"}.ringGroups(), "laptop") != -1 {
		t.Fatal("a laptop joined the server ring")
	}
	if ringFor(n.Rings, Endpoint{EndpointID: "db", Server: true}.ringGroups(), "db") != 0 {
		t.Fatal("a tagged server was left out")
	}
	d := Deployment{NewDeployment: n}
	inside := time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)
	outside := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if d.windowHold(inside) || !d.windowHold(outside) {
		t.Fatal("the server window did not hold an install outside it")
	}
}
