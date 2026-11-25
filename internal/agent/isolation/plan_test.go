package isolation

import (
	"testing"
)

// The isolation plan must keep the proxy the control plane connection will
// actually ride: a device that reaches the server through an environment or
// system proxy (so the explicit setting is empty and the caller resolves the
// effective proxy) would otherwise lose the control plane while isolated.
func TestControlPlaneTargetsCarryTheProxyTheConnectionRides(t *testing.T) {
	targets, err := ControlPlaneTargets("https://console.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Host != "console.example.com" || targets[0].Port != 443 ||
		targets[0].Why != "control plane" {
		t.Fatalf("targets = %+v", targets)
	}

	// The explicit setting, with or without a scheme.
	targets, err = ControlPlaneTargets("https://console.example.com:8443", "proxy.example:3128")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[1].Host != "proxy.example" || targets[1].Port != 3128 || targets[1].Why != "proxy" {
		t.Fatalf("targets = %+v", targets)
	}

	// The environment or system proxy resolved while the setting is empty
	// (the new path): the same rule must apply to it.
	targets, err = ControlPlaneTargets("https://console.example.com", "http://corp-proxy.example:8080")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[1].Host != "corp-proxy.example" || targets[1].Port != 8080 {
		t.Fatalf("targets = %+v", targets)
	}

	// "none" is a direct connection: no proxy target.
	targets, err = ControlPlaneTargets("https://console.example.com", "none")
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets = %+v, %v", targets, err)
	}

	// An unparseable proxy string with no host is dropped, not a failure.
	targets, err = ControlPlaneTargets("https://console.example.com", "http://")
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets = %+v, %v", targets, err)
	}
}
