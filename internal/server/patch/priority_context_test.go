package patch

import "testing"

func TestContextualPriorityParts(t *testing.T) {
	// No context: the base score unchanged.
	if got, f := ContextualPriority(40, ExposureContext{}); got != 40 || f.Base != 40 || f.InternetFacing != 0 || f.DeployRisk != 0 {
		t.Fatalf("no context = %d %+v", got, f)
	}
	// One internet-facing device out of 400 still earns half the part.
	got, f := ContextualPriority(40, ExposureContext{Missing: 400, InternetFacing: 1})
	if got != 45 || f.InternetFacing != 5 {
		t.Fatalf("one of many = %d %+v", got, f)
	}
	// Every part at its ceiling, and a rising EPSS past the full rise.
	rise := 0.25
	got, f = ContextualPriority(90, ExposureContext{Missing: 2, InternetFacing: 2, Sensitive: 2, EPSSDelta30d: &rise})
	if got != 100 || f.InternetFacing != 10 || f.Sensitive != 8 || f.Trend != 7 {
		t.Fatalf("ceilings = %d %+v", got, f)
	}
	// A falling EPSS adds nothing.
	fall := -0.2
	if _, f := ContextualPriority(10, ExposureContext{EPSSDelta30d: &fall}); f.Trend != 0 {
		t.Fatalf("falling trend = %+v", f)
	}
	// Deployment risk needs five finished installs before it counts.
	if _, f := ContextualPriority(50, ExposureContext{Installs: 4, Failures: 4}); f.DeployRisk != 0 || f.FailureRate != 0 {
		t.Fatalf("too few installs = %+v", f)
	}
	got, f = ContextualPriority(50, ExposureContext{Installs: 10, Failures: 4})
	if got != 48 || f.DeployRisk != 2 || f.FailureRate != 0.4 || !HighDeploymentRisk(f) {
		t.Fatalf("deploy risk = %d %+v", got, f)
	}
	// Never below zero.
	if got, _ := ContextualPriority(1, ExposureContext{Installs: 10, Failures: 10}); got != 0 {
		t.Fatalf("floor = %d", got)
	}
}
