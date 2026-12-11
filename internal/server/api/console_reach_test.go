package api_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Admin operations the server implements and the console cannot reach.
//
// `POST /api/v1/devices/{id}/revoke-certificates` was one. It is admin-gated,
// audited, demands a written reason, and docs/AGENT_PROTOCOL.md documents it as
// one of three distinct ways to take a device out of service -- and the console
// had no button for it. The only thing an administrator could reach was
// retirement, which blocks the machine id from enrolling and writes "retired"
// into the audit log.
//
// That last part is why this is worth a test rather than a ticket. Retirement
// demands a reason precisely because somebody later has to know what was
// believed at the time, and "retired: suspected key compromise" for a laptop
// that never left the building makes that record wrong. An unreachable
// operation does not stay unused; it gets substituted for.
//
// The check is deliberately coarse. It asks whether each mutating device route
// is called from somewhere in the console, not whether the button is in a
// sensible place -- that is a judgement no test makes. What it catches is the
// case that actually happened: a capability built end to end on one side of the
// wire and never wired up on the other.

// mutatingDeviceRoutes are the admin device operations the console is expected
// to expose. Listed rather than discovered because "expected to expose" is a
// product decision, not a fact about the code -- but a route added to the
// server and forgotten here is caught by TestEveryDeviceRouteIsAccountedFor
// below.
var mutatingDeviceRoutes = map[string][]string{
	"revoke-certificates": {"revokeDeviceCertificates"},
	"retire":              {"retireDevice"},
	"reinstate":           {"reinstateDevice"},
	// One route, two operations: POST pins a device to the pilot ring and
	// DELETE returns it to its derived one. Both are listed, because losing
	// either leaves a control an administrator can enter and not leave.
	"ring": {"pinDeviceRing", "unpinDeviceRing"},
	// Live ad-hoc query. Not admin-only like the others in this table --
	// investigatorOr403 opens it to the same roles that can triage an
	// incident -- but it is exactly the "built end to end on one side of the
	// wire" shape this test exists to catch either way.
	"query": {"queryDevice"},
	// Remote label-floor write, dispatched from Inventory.tsx's per-file
	// "Set floor…" select -- the console-dispatched side of
	// dssonectl label set/clear. Admin-only like retire/reinstate/ring above.
	"label": {"setDeviceLabel"},
	// An offline one-time exception code for a device that cannot reach the
	// server, from the device drawer's "Generate offline code".
	"exception-code": {"deviceExceptionCode"},
	// Remote agent removal, from the device drawer's danger action
	// (deviceActions.ts); admin-only, with a reason.
	"remove-agent": {"removeAgent"},
	// Update one device's agent now (DeviceAgentSecurity.tsx, through
	// agentUpdateApi): it installs the way the agent was installed.
	"agent-update":  {"deviceNow"},
	"agent-restart": {"restartAgent"},
}

func consoleSource(t *testing.T) string {
	t.Helper()

	var all strings.Builder
	for _, dir := range []string{
		"../../../web/console/src/pages",
		"../../../web/console/src/components",
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || strings.Contains(e.Name(), ".test.") {
				continue
			}
			body, err := os.ReadFile(dir + "/" + e.Name())
			if err != nil {
				t.Fatalf("read %s: %v", e.Name(), err)
			}
			all.Write(body)
		}
	}
	return all.String()
}

func TestEveryAdminDeviceOperationIsReachableFromTheConsole(t *testing.T) {
	src := consoleSource(t)

	for route, methods := range mutatingDeviceRoutes {
		for _, method := range methods {
			// The shared client (api.x) or a feature client (agentUpdateApi.x).
			if !strings.Contains(src, "api."+method+"(") && !strings.Contains(src, "Api."+method+"(") {
				t.Errorf("the server implements %s and no console page calls api.%s. "+
					"An operation an administrator cannot reach is one they substitute "+
					"something else for, and the audit log then records the wrong act.",
					route, method)
			}
		}
	}
}

// And the list above stays honest: a new mutating device route on the server
// has to be either exposed or deliberately listed.
func TestEveryDeviceRouteIsAccountedFor(t *testing.T) {
	body, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}

	// POST/DELETE routes under /api/v1/devices/{id}/... are operations, not reads.
	pattern := regexp.MustCompile(`"(?:POST|DELETE) /api/v1/devices/\{id\}/([a-z-]+)"`)
	for _, m := range pattern.FindAllStringSubmatch(string(body), -1) {
		if _, known := mutatingDeviceRoutes[m[1]]; !known {
			t.Errorf("the server has a device operation %q that this test does not "+
				"know about. Add it to mutatingDeviceRoutes with the console method "+
				"that calls it, or record here why the console does not expose it.", m[1])
		}
	}
}
