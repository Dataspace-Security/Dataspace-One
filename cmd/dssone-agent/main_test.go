package main

import (
	"os"
	"strings"
	"testing"
)

// The wiring between enrolling and starting.
//
// Asserted by reading the source, which is the same technique and the same
// justification as TestRenewalBuildsTheClientBeforeItWritesToDisk in
// internal/agent: the behaviour of each piece is covered where it lives --
// config.Save and LoadFromDataDir have their own tests -- and what is left is
// whether these two functions call them. Exercising that properly would mean
// standing up a control plane inside a package main test.
//
// It is worth asserting at all because the defect it guards against is exactly
// the one this work fixed: enrollment knew the control plane's address and threw
// it away, so `run` demanded it again and a service definition had to carry a
// second copy. Mutation testing put it back and no test noticed.

func agentSource(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	return string(body)
}

// funcBody returns the text of a top-level function.
func funcBody(t *testing.T, source, signature string) string {
	t.Helper()
	start := strings.Index(source, signature)
	if start < 0 {
		t.Fatalf("%s has been renamed; this test needs updating", signature)
	}
	rest := source[start:]
	if end := strings.Index(rest[1:], "\nfunc "); end >= 0 {
		return rest[:end+1]
	}
	return rest
}

func TestEnrollingRemembersWhereItEnrolled(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runEnroll(")

	if !strings.Contains(body, "config.Save(") {
		t.Fatal("enrollment does not persist its configuration, so the agent forgets " +
			"the control plane's address and `run` cannot start without being told it " +
			"again — which means a service definition has to carry a second copy")
	}
	if !strings.Contains(body, "settings.ServerURL") {
		t.Error("enrollment persists a configuration without the server URL in it")
	}

	// Order matters: the identity first. A config pointing at a control plane we
	// hold no credential for makes `run` start, fail to authenticate, and report
	// a server problem for what is an incomplete enrollment.
	identity := strings.Index(body, "config.SaveIdentity(")
	settings := strings.Index(body, "config.Save(")
	if identity < 0 {
		t.Fatal("enrollment no longer saves an identity; this test needs updating")
	}
	if settings < identity {
		t.Error("the configuration is written before the identity")
	}
}

func TestRunningFallsBackToWhatEnrollmentWrote(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runAgent(")

	if !strings.Contains(body, "config.LoadFromDataDir(") {
		t.Fatal("`run` does not read the configuration enrollment wrote, so it cannot " +
			"start without -server and the installers' service definitions would have " +
			"to repeat it")
	}
}

// The installer is one command because an installer gets one unattended chance.
func TestInstallEnrolsAndRegistersTheService(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runInstall(")

	for _, want := range []string{"runEnroll(", "service.Install("} {
		if !strings.Contains(body, want) {
			t.Errorf("install does not call %s, so it leaves the machine half-deployed", want)
		}
	}
	// Re-runnable: an install that failed after enrolling has to be fixable by
	// running the same command again.
	if !strings.Contains(body, "config.LoadIdentity(") {
		t.Error("install does not check for an existing identity, so a retry after a " +
			"partial failure refuses instead of continuing")
	}
}

// Uninstalling leaves the identity unless asked. It is what lets a machine come
// back as itself rather than as a new device consuming a second licence seat.
func TestUninstallKeepsTheIdentityUnlessPurgeIsAsked(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runUninstall(")

	if !strings.Contains(body, "*purge") {
		t.Fatal("uninstall has no purge flag; this test needs updating")
	}
	remove := strings.Index(body, "os.RemoveAll(")
	guard := strings.Index(body, "if *purge")
	if remove < 0 {
		t.Fatal("uninstall cannot remove state at all; this test needs updating")
	}
	if guard < 0 || remove < guard {
		t.Error("uninstall deletes the agent's state unconditionally; a reinstall would " +
			"then enrol as a new device, taking a second licence seat and orphaning " +
			"the old device's history")
	}
}

// --- Certificate verification ---------------------------------------------
//
// config.InsecureSkipVerify promised, in its own comment, that "the agent
// refuses to start with it set outside a dev build". Nothing implemented it:
// "dev build" appeared nowhere else in the repository. A release binary would
// disable certificate verification because somebody typed a flag.
//
// It became stickier when enrollment learned to persist the agent's settings,
// so the flag now survives every restart without being restated.

func TestAReleaseBuildRefusesToSkipCertificateVerification(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })

	version = "1.4.2"
	err := refuseInsecureRelease(true)
	if err == nil {
		t.Fatal("a release build accepted -insecure; the comment on " +
			"config.InsecureSkipVerify has promised otherwise since it was written")
	}
	// The message has to say what it costs, or an operator works around it.
	for _, want := range []string{"enforcement", "certificate"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q: %v", want, err)
		}
	}
}

// A development build still allows it, or the whole local workflow -- and every
// instruction in docs/AGENT.md -- stops working.
func TestADevelopmentBuildStillAllowsIt(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })

	version = devVersion
	if err := refuseInsecureRelease(true); err != nil {
		t.Fatalf("a development build refused -insecure: %v", err)
	}
}

// And the guard does nothing at all when the flag is not set, on either build.
func TestTheGuardIsSilentWhenVerificationIsOn(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })

	for _, v := range []string{devVersion, "1.4.2"} {
		version = v
		if err := refuseInsecureRelease(false); err != nil {
			t.Errorf("version %s: %v", v, err)
		}
	}
}

// Both entry points are guarded. Guarding only `enroll` would leave `run`
// starting an already-enrolled agent with verification off, which is the state
// that actually persists.
func TestBothEnrollAndRunRefuseAnInsecureRelease(t *testing.T) {
	source := agentSource(t)

	for _, fn := range []string{"func runEnroll(", "func runAgent("} {
		if !strings.Contains(funcBody(t, source, fn), "refuseInsecureRelease(") {
			t.Errorf("%s does not check for an insecure release build", fn)
		}
	}
}

// Said on every start, not just the one where it was chosen. The operator who
// typed -insecure during a pilot is not the person reading the logs later.
func TestRunningInsecurelySaysSoEveryTime(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runAgent(")
	if !strings.Contains(body, "warnInsecure(") {
		t.Fatal("`run` does not warn about disabled certificate verification, so a " +
			"setting written once at enrollment is never mentioned again")
	}
}

// One string is enough to enrol: a code carries the control plane's address, so
// `install -token <code>` (and an MSI given only TOKEN) must work with no
// -server. The decoding itself is tested in internal/enrolcode; what is left is
// whether both commands call it before they insist on a server.
func TestInstallAndEnrollAcceptAnEnrolmentCodeAlone(t *testing.T) {
	for _, fn := range []string{"func runEnroll(", "func runInstall("} {
		body := funcBody(t, agentSource(t), fn)
		resolve := strings.Index(body, "enrolcode.Resolve(")
		if resolve < 0 {
			t.Errorf("%s never resolves an enrolment code, so a machine given only the code "+
				"is told -server is required", fn)
			continue
		}
		if need := strings.Index(body, `*server == ""`); need >= 0 && need < resolve {
			t.Errorf("%s demands -server before it has looked inside the code", fn)
		}
	}
}
