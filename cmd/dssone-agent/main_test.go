package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/doctor"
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

// The token goes straight after the command: `dssone-agent install dsone1.…`.
// The flag form stays, because the MSI and every earlier instruction use it.
func TestTheTokenCanFollowTheCommandOrBeAFlag(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		flagToken string
		wantToken string
		wantErr   bool
	}{
		{name: "right after the command", args: []string{"dsone1.abc"}, wantToken: "dsone1.abc"},
		{name: "then a flag", args: []string{"dsone1.abc", "-data-dir", "x"}, wantToken: "dsone1.abc"},
		{name: "as -token", args: []string{"-token", "dsone1.abc"}, flagToken: "dsone1.abc", wantToken: "dsone1.abc"},
		{name: "both, the same", args: []string{"dsone1.abc", "-token", "dsone1.abc"}, flagToken: "dsone1.abc", wantToken: "dsone1.abc"},
		{name: "both, different", args: []string{"dsone1.abc", "-token", "dsone1.zzz"}, flagToken: "dsone1.zzz", wantErr: true},
		{name: "no token at all", args: nil, wantToken: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			positional, _ := tokenArg(tc.args)
			got, err := settleToken(tc.flagToken, positional, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.wantToken {
				t.Errorf("token = %q, want %q", got, tc.wantToken)
			}
		})
	}
}

// A word after the token that is not a flag is a typo, and on a command that
// installs a system service it is refused rather than ignored.
func TestAStrayWordAfterTheTokenIsRefused(t *testing.T) {
	positional, rest := tokenArg([]string{"dsone1.abc", "oops"})
	if positional != "dsone1.abc" || len(rest) != 1 {
		t.Fatalf("positional = %q, rest = %v", positional, rest)
	}
	if _, err := settleToken("", positional, rest); err == nil {
		t.Fatal("a stray word was accepted")
	}
	// A flag first is never a token: `install -data-dir x <code>` is not guessed at.
	if p, _ := tokenArg([]string{"-data-dir", "x", "dsone1.abc"}); p != "" {
		t.Errorf("took %q as the token from after a flag", p)
	}
}

// Both commands must actually use the helpers; the helpers alone prove nothing.
func TestInstallAndEnrollReadTheTokenFromAfterTheCommand(t *testing.T) {
	for _, fn := range []string{"func runEnroll(", "func runInstall("} {
		body := funcBody(t, agentSource(t), fn)
		if !strings.Contains(body, "tokenArg(args)") || !strings.Contains(body, "settleToken(") {
			t.Errorf("%s does not read a token that follows the command", fn)
		}
	}
}

// --- Per-user install -------------------------------------------------------

// install -user enrols remembering the mode (so every heartbeat reports it),
// registers for the user rather than as a service, and keeps state where the
// user can write it.
func TestInstallForTheUserIsCarriedThrough(t *testing.T) {
	src := agentSource(t)
	install := funcBody(t, src, "func runInstall(")
	for _, want := range []string{`"-user=%t", *userMode`, "User: *userMode", "installDataDir(*userMode)"} {
		if !strings.Contains(install, want) {
			t.Errorf("install does not carry -user through: missing %s", want)
		}
	}
	enroll := funcBody(t, src, "func runEnroll(")
	if !strings.Contains(enroll, "settings.UserMode = *userMode") {
		t.Error("enroll does not save the per-user mode, so the console never learns of it")
	}
	uninstall := funcBody(t, src, "func runUninstall(")
	if !strings.Contains(uninstall, "service.UninstallUser(") {
		t.Error("uninstall -user does not remove the per-user registration")
	}
}

// A per-user agent starts at every sign-in, so run has to refuse a second copy
// on the same state, and take the lock before the agent touches it.
func TestRunTakesTheInstanceLockBeforeStarting(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runAgent(")
	lock := strings.Index(body, "instance.AcquireWait(")
	start := strings.Index(body, "agent.New(")
	if lock < 0 || start < 0 || lock > start {
		t.Error("run does not take the instance lock before creating the agent")
	}
	if !strings.Contains(body, "instance.ErrRunning") {
		t.Error("run does not say another agent is running")
	}
}

// A system install keeps the state an older system install enrolled into
// (moving it would enrol a second device), but never takes over a per-user
// agent's state; a per-user install always uses the user's own directory.
func TestInstallDataDirKeepsLegacyStateButNotAPerUserAgents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows always uses ProgramData for a system install")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	legacy := config.UserDataDir()

	if got := installDataDir(true); got != legacy {
		t.Errorf("per-user install uses %q, want %q", got, legacy)
	}
	if got := installDataDir(false); got != config.SystemDataDir() {
		t.Errorf("a fresh system install uses %q, want %q", got, config.SystemDataDir())
	}

	enrol := func(user bool) {
		t.Helper()
		if err := os.MkdirAll(legacy, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(config.IdentityPath(legacy), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		c := config.Default()
		c.ServerURL, c.DataDir, c.UserMode = "https://x.example:8443", legacy, user
		if err := config.Save(legacy, c); err != nil {
			t.Fatal(err)
		}
	}
	enrol(false)
	if got := installDataDir(false); got != legacy {
		t.Errorf("a system install over an older one uses %q, want the existing %q", got, legacy)
	}
	enrol(true)
	if got := installDataDir(false); got != config.SystemDataDir() {
		t.Errorf("a system install took over a per-user agent's state at %q", got)
	}
}

// Reusing an identity skips enrolment, so install has to correct the recorded
// mode itself, or the heartbeat keeps reporting how the agent was first
// installed.
func TestReinstallRecordsTheCurrentMode(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.ServerURL, c.DataDir, c.UserMode = "https://x.example:8443", dir, true
	if err := config.Save(dir, c); err != nil {
		t.Fatal(err)
	}
	for _, user := range []bool{false, true} {
		if err := recordUserMode(dir, user); err != nil {
			t.Fatal(err)
		}
		if got := config.UserModeIn(dir); got != user {
			t.Errorf("after install with -user=%t the settings say user_mode=%t", user, got)
		}
	}
	if err := recordUserMode(t.TempDir(), true); err != nil {
		t.Errorf("a directory without settings: %v", err)
	}
}

func TestUninstallLooksWhereInstallPutTheState(t *testing.T) {
	body := funcBody(t, agentSource(t), "func runUninstall(")
	if !strings.Contains(body, "installDataDir(*userMode)") {
		t.Error("uninstall does not default to install's directory, so -purge can delete a per-user agent's state")
	}
}

func TestDoctorExitStaysQuietOnlyWhenEveryLineIsClear(t *testing.T) {
	clear := []doctor.Finding{{State: doctor.StateOK}, {State: doctor.StateFixed}}
	if doctorExit(clear) != 0 {
		t.Fatal("ok and fixed should exit 0")
	}
	for _, state := range []string{doctor.StateAttention, doctor.StateFailed} {
		if doctorExit([]doctor.Finding{{State: state}}) != 1 {
			t.Fatalf("%s should exit 1", state)
		}
	}
}

func TestDoctorIsACommandAndDoesNotInventACertificate(t *testing.T) {
	source := agentSource(t)
	if !strings.Contains(source, `case "doctor":`) {
		t.Fatal("doctor is not a command")
	}
	body := funcBody(t, source, "func runDoctor(")
	if strings.Contains(body, "Issue") || strings.Contains(body, "SetSystemTime") {
		t.Fatal("doctor must not issue a certificate or set the clock")
	}
	if !strings.Contains(body, "doctor.Examine") || !strings.Contains(body, "Fix:") {
		t.Fatal("doctor does not call Examine with -fix")
	}
}
