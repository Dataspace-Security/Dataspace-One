package scripts

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// F5: the delivery half of the script library -- which device gets a job,
// what its answer means, and how a run is counted -- tested without a
// database.

func answer(t *testing.T, r protocol.ScriptResult) protocol.CommandResult {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.CommandResult{Result: b}
}

func TestSettleRunMode(t *testing.T) {
	cases := []struct {
		name string
		step *protocol.ScriptStep
		want string
	}{
		{"exit 0", &protocol.ScriptStep{ExitCode: 0, DurationMs: 5}, store.ScriptOutcomeOK},
		{"exit 3", &protocol.ScriptStep{ExitCode: 3}, store.ScriptOutcomeFailed},
		{"exit 0 with an error is not success", &protocol.ScriptStep{ExitCode: 0, Error: "interpreter missing"}, store.ScriptOutcomeFailed},
		{"timed out", &protocol.ScriptStep{TimedOut: true, ExitCode: -1}, store.ScriptOutcomeTimedOut},
		{"no step", nil, store.ScriptOutcomeFailed},
	}
	for _, c := range cases {
		got := Settle(protocol.ScriptModeRun, answer(t, protocol.ScriptResult{Script: c.step}))
		if got.Outcome != c.want {
			t.Errorf("%s: outcome %q, want %q", c.name, got.Outcome, c.want)
		}
		if c.step != nil && (got.ExitCode == nil || *got.ExitCode != c.step.ExitCode) {
			t.Errorf("%s: exit code %v", c.name, got.ExitCode)
		}
	}
}

func TestSettleDetectFix(t *testing.T) {
	detect := func(code int) *protocol.ScriptStep { return &protocol.ScriptStep{ExitCode: code, DurationMs: 10} }
	cases := []struct {
		name string
		mode string
		res  protocol.ScriptResult
		want string
	}{
		{"compliant", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(protocol.DetectCompliant)}, store.ScriptOutcomeCompliant},
		{"fixed", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix), Fix: &protocol.ScriptStep{ExitCode: 0}}, store.ScriptOutcomeFixed},
		{"fix failed", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix), Fix: &protocol.ScriptStep{ExitCode: 2, Error: "denied"}}, store.ScriptOutcomeFixFailed},
		{"fix missing", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix)}, store.ScriptOutcomeFixFailed},
		{"fix timed out", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix), Fix: &protocol.ScriptStep{TimedOut: true}}, store.ScriptOutcomeTimedOut},
		{"detect outside the contract", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: detect(7)}, store.ScriptOutcomeDetectFailed},
		{"detect error", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: &protocol.ScriptStep{Error: "no shell"}}, store.ScriptOutcomeDetectFailed},
		{"detect timed out", protocol.ScriptModeDetectFix, protocol.ScriptResult{Detect: &protocol.ScriptStep{TimedOut: true}}, store.ScriptOutcomeTimedOut},
		{"detect missing", protocol.ScriptModeDetectFix, protocol.ScriptResult{}, store.ScriptOutcomeDetectFailed},
		{"dry run needs fix", protocol.ScriptModeDryRun, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix)}, store.ScriptOutcomeWouldFix},
		// A dry run must never be counted as fixed, even if a fix step
		// somehow came back.
		{"dry run ignores a fix", protocol.ScriptModeDryRun, protocol.ScriptResult{Detect: detect(protocol.DetectNeedsFix), Fix: &protocol.ScriptStep{}}, store.ScriptOutcomeWouldFix},
		{"unknown mode", "sideways", protocol.ScriptResult{Detect: detect(0)}, store.ScriptOutcomeFailed},
	}
	for _, c := range cases {
		got := Settle(c.mode, answer(t, c.res))
		if got.Outcome != c.want {
			t.Errorf("%s: outcome %q, want %q (%s)", c.name, got.Outcome, c.want, got.Error)
		}
	}

	// Durations add up across the steps; truncation from any step shows.
	got := Settle(protocol.ScriptModeDetectFix, answer(t, protocol.ScriptResult{
		Detect: &protocol.ScriptStep{ExitCode: 1, DurationMs: 10},
		Fix:    &protocol.ScriptStep{ExitCode: 0, DurationMs: 32, Truncated: true},
	}))
	if got.DurationMs == nil || *got.DurationMs != 42 || !got.Truncated || got.DetectExit == nil || *got.DetectExit != 1 {
		t.Fatalf("totals: %+v", got)
	}
}

// A refusal is the agent declining the job (bad signature, scripts off), not
// the script failing; an unreadable answer is a failure with a plain reason.
func TestSettleRefusalAndGarbage(t *testing.T) {
	got := Settle(protocol.ScriptModeRun, protocol.CommandResult{Error: strings.Repeat("é", 3000)})
	if got.Outcome != store.ScriptOutcomeRefused || len(got.Error) > 2000 || !utf8.ValidString(got.Error) {
		t.Fatalf("refusal: %q len %d", got.Outcome, len(got.Error))
	}
	got = Settle(protocol.ScriptModeRun, protocol.CommandResult{Result: []byte("{not json")})
	if got.Outcome != store.ScriptOutcomeFailed || got.Error == "" {
		t.Fatalf("garbage: %+v", got)
	}
}

func TestSummaryCountsEveryOutcome(t *testing.T) {
	run := store.ScriptRun{Counts: map[string]int{
		store.ScriptOutcomeQueued: 2, store.ScriptOutcomeOK: 1, store.ScriptOutcomeCompliant: 3,
		store.ScriptOutcomeWouldFix: 1, store.ScriptOutcomeFixed: 4, store.ScriptOutcomeSkipped: 5,
		store.ScriptOutcomeFailed: 1, store.ScriptOutcomeTimedOut: 1, store.ScriptOutcomeRefused: 1,
		store.ScriptOutcomeExpired: 1, store.ScriptOutcomeFixFailed: 1, store.ScriptOutcomeDetectFailed: 1,
	}}
	s := SummaryOf(run)
	if s.Pending != 2 || s.Succeeded != 1 || s.Compliant != 3 || s.WouldFix != 1 || s.Fixed != 4 ||
		s.Skipped != 5 || s.Failed != 6 || s.Done {
		t.Fatalf("summary %+v", s)
	}
	delete(run.Counts, store.ScriptOutcomeQueued)
	if !SummaryOf(run).Done {
		t.Fatal("not done with nothing pending")
	}
}

func TestSkipReasonMatchesShellToPlatform(t *testing.T) {
	win := store.ScriptTargetDevice{OS: "windows"}
	mac := store.ScriptTargetDevice{OS: "darwin"}
	linux := store.ScriptTargetDevice{OS: "linux"}
	none := store.ScriptSettings{}
	cases := []struct {
		name  string
		d     store.ScriptTargetDevice
		shell string
		set   store.ScriptSettings
		skip  bool
	}{
		{"powershell on windows", win, protocol.ShellPowerShell, none, false},
		{"powershell on linux", linux, protocol.ShellPowerShell, none, true},
		{"bash on windows", win, protocol.ShellBash, none, true},
		{"bash on linux", linux, protocol.ShellBash, none, false},
		{"zsh on mac", mac, protocol.ShellZsh, none, false},
		{"retired", store.ScriptTargetDevice{OS: "linux", Retired: true}, protocol.ShellBash, none, true},
		{"per-user install, not allowed", store.ScriptTargetDevice{OS: "linux", UserMode: true}, protocol.ShellBash, none, true},
		{"per-user install, allowed", store.ScriptTargetDevice{OS: "linux", UserMode: true}, protocol.ShellBash, store.ScriptSettings{AllowUserInstalls: true}, false},
	}
	for _, c := range cases {
		if got := skipReason(c.d, c.shell, c.set); (got != "") != c.skip {
			t.Errorf("%s: skip reason %q", c.name, got)
		}
	}
}

func TestCheckReasonBounds(t *testing.T) {
	if _, err := CheckReason("  "); err == nil {
		t.Fatal("blank reason accepted")
	}
	if _, err := CheckReason(strings.Repeat("x", MaxReasonLen+1)); err == nil {
		t.Fatal("overlong reason accepted")
	}
	ok := strings.Repeat("y", MinReasonLen)
	if got, err := CheckReason("  " + ok + "  "); err != nil || got != ok {
		t.Fatalf("trimmed reason: %q %v", got, err)
	}
}
