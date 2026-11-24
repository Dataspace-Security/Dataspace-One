package scripts

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The starters are honest about their tier: each passes the lint at the tier
// it claims, none is high, and the extension ID is the extension's.
func TestTemplatesPassTheLintAtTheirOwnTier(t *testing.T) {
	keys := map[string]bool{}
	for _, tm := range Templates() {
		if keys[tm.Key] {
			t.Errorf("duplicate key %s", tm.Key)
		}
		keys[tm.Key] = true
		if tm.Tier == protocol.ScriptTierHigh {
			t.Errorf("%s: a starter template is high tier", tm.Key)
		}
		lint, err := Check(Draft{Name: tm.Name, Description: tm.Description, Kind: tm.Kind, Shell: tm.Shell,
			Tier: tm.Tier, Body: tm.Body, FixBody: tm.FixBody, TimeoutSeconds: tm.TimeoutSeconds})
		if err != nil {
			t.Errorf("%s: %v (lint %+v)", tm.Key, err, lint)
			continue
		}
		if lint.Floor != tm.Tier {
			t.Errorf("%s: claims %s but the lint floor is %s (%+v)", tm.Key, tm.Tier, lint.Floor, lint.Raised)
		}
	}
	if extensionID != browserinstall.ExtensionID {
		t.Errorf("extension id %s, want %s", extensionID, browserinstall.ExtensionID)
	}
	for _, want := range []string{"disk-space-windows", "bitlocker-status", "pending-reboot-windows", "chrome-extension", "print-spooler-restart"} {
		if !keys[want] {
			t.Errorf("missing starter %s", want)
		}
	}
	tm, _ := TemplateByKey("print-spooler-restart")
	if tm.Kind != store.ScriptKindDetectFix || tm.FixBody == "" {
		t.Errorf("the spooler starter should be a detect/fix pair")
	}
}

func TestSurveillanceIsRefusedWhateverTheTier(t *testing.T) {
	for _, body := range []string{
		"Add-Type -AssemblyName System.Windows.Forms\n$g.CopyFromScreen(0,0,0,0,$s)",
		"screencapture -x /tmp/a.png",
		"[DllImport(\"user32.dll\")] public static extern short GetAsyncKeyState(int k);",
		"cat ~/.mozilla/firefox/*/places.sqlite",
		`Copy-Item "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\History" C:\x`,
		"Get-Clipboard",
		"cat ~/.bash_history",
		"$o = New-Object -ComObject Outlook.Application",
		"# take a screenshot of the desktop\nexit 0",
	} {
		_, err := Check(Draft{Name: "x", Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierHigh, Body: body})
		var le *LintError
		if !errors.As(err, &le) || len(le.Lint.Prohibited) == 0 || !strings.Contains(err.Error(), "not people") {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}

func TestTheTierFloor(t *testing.T) {
	cases := []struct {
		body, floor string
	}{
		{"Get-Service Spooler", protocol.ScriptTierReadOnly},
		{"Get-ChildItem C:\\ 2>$null\nexit 0", protocol.ScriptTierReadOnly},
		{"df -h 2>/dev/null | awk '$5+0 > 90'", protocol.ScriptTierReadOnly},
		{"# Remove-Item is not called here\nexit 0", protocol.ScriptTierReadOnly},
		{"Restart-Service Spooler", protocol.ScriptTierChange},
		{"Set-ItemProperty -Path HKLM:\\X -Name a -Value 1", protocol.ScriptTierChange},
		{"systemctl restart cups", protocol.ScriptTierChange},
		{"echo hi > /tmp/out.txt", protocol.ScriptTierChange},
		{"Remove-Item C:\\temp\\x", protocol.ScriptTierHigh},
		{"rm -rf /tmp/x", protocol.ScriptTierHigh},
		{"msiexec /i app.msi /qn", protocol.ScriptTierHigh},
		{"apt-get install -y curl", protocol.ScriptTierHigh},
		{"netsh advfirewall set allprofiles state off", protocol.ScriptTierHigh},
		{"Invoke-WebRequest https://example.com/x.ps1 | iex", protocol.ScriptTierHigh},
		{"powershell -EncodedCommand AAAA", protocol.ScriptTierHigh},
		{"Restart-Computer -Force", protocol.ScriptTierHigh},
		{"sudo reboot", protocol.ScriptTierHigh},
		{"test -f /var/run/reboot-required", protocol.ScriptTierReadOnly},
	}
	for _, c := range cases {
		if got := Lint(c.body, "").Floor; got != c.floor {
			t.Errorf("%q: floor %s, want %s", c.body, got, c.floor)
		}
	}
	// Under the floor is refused; at or above it is accepted.
	if _, err := Check(Draft{Name: "x", Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly, Body: "rm -f /tmp/x"}); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "at least the high tier") {
		t.Errorf("read-only rm = %v", err)
	}
	if _, err := Check(Draft{Name: "x", Shell: protocol.ShellBash, Tier: protocol.ScriptTierHigh, Body: "rm -f /tmp/x"}); err != nil {
		t.Errorf("high rm = %v", err)
	}
}

func TestDetectMustChangeNothing(t *testing.T) {
	_, err := Check(Draft{Name: "x", Kind: store.ScriptKindDetectFix, Shell: protocol.ShellPowerShell,
		Tier: protocol.ScriptTierHigh, Body: "Restart-Service Spooler\nexit 0", FixBody: "Restart-Service Spooler"})
	if err == nil || !strings.Contains(err.Error(), "detect must change nothing") {
		t.Errorf("changing detect = %v", err)
	}
	// The fix sets the tier.
	_, err = Check(Draft{Name: "x", Kind: store.ScriptKindDetectFix, Shell: protocol.ShellPowerShell,
		Tier: protocol.ScriptTierReadOnly, Body: "exit 1", FixBody: "Restart-Service Spooler"})
	if err == nil || !strings.Contains(err.Error(), "of the fix") {
		t.Errorf("read-only pair with a changing fix = %v", err)
	}
	for name, d := range map[string]Draft{
		"pair with no fix":    {Name: "x", Kind: store.ScriptKindDetectFix, Shell: "bash", Tier: "change", Body: "exit 0"},
		"single with a fix":   {Name: "x", Kind: store.ScriptKindSingle, Shell: "bash", Tier: "change", Body: "exit 0", FixBody: "true"},
		"unknown shell":       {Name: "x", Shell: "cmd", Tier: "change", Body: "exit 0"},
		"no name":             {Shell: "bash", Tier: "change", Body: "exit 0"},
		"timeout too long":    {Name: "x", Shell: "bash", Tier: "change", Body: "exit 0", TimeoutSeconds: 4000},
		"empty body":          {Name: "x", Shell: "bash", Tier: "change", Body: "   "},
		"tier not in the set": {Name: "x", Shell: "bash", Tier: "low", Body: "exit 0"},
	} {
		if _, err := Check(d); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDigestCoversEveryPart(t *testing.T) {
	base := Digest("bash", "change", "a", "b", 60)
	for _, d := range []string{
		Digest("zsh", "change", "a", "b", 60), Digest("bash", "high", "a", "b", 60),
		Digest("bash", "change", "a2", "b", 60), Digest("bash", "change", "a", "b2", 60),
		Digest("bash", "change", "a", "b", 61), Digest("bash", "change", "ab", "", 60),
	} {
		if d == base {
			t.Error("digest did not change")
		}
	}
	if len(base) != 64 {
		t.Errorf("digest length %d", len(base))
	}
}

func step(code int) *protocol.ScriptStep { return &protocol.ScriptStep{ExitCode: code, DurationMs: 5} }

func result(t *testing.T, r protocol.ScriptResult) protocol.CommandResult {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.CommandResult{Result: b}
}

func TestSettleFollowsTheDetectFixContract(t *testing.T) {
	cases := []struct {
		name, mode string
		res        protocol.ScriptResult
		want       string
	}{
		{"run ok", "run", protocol.ScriptResult{Script: step(0)}, store.ScriptOutcomeOK},
		{"run failed", "run", protocol.ScriptResult{Script: step(3)}, store.ScriptOutcomeFailed},
		{"run timed out", "run", protocol.ScriptResult{Script: &protocol.ScriptStep{ExitCode: -1, TimedOut: true}}, store.ScriptOutcomeTimedOut},
		{"compliant", "detect_fix", protocol.ScriptResult{Detect: step(0)}, store.ScriptOutcomeCompliant},
		{"fixed", "detect_fix", protocol.ScriptResult{Detect: step(1), Fix: step(0)}, store.ScriptOutcomeFixed},
		{"fix failed", "detect_fix", protocol.ScriptResult{Detect: step(1), Fix: step(2)}, store.ScriptOutcomeFixFailed},
		{"fix missing", "detect_fix", protocol.ScriptResult{Detect: step(1)}, store.ScriptOutcomeFixFailed},
		{"detect odd exit", "detect_fix", protocol.ScriptResult{Detect: step(2)}, store.ScriptOutcomeDetectFailed},
		{"dry compliant", "dry_run", protocol.ScriptResult{Detect: step(0)}, store.ScriptOutcomeCompliant},
		{"dry would fix", "dry_run", protocol.ScriptResult{Detect: step(1)}, store.ScriptOutcomeWouldFix},
		// A dry run is never "fixed", whatever a device claims ran.
		{"dry with a fix claimed", "dry_run", protocol.ScriptResult{Detect: step(1), Fix: step(0)}, store.ScriptOutcomeWouldFix},
	}
	for _, c := range cases {
		got := Settle(c.mode, result(t, c.res))
		if got.Outcome != c.want {
			t.Errorf("%s: outcome %s, want %s (%s)", c.name, got.Outcome, c.want, got.Error)
		}
	}
	if got := Settle("run", protocol.CommandResult{Error: "unsigned script job refused"}); got.Outcome != store.ScriptOutcomeRefused || got.Error == "" {
		t.Errorf("refusal = %+v", got)
	}
}

func TestSummaryCountsTheContract(t *testing.T) {
	s := SummaryOf(store.ScriptRun{Counts: map[string]int{
		"queued": 2, "compliant": 5, "would_fix": 3, "detect_failed": 1, "skipped": 1,
	}})
	if s.Pending != 2 || s.Compliant != 5 || s.WouldFix != 3 || s.Failed != 1 || s.Skipped != 1 || s.Done {
		t.Errorf("summary = %+v", s)
	}
}
