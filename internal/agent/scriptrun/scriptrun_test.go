//go:build !windows

package scriptrun

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

type harness struct {
	t    *testing.T
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	r    *Runner
	n    int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &harness{t: t, pub: pub, priv: priv, r: &Runner{
		DataDir: t.TempDir(), DeviceID: "dev-1", Pinned: pub,
		Environ: func() []string { return []string{"AGENT_SECRET=hunter2", "PATH=/nowhere"} },
	}}
}

func (h *harness) job(mode, body, fix string) protocol.ScriptJob {
	now := time.Now()
	h.n++
	return protocol.ScriptJob{
		TenantID: "t", DeviceID: "dev-1", RunID: fmt.Sprintf("run-%d", h.n),
		ScriptID: "s", Version: 1, Name: "test", Shell: protocol.ShellBash, Tier: protocol.ScriptTierChange,
		Mode: mode, Body: body, FixBody: fix, TimeoutSeconds: 5, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func (h *harness) sign(j protocol.ScriptJob, key ed25519.PrivateKey) json.RawMessage {
	h.t.Helper()
	signed, err := protocol.SignScriptJob(j, func(b []byte) []byte { return ed25519.Sign(key, b) })
	if err != nil {
		h.t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	return raw
}

func (h *harness) run(j protocol.ScriptJob) protocol.ScriptResult {
	h.t.Helper()
	job, err := h.r.Open(h.sign(j, h.priv))
	if err != nil {
		h.t.Fatalf("open: %v", err)
	}
	if err := h.r.Claim(job); err != nil {
		h.t.Fatalf("claim: %v", err)
	}
	return h.r.Run(context.Background(), job)
}

func TestOnlyASignedJobForThisDeviceRunsAndOnlyOnce(t *testing.T) {
	h := newHarness(t)
	j := h.job(protocol.ScriptModeRun, "exit 0", "")

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := h.r.Open(h.sign(j, other)); !errors.Is(err, protocol.ErrScriptSignature) {
		t.Errorf("foreign key = %v", err)
	}
	if _, err := h.r.Open(json.RawMessage(`{"payload":"e30=","signature":""}`)); err == nil {
		t.Error("unsigned job opened")
	}
	elsewhere := j
	elsewhere.DeviceID = "dev-2"
	if _, err := h.r.Open(h.sign(elsewhere, h.priv)); err == nil {
		t.Error("another device's job opened")
	}
	stale := j
	stale.IssuedAt, stale.ExpiresAt = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	if _, err := h.r.Open(h.sign(stale, h.priv)); !errors.Is(err, protocol.ErrScriptExpired) {
		t.Errorf("expired job = %v", err)
	}
	ps := j
	ps.Shell = protocol.ShellPowerShell
	if _, err := h.r.Open(h.sign(ps, h.priv)); !errors.Is(err, ErrShell) {
		t.Errorf("powershell off windows = %v", err)
	}

	if res := h.run(j); res.Script == nil || res.Script.ExitCode != 0 {
		t.Fatalf("first run = %+v", res.Script)
	}
	if _, err := h.r.Open(h.sign(j, h.priv)); !errors.Is(err, ErrReplay) {
		t.Errorf("replay = %v", err)
	}
	// The ledger survives a restart of the agent.
	again := &Runner{DataDir: h.r.DataDir, DeviceID: "dev-1", Pinned: h.pub}
	if _, err := again.Open(h.sign(j, h.priv)); !errors.Is(err, ErrReplay) {
		t.Errorf("replay after restart = %v", err)
	}
}

func TestPerUserInstallRunsNothingUnlessAllowed(t *testing.T) {
	h := newHarness(t)
	h.r.UserMode = true
	j := h.job(protocol.ScriptModeRun, "exit 0", "")
	if _, err := h.r.Open(h.sign(j, h.priv)); !errors.Is(err, ErrUserInstall) {
		t.Errorf("per-user install = %v", err)
	}
	j.AllowUserInstall = true
	if _, err := h.r.Open(h.sign(j, h.priv)); err != nil {
		t.Errorf("allowed per-user install = %v", err)
	}
}

func TestScriptRunsWithAMinimalEnvironmentInTheDataDir(t *testing.T) {
	h := newHarness(t)
	res := h.run(h.job(protocol.ScriptModeRun, `echo "home=$HOME"; echo "secret=${AGENT_SECRET:-none}"; pwd; echo oops >&2; exit 3`, ""))
	st := res.Script
	if st == nil || st.ExitCode != 3 || st.Error != "" {
		t.Fatalf("step = %+v", st)
	}
	if !strings.Contains(st.Stdout, "secret=none") {
		t.Errorf("the agent's environment leaked: %q", st.Stdout)
	}
	if !strings.Contains(st.Stdout, "home="+h.r.DataDir) || !strings.Contains(st.Stdout, h.r.DataDir+"/scripts/run-") {
		t.Errorf("not in the data dir: %q", st.Stdout)
	}
	if strings.TrimSpace(st.Stderr) != "oops" {
		t.Errorf("stderr = %q", st.Stderr)
	}
	// The working directory is gone afterwards.
	entries, _ := os.ReadDir(h.r.DataDir + "/scripts")
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("working directory %s left behind", e.Name())
		}
	}
}

func TestOutputIsCapped(t *testing.T) {
	h := newHarness(t)
	res := h.run(h.job(protocol.ScriptModeRun, `head -c 100000 /dev/zero | tr '\0' 'a'; exit 0`, ""))
	st := res.Script
	if st == nil || !st.Truncated || len(st.Stdout) != protocol.ScriptStdoutCap || st.ExitCode != 0 {
		t.Fatalf("truncated=%v len=%d exit=%d", st.Truncated, len(st.Stdout), st.ExitCode)
	}
}

func TestATimeoutStopsTheScriptAndWhatItStarted(t *testing.T) {
	h := newHarness(t)
	start := time.Now()
	res := h.run(h.job(protocol.ScriptModeRun, "sleep 60 & sleep 60; wait", ""))
	if res.Script == nil || !res.Script.TimedOut || res.Script.ExitCode != -1 {
		t.Fatalf("step = %+v", res.Script)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestFixRunsOnlyWhereDetectSaysSo(t *testing.T) {
	h := newHarness(t)
	marker := h.r.DataDir + "/fixed"
	fix := "echo fixed > " + marker + "; exit 0"

	res := h.run(h.job(protocol.ScriptModeDetectFix, "exit 0", fix))
	if res.Detect.ExitCode != 0 || res.Fix != nil {
		t.Errorf("compliant device ran fix: %+v", res)
	}
	res = h.run(h.job(protocol.ScriptModeDetectFix, "exit 2", fix))
	if res.Fix != nil {
		t.Errorf("detect exit 2 ran fix")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("fix ran")
	}

	j := h.job(protocol.ScriptModeDetectFix, "exit 1", fix)
	j.RunID = "needs-fix"
	res = h.run(j)
	if res.Detect.ExitCode != 1 || res.Fix == nil || res.Fix.ExitCode != 0 {
		t.Fatalf("needs fix = %+v / %+v", res.Detect, res.Fix)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("fix did not run")
	}
	os.Remove(marker)

	// A dry run carries no fix and runs detect alone.
	dry := h.job(protocol.ScriptModeDryRun, "exit 1", "")
	res = h.run(dry)
	if res.Detect.ExitCode != 1 || res.Fix != nil {
		t.Errorf("dry run = %+v", res)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a dry run changed something")
	}
}

func TestWindowsRunsPowerShellByFullPathWithBypassForSignedJobs(t *testing.T) {
	r := &Runner{GOOS: "windows", Environ: func() []string { return []string{`SystemRoot=D:\Win`, "PATH=C:\\evil"} }}
	exe, args, err := r.command(protocol.ShellPowerShell, `C:\x\script.ps1`)
	if err != nil {
		t.Fatal(err)
	}
	if exe != `D:\Win\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("exe = %s", exe)
	}
	if got := strings.Join(args, " "); got != `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\x\script.ps1` {
		t.Errorf("args = %s", got)
	}
	if _, _, err := r.command(protocol.ShellBash, "x"); !errors.Is(err, ErrShell) {
		t.Errorf("bash on windows = %v", err)
	}
	env := strings.Join(r.Env(`C:\data\scripts\run-1`), "\n")
	if strings.Contains(env, "evil") || !strings.Contains(env, `TEMP=C:\data\scripts\run-1`) {
		t.Errorf("env = %s", env)
	}
}

func TestCappedKeepsValidUTF8(t *testing.T) {
	c := &capped{max: 4}
	c.Write([]byte("ab\xe2\x82\xac")) // "ab€" is 5 bytes; the cap cuts the euro sign
	if got := c.String(); got != "ab" || !c.truncated {
		t.Errorf("got %q truncated=%v", got, c.truncated)
	}
}
