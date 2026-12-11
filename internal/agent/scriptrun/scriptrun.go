// Package scriptrun runs the scripts an administrator sends from the console:
// a signed job (protocol.SignedScriptJob) verified under the tenant key this
// device pinned at enrolment, run once, under the agent's own service
// account, with a minimal environment, a working directory inside the
// agent's data directory, a timeout and a cap on what it may print.
//
// What it refuses, before anything runs:
//
//   - a job that does not verify under the pinned key, names another device,
//     or is outside its lifetime;
//   - a job it has already run (the run id is remembered until the job
//     expires), so a captured job cannot be replayed;
//   - anything on a per-user install, unless the job says the workspace
//     allows it -- a per-user install runs as the person at the keyboard;
//   - a shell this platform does not run (PowerShell off Windows, bash and
//     zsh on Windows).
//
// On Windows PowerShell is started by its full path under %SystemRoot% with
// -NoProfile -NonInteractive -ExecutionPolicy Bypass. The bypass is only ever
// passed for a job that verified: the signature, not the execution policy, is
// what decides that this script may run here.
//
// A detect/fix job runs detect, and fix only when detect exited 1. A dry run
// carries no fix at all, so it cannot run one.
package scriptrun

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/agent/privdir"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Errors the agent reports as a refusal.
var (
	ErrUserInstall = errors.New("this agent is a per-user install, and the workspace does not let per-user installs run scripts")
	ErrReplay      = errors.New("this job has already run on this device")
	ErrShell       = errors.New("this device does not run that shell")
)

// Runner verifies and runs script jobs. One per agent.
type Runner struct {
	// DataDir is the agent's data directory; scripts run in a fresh
	// directory under DataDir/scripts and the replay ledger lives there.
	DataDir  string
	DeviceID string
	Pinned   ed25519.PublicKey
	// UserMode is set for a per-user install (install -user).
	UserMode bool
	// GOOS overrides runtime.GOOS. Tests only.
	GOOS string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Environ is the agent's own environment, from which the few variables
	// a shell needs are copied; nil means os.Environ.
	Environ func() []string
	// LookPath finds a shell off Windows; nil means a fixed list of system
	// directories.
	LookPath func(name string) (string, error)

	mu sync.Mutex
}

func (r *Runner) goos() string {
	if r.GOOS != "" {
		return r.GOOS
	}
	return runtime.GOOS
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) dir() string { return filepath.Join(r.DataDir, "scripts") }

// Open verifies a job's payload and checks it may run on this device. It does
// not record the job as run; Claim does.
func (r *Runner) Open(payload json.RawMessage) (protocol.ScriptJob, error) {
	var signed protocol.SignedScriptJob
	if err := json.Unmarshal(payload, &signed); err != nil {
		return protocol.ScriptJob{}, errors.New("malformed script job")
	}
	job, err := signed.Open(r.Pinned, r.DeviceID, r.now())
	if err != nil {
		return protocol.ScriptJob{}, err
	}
	if r.UserMode && !job.AllowUserInstall {
		return protocol.ScriptJob{}, ErrUserInstall
	}
	if _, _, err := r.command(job.Shell, "x"); err != nil {
		return protocol.ScriptJob{}, err
	}
	if r.seen(job.RunID) {
		return protocol.ScriptJob{}, ErrReplay
	}
	return job, nil
}

// Claim records a job as run, before it runs: a crash part-way through must
// not let the same job run a second time. Fails closed: a job that cannot be
// recorded is not run.
func (r *Runner) Claim(job protocol.ScriptJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ledger := r.loadLedger()
	if _, ok := ledger[job.RunID]; ok {
		return ErrReplay
	}
	now := r.now()
	for id, exp := range ledger {
		if now.After(exp) {
			delete(ledger, id)
		}
	}
	ledger[job.RunID] = job.ExpiresAt
	return r.saveLedger(ledger)
}

func (r *Runner) seen(runID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.loadLedger()[runID]
	return ok
}

func (r *Runner) ledgerPath() string { return filepath.Join(r.dir(), "ran.json") }

func (r *Runner) loadLedger() map[string]time.Time {
	out := map[string]time.Time{}
	raw, err := os.ReadFile(r.ledgerPath())
	if err == nil {
		if err := json.Unmarshal(raw, &out); err != nil {
			// Kept as the reset it always was, but said out loud: the
			// ledger is what stops a signed job from running twice.
			slog.Warn("script run ledger is corrupt; starting an empty one", "path", r.ledgerPath(), "err", err)
			out = map[string]time.Time{}
		}
	}
	return out
}

func (r *Runner) saveLedger(l map[string]time.Time) error {
	if err := privdir.Ensure(r.dir()); err != nil {
		return fmt.Errorf("script ledger: %w", err)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp := r.ledgerPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("script ledger: %w", err)
	}
	if err := os.Rename(tmp, r.ledgerPath()); err != nil {
		return fmt.Errorf("script ledger: %w", err)
	}
	return nil
}

// Run runs a job that Open accepted and Claim recorded, and reports every
// step. It never returns an error: a step that could not start says so in
// its own Error.
func (r *Runner) Run(ctx context.Context, job protocol.ScriptJob) protocol.ScriptResult {
	res := protocol.ScriptResult{RunID: job.RunID, Mode: job.Mode}
	work := filepath.Join(r.dir(), "run-"+safeName(job.RunID))
	if err := os.MkdirAll(work, 0o700); err != nil {
		st := &protocol.ScriptStep{ExitCode: -1, Error: "could not create the working directory: " + err.Error()}
		if job.Mode == protocol.ScriptModeRun {
			res.Script = st
		} else {
			res.Detect = st
		}
		return res
	}
	defer os.RemoveAll(work)

	switch job.Mode {
	case protocol.ScriptModeRun:
		res.Script = r.step(ctx, job, "script", job.Body, work)
	case protocol.ScriptModeDetectFix, protocol.ScriptModeDryRun:
		res.Detect = r.step(ctx, job, "detect", job.Body, work)
		// Fix runs only when detect answered "needs fixing", and only in a
		// detect/fix job -- a dry run's job has no fix to run.
		if job.Mode == protocol.ScriptModeDetectFix && job.FixBody != "" &&
			res.Detect.Error == "" && !res.Detect.TimedOut && res.Detect.ExitCode == protocol.DetectNeedsFix {
			res.Fix = r.step(ctx, job, "fix", job.FixBody, work)
		}
	}
	return res
}

func safeName(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "job"
	}
	return b.String()
}

func (r *Runner) ext(shell string) string {
	switch shell {
	case protocol.ShellPowerShell:
		return ".ps1"
	case protocol.ShellZsh:
		return ".zsh"
	}
	return ".sh"
}

// command is the interpreter and arguments for a script at path.
func (r *Runner) command(shell, path string) (string, []string, error) {
	windows := r.goos() == "windows"
	switch {
	case shell == protocol.ShellPowerShell && windows:
		return windowsPowerShell(r.environ()), []string{
			"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path,
		}, nil
	case shell == protocol.ShellPowerShell, windows:
		return "", nil, fmt.Errorf("%w: %s on %s", ErrShell, shell, r.goos())
	}
	exe, err := r.lookPath(shell)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %s is not installed", ErrShell, shell)
	}
	if shell == protocol.ShellZsh {
		// -f: no startup files.
		return exe, []string{"-f", path}, nil
	}
	return exe, []string{"--noprofile", "--norc", path}, nil
}

// windowsPowerShell is Windows PowerShell's full path. Never looked up on
// PATH: whatever is first on PATH is not necessarily PowerShell.
func windowsPowerShell(env []string) string {
	root := envValue(env, "SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\WindowsPowerShell\v1.0\powershell.exe`
}

func (r *Runner) lookPath(name string) (string, error) {
	if r.LookPath != nil {
		return r.LookPath(name)
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

func (r *Runner) environ() []string {
	if r.Environ != nil {
		return r.Environ()
	}
	return os.Environ()
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

// Env is the minimal environment a script runs with: the system's own
// directories and the few variables a shell needs, and nothing of the
// agent's or any user's. HOME and the temporary directory are the working
// directory.
func (r *Runner) Env(work string) []string {
	if r.goos() == "windows" {
		env := r.environ()
		out := []string{"TEMP=" + work, "TMP=" + work, "USERPROFILE=" + work}
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "ProgramFiles",
			"ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles", "COMPUTERNAME",
			"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "PATHEXT"} {
			if v := envValue(env, k); v != "" {
				out = append(out, k+"="+v)
			}
		}
		root := envValue(env, "SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		out = append(out,
			"PATH="+root+`\System32;`+root+`;`+root+`\System32\Wbem;`+root+`\System32\WindowsPowerShell\v1.0`,
			"PSModulePath="+root+`\System32\WindowsPowerShell\v1.0\Modules`,
		)
		return out
	}
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin",
		"HOME=" + work, "TMPDIR=" + work, "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
	}
}

// step writes one script into the working directory and runs it.
func (r *Runner) step(ctx context.Context, job protocol.ScriptJob, name, body, work string) *protocol.ScriptStep {
	st := &protocol.ScriptStep{ExitCode: -1}
	path := filepath.Join(work, name+r.ext(job.Shell))
	content := body
	if job.Shell == protocol.ShellPowerShell {
		// A BOM so Windows PowerShell reads the file as UTF-8, and CRLF
		// line endings as it expects.
		content = "\ufeff" + strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		st.Error = "could not write the script: " + err.Error()
		return st
	}
	exe, args, err := r.command(job.Shell, path)
	if err != nil {
		st.Error = err.Error()
		return st
	}

	runCtx, cancel := context.WithTimeout(ctx, job.Timeout())
	defer cancel()
	cmd := exec.CommandContext(runCtx, exe, args...) // #nosec G204 -- running a library script is this package's purpose; it needs the capability switch and a signed grant
	cmd.Dir = work
	cmd.Env = r.Env(work)
	stdout := &capped{max: protocol.ScriptStdoutCap}
	stderr := &capped{max: protocol.ScriptStderrCap}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Stdin = nil
	prepare(cmd)
	cmd.Cancel = func() error { return killTree(cmd) }
	// A grandchild holding the pipes open must not keep the agent waiting.
	cmd.WaitDelay = 5 * time.Second

	start := time.Now()
	err = cmd.Run()
	st.DurationMs = time.Since(start).Milliseconds()
	st.Stdout, st.Stderr = stdout.String(), stderr.String()
	st.Truncated = stdout.truncated || stderr.truncated

	switch {
	case runCtx.Err() == context.DeadlineExceeded:
		st.TimedOut = true
		st.Error = fmt.Sprintf("stopped after %s", job.Timeout())
	case ctx.Err() != nil:
		st.Error = "the agent stopped while the script was running"
	case err == nil:
		st.ExitCode = 0
	default:
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() >= 0 {
			st.ExitCode = exit.ExitCode()
		} else {
			st.Error = "could not run the script: " + err.Error()
		}
	}
	return st
}

// capped keeps the first max bytes written and counts the rest away.
type capped struct {
	max       int
	buf       []byte
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - len(c.buf)
	if room > 0 {
		n := len(p)
		if n > room {
			n = room
		}
		c.buf = append(c.buf, p[:n]...)
	}
	if len(p) > room {
		c.truncated = true
	}
	return len(p), nil
}

// String is the kept output as valid UTF-8: a multi-byte character cut by the
// cap is dropped, and invalid bytes become U+FFFD.
func (c *capped) String() string {
	b := c.buf
	if c.truncated {
		for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
			if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size > 1 {
				break
			}
			b = b[:len(b)-1]
		}
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}
