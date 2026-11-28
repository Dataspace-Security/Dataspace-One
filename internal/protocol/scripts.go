package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Signed script jobs.
//
// A script an administrator runs from the console is code executed on an
// endpoint as the agent's service account, so it is never believed merely
// because it arrived over TLS. The control plane signs a per-device job with
// the tenant's bundle signing key -- the Ed25519 key the agent pinned at
// enrolment, the same key that signs bundles, agent settings and exceptions
// -- and the agent runs nothing that does not verify, names another device,
// or has expired. Whoever can answer for the server (a stolen certificate, a
// proxy, a forgotten -insecure) cannot hand an endpoint a script of their own.
//
// The job rides the ordinary command long-poll (CommandKindScript) rather
// than a poll of its own: it is one-shot, per device, and the command row is
// already the per-device queue with an answer slot.
//
// The signature covers ScriptContext followed by the payload bytes, so it can
// never be presented as a bundle's (whose payload begins with '{'), an agent
// settings document's or an exceptions document's, though one key makes all
// four.
//
// What a script may never be used for is written into the library's rules
// (internal/server/scripts): DSS ONE records policy events, not people, and a
// script is not a way to collect anything about employees -- no screenshots,
// keylogging, browsing history or activity.

// CommandKindScript delivers a SignedScriptJob. The answer is a ScriptResult.
const CommandKindScript = "script"

// ScriptContext prefixes the signed bytes. Versioned with the format.
const ScriptContext = "dssone-script-job:v1\n"

// Shells a script may be written for.
const (
	ShellPowerShell = "powershell"
	ShellBash       = "bash"
	ShellZsh        = "zsh"
)

// Script risk tiers, lowest to highest. The tier decides who may run a
// script and how: see internal/server/scripts.
const (
	ScriptTierReadOnly = "read_only" // inventory or a check
	ScriptTierChange   = "change"    // configuration, a service restart
	ScriptTierHigh     = "high"      // install, delete, network change
)

// Script job modes.
const (
	// ScriptModeRun runs one script.
	ScriptModeRun = "run"
	// ScriptModeDetectFix runs detect, and fix only when detect exits
	// DetectNeedsFix.
	ScriptModeDetectFix = "detect_fix"
	// ScriptModeDryRun runs detect only, and reports whether the device
	// would be fixed. The job carries no fix body at all.
	ScriptModeDryRun = "dry_run"
)

// The detect half of a detect/fix pair answers with its exit code: 0 when
// the device is compliant, 1 when it needs fixing. Anything else is a detect
// that failed, and fix does not run.
const (
	DetectCompliant = 0
	DetectNeedsFix  = 1
)

// Script limits the agent enforces whatever the job says.
const (
	// ScriptMaxTimeout bounds a single step.
	ScriptMaxTimeout = time.Hour
	// ScriptMinTimeout is the smallest timeout a job may ask for.
	ScriptMinTimeout = 5 * time.Second
	// ScriptMaxBodyBytes bounds a script body.
	ScriptMaxBodyBytes = 64 << 10
	// ScriptStdoutCap and ScriptStderrCap bound what one step returns; the
	// rest is discarded on the device and the step is marked truncated.
	// Sized so a detect/fix result, JSON-escaped at worst, fits the agent
	// listener's command-result body limit.
	ScriptStdoutCap = 16 << 10
	ScriptStderrCap = 4 << 10
	// ScriptMaxJobLifetime bounds how long a signed job stays runnable: a
	// device offline longer than this refuses it when it returns.
	ScriptMaxJobLifetime = 7 * 24 * time.Hour
	// scriptClockSkew is how far ahead of the device's clock a job's
	// IssuedAt may be.
	scriptClockSkew = 5 * time.Minute
)

// ScriptJob is what the server asks one device to run.
type ScriptJob struct {
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	// RunID identifies the run this job belongs to. The agent runs a given
	// RunID at most once, so a captured job cannot be replayed at it.
	RunID    string `json:"run_id"`
	ScriptID string `json:"script_id"`
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Shell    string `json:"shell"`
	Tier     string `json:"tier"`
	Mode     string `json:"mode"`
	// Body is the script for ScriptModeRun, or the detect script.
	Body string `json:"body"`
	// FixBody is the fix script, for ScriptModeDetectFix only. Empty -- and
	// refused if not -- in a dry run.
	FixBody string `json:"fix_body,omitempty"`
	// TimeoutSeconds bounds each step.
	TimeoutSeconds int `json:"timeout_seconds"`
	// AllowUserInstall lets a per-user install (install -user) run the job.
	// The tenant's choice; off by default, because a per-user install runs
	// as the person at the keyboard, not as a service account.
	AllowUserInstall bool      `json:"allow_user_install,omitempty"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// Timeout is the job's per-step timeout, clamped to the agent's limits.
func (j ScriptJob) Timeout() time.Duration {
	d := time.Duration(j.TimeoutSeconds) * time.Second
	if d < ScriptMinTimeout {
		return ScriptMinTimeout
	}
	if d > ScriptMaxTimeout {
		return ScriptMaxTimeout
	}
	return d
}

// ValidShell reports whether s names a supported shell.
func ValidShell(s string) bool {
	return s == ShellPowerShell || s == ShellBash || s == ShellZsh
}

// ValidScriptTier reports whether t names a tier.
func ValidScriptTier(t string) bool {
	return t == ScriptTierReadOnly || t == ScriptTierChange || t == ScriptTierHigh
}

// ScriptTierRank orders tiers: read_only < change < high. -1 for unknown.
func ScriptTierRank(t string) int {
	switch t {
	case ScriptTierReadOnly:
		return 0
	case ScriptTierChange:
		return 1
	case ScriptTierHigh:
		return 2
	}
	return -1
}

// Check validates a decoded job's shape. Open calls it; the server calls it
// before signing.
func (j ScriptJob) Check() error {
	switch {
	case j.RunID == "" || j.DeviceID == "":
		return errors.New("protocol: script job names no run or device")
	case !ValidShell(j.Shell):
		return fmt.Errorf("protocol: unknown shell %q", j.Shell)
	case !ValidScriptTier(j.Tier):
		return fmt.Errorf("protocol: unknown tier %q", j.Tier)
	case strings.TrimSpace(j.Body) == "":
		return errors.New("protocol: script job has no body")
	case len(j.Body) > ScriptMaxBodyBytes || len(j.FixBody) > ScriptMaxBodyBytes:
		return errors.New("protocol: script body is too large")
	case j.ExpiresAt.IsZero() || !j.ExpiresAt.After(j.IssuedAt):
		return errors.New("protocol: script job has no lifetime")
	case j.ExpiresAt.Sub(j.IssuedAt) > ScriptMaxJobLifetime:
		return errors.New("protocol: script job lives too long")
	}
	switch j.Mode {
	case ScriptModeRun:
		if j.FixBody != "" {
			return errors.New("protocol: a single script carries no fix")
		}
	case ScriptModeDetectFix:
		if strings.TrimSpace(j.FixBody) == "" {
			return errors.New("protocol: a detect/fix job has no fix")
		}
	case ScriptModeDryRun:
		// A dry run changes nothing, and the cheapest proof is that the
		// fix is not on the device at all.
		if j.FixBody != "" {
			return errors.New("protocol: a dry run must not carry a fix")
		}
	default:
		return fmt.Errorf("protocol: unknown script mode %q", j.Mode)
	}
	return nil
}

// SignedScriptJob is a job and its signature, exactly as signed. It is the
// payload of a CommandKindScript command.
type SignedScriptJob struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrScriptSignature means the job does not verify under the pinned key.
var ErrScriptSignature = errors.New("protocol: script job signature does not verify")

// ErrScriptExpired means the job verified but is outside its lifetime.
var ErrScriptExpired = errors.New("protocol: script job has expired")

// ScriptSigningBytes is what a script job signature covers.
func ScriptSigningBytes(payload []byte) []byte {
	return append([]byte(ScriptContext), payload...)
}

// SignScriptJob checks, encodes and signs a job with sign, the tenant signing
// key's Sign.
func SignScriptJob(j ScriptJob, sign func([]byte) []byte) (SignedScriptJob, error) {
	if err := j.Check(); err != nil {
		return SignedScriptJob{}, err
	}
	payload, err := json.Marshal(j)
	if err != nil {
		return SignedScriptJob{}, fmt.Errorf("protocol: encode script job: %w", err)
	}
	return SignedScriptJob{Payload: payload, Signature: sign(ScriptSigningBytes(payload))}, nil
}

// Open verifies the job under the pinned key, checks it names this device and
// that now is inside its lifetime, then decodes it. Nothing in it may be used
// -- least of all run -- before this returns nil.
func (s SignedScriptJob) Open(pinned ed25519.PublicKey, deviceID string, now time.Time) (ScriptJob, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return ScriptJob{}, ErrScriptSignature
	}
	if !ed25519.Verify(pinned, ScriptSigningBytes(s.Payload), s.Signature) {
		return ScriptJob{}, ErrScriptSignature
	}
	var out ScriptJob
	if err := json.Unmarshal(s.Payload, &out); err != nil {
		return ScriptJob{}, fmt.Errorf("protocol: decode script job: %w", err)
	}
	// Another device's job verifies under the same tenant key; it must still
	// not run here.
	if out.DeviceID == "" || !strings.EqualFold(out.DeviceID, deviceID) {
		return ScriptJob{}, fmt.Errorf("protocol: script job is for device %s, not this one", out.DeviceID)
	}
	if err := out.Check(); err != nil {
		return ScriptJob{}, err
	}
	if now.After(out.ExpiresAt) || now.Add(scriptClockSkew).Before(out.IssuedAt) {
		return ScriptJob{}, ErrScriptExpired
	}
	return out, nil
}

// ScriptStep is the outcome of running one script on the device.
type ScriptStep struct {
	// ExitCode is the process exit code; -1 when it did not exit on its own
	// (a timeout, or it could not start).
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	// Truncated is set when either stream passed its cap.
	Truncated  bool  `json:"truncated,omitempty"`
	TimedOut   bool  `json:"timed_out,omitempty"`
	DurationMs int64 `json:"duration_ms"`
	// Error says why the step did not run to an exit code of its own.
	Error string `json:"error,omitempty"`
}

// ScriptResult is the answer to a CommandKindScript command. A job the agent
// refused is answered as a CommandResult error instead, never as this.
type ScriptResult struct {
	RunID string `json:"run_id"`
	Mode  string `json:"mode"`
	// Script is the one step of ScriptModeRun.
	Script *ScriptStep `json:"script,omitempty"`
	// Detect and Fix are the steps of a detect/fix pair. Fix is nil unless
	// detect exited DetectNeedsFix in ScriptModeDetectFix.
	Detect *ScriptStep `json:"detect,omitempty"`
	Fix    *ScriptStep `json:"fix,omitempty"`
}
