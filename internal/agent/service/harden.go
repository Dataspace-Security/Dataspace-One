package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Service hardening for tamper protection.
//
// # What each platform can do, honestly
//
// Windows. The service's security descriptor is rewritten so that local
// Administrators may query, start and send the agent its one user-defined
// control, and may not stop, pause, reconfigure or delete it; only SYSTEM
// may. `sc stop`, `net stop`, `sc config start= disabled` and `sc delete`
// from an elevated prompt are refused with "Access is denied". Killing the
// process is still possible for an administrator (they hold SeDebugPrivilege)
// and the recovery actions restart it, including after a clean non-zero exit.
// What it does not stop: an administrator who takes ownership of the service
// object (SeTakeOwnershipPrivilege) and rewrites the descriptor, runs a
// process as SYSTEM, boots another OS or removes the binary offline. Without a
// kernel driver and a protected process there is no defence against a
// determined local administrator, and nothing here pretends otherwise. The
// point is that removing the agent takes deliberate, unusual, visible steps,
// and that the ordinary ones need the uninstall code.
//
// Linux. Nothing is hardened at runtime. The unit already restarts the agent
// whenever it exits (Restart=always), but root can `systemctl stop` or
// `disable` it, and the unit's own sandbox (ProtectSystem=strict) is what
// stops the agent writing a drop-in to refuse that -- a trade made on purpose:
// an agent able to write unit files could escape the sandbox it runs in.
//
// macOS. KeepAlive restarts the daemon when it exits; root can still
// `launchctl bootout` it. Nothing more is available without a system
// extension.
//
// On every platform the uninstall command itself refuses without the code,
// and the configuration on disk is checked against the signed settings, so
// tampering through the agent's own front door is refused and reported.

// ErrHardeningUnsupported means this platform has no service hardening; see
// above.
var ErrHardeningUnsupported = errors.New("service: service hardening is not available on this platform")

// ReleaseControl is the user-defined service control (128-255) an
// administrator's uninstall sends to the running agent to ask it to lift its
// own hardening. The hardened descriptor grants Administrators exactly this
// control and nothing that stops the service, so the code path goes through
// the agent: it reads the release request, checks the code against the
// verifier it holds in memory, and only then relaxes the descriptor.
const ReleaseControl = 200

// SDDL for the service object. HardenedSDDL is what tamper protection sets;
// DefaultSDDL is what the service control manager gives a new service, and
// what lifting the hardening restores.
//
// Rights, for the service object: CC query config, DC change config, LC query
// status, SW enumerate dependents, RP start, WP stop, DT pause/continue, LO
// interrogate, CR user-defined control, SD delete, RC read control, WD write
// DAC, WO write owner.
const (
	HardenedSDDL = "D:" +
		"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)" +
		"(A;;CCLCSWRPLOCRRC;;;BA)" +
		"(A;;CCLCSWLOCRRC;;;IU)" +
		"(A;;CCLCSWLOCRRC;;;SU)"
	DefaultSDDL = "D:" +
		"(A;;CCLCSWRPWPDTLOCRRC;;;SY)" +
		"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
		"(A;;CCLCSWLOCRRC;;;IU)" +
		"(A;;CCLCSWLOCRRC;;;SU)"
)

// Harden applies (on) or lifts (off) service hardening. ErrHardeningUnsupported
// off Windows.
func Harden(on bool) error { return harden(on) }

// Hardened reports whether the installed service currently carries the
// hardened descriptor. ErrHardeningUnsupported off Windows.
func Hardened() (bool, error) { return hardened() }

// RequestRelease asks for the hardening to be lifted with an uninstall code.
// Where the caller may rewrite the descriptor itself (SYSTEM, as the MSI runs
// its custom actions) it does; otherwise it leaves the code where the running
// agent will read it, sends ReleaseControl and waits for the agent to lift the
// hardening. The agent refuses a wrong code, and the descriptor stays.
func RequestRelease(dataDir, code string) error { return requestRelease(dataDir, code) }

// ReleaseByAgent is RequestRelease for a code nobody else could check: the
// signed settings on disk no longer verify, so the running agent, which holds
// them in memory, is the only judge. It never lifts the hardening itself --
// not even as SYSTEM -- and succeeds only when the service was hardened and
// the agent lifted it, which it does for the right code alone. Off Windows
// there is no agent to ask and nothing it could prove by answering, so it
// always fails.
func ReleaseByAgent(dataDir, code string) error { return releaseByAgent(dataDir, code) }

// AdminsCanStop reports whether an SDDL string's ACE for Builtin
// Administrators grants stop or delete -- the question "is this hardened",
// answered from the descriptor as Windows reports it.
func AdminsCanStop(sddl string) bool {
	for _, ace := range aces(sddl) {
		if ace.trustee != "BA" || ace.kind != "A" {
			continue
		}
		if hasRight(ace.rights, "WP") || hasRight(ace.rights, "SD") || hasRight(ace.rights, "DC") ||
			hasRight(ace.rights, "WD") || hasRight(ace.rights, "WO") {
			return true
		}
	}
	return false
}

type ace struct {
	kind, rights, trustee string
}

// aces parses the DACL part of an SDDL string into its access-control
// entries. Enough of SDDL for the descriptors above and for what Windows
// hands back for a service; not a general parser.
func aces(sddl string) []ace {
	d := strings.Index(sddl, "D:")
	if d < 0 {
		return nil
	}
	rest := sddl[d+2:]
	if s := strings.Index(rest, "S:"); s >= 0 {
		rest = rest[:s]
	}
	var out []ace
	for {
		open := strings.IndexByte(rest, '(')
		if open < 0 {
			return out
		}
		end := strings.IndexByte(rest[open:], ')')
		if end < 0 {
			return out
		}
		parts := strings.Split(rest[open+1:open+end], ";")
		rest = rest[open+end+1:]
		if len(parts) < 6 {
			continue
		}
		out = append(out, ace{kind: parts[0], rights: parts[2], trustee: parts[5]})
	}
}

// hasRight reports whether a run of two-letter SDDL rights contains r.
func hasRight(rights, r string) bool {
	for i := 0; i+2 <= len(rights); i += 2 {
		if rights[i:i+2] == r {
			return true
		}
	}
	return false
}

// releaseFile is where an uninstall leaves its code for the running agent.
// Deleted by the agent as soon as it is read, whatever the outcome.
const releaseFile = "release.request"

// WriteReleaseRequest leaves a code for the running agent to check.
func WriteReleaseRequest(dataDir, code string) error {
	if err := os.WriteFile(filepath.Join(dataDir, releaseFile), []byte(strings.TrimSpace(code)), 0o600); err != nil {
		return fmt.Errorf("service: write release request: %w", err)
	}
	return nil
}

// TakeReleaseRequest reads and removes the pending release request.
func TakeReleaseRequest(dataDir string) (string, error) {
	path := filepath.Join(dataDir, releaseFile)
	body, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return "", fmt.Errorf("service: read release request: %w", err)
	}
	return strings.TrimSpace(string(body)), nil
}

// ClearReleaseRequest removes a request nobody read.
func ClearReleaseRequest(dataDir string) { _ = os.Remove(filepath.Join(dataDir, releaseFile)) }
