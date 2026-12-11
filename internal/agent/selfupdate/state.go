// Package selfupdate replaces the agent's own binary when the control plane
// offers a new version, and puts the old one back when the new one does not
// stay up.
//
// The order of operations is the safety property:
//
//  1. The offer is verified: an Ed25519 signature under the bundle signing
//     key pinned at enrolment, over a descriptor naming the version and the
//     SHA-256 of every platform's file.
//  2. The binary is downloaded into the data directory through the control
//     plane client (so the site's proxy applies) and checked against that
//     SHA-256. Nothing unverified is ever placed beside the executable.
//  3. It is copied next to the executable, and run once with `version` to
//     prove it is a binary for this machine that says the version it should.
//  4. A pending record is written, then the swap: the running binary is kept
//     as <exe>.prev and the new one put in its place.
//  5. The agent exits, and the service manager (Windows service recovery,
//     systemd Restart=always, launchd KeepAlive) starts the new binary.
//  6. Each start of the new binary is counted. After MaxStarts starts that
//     did not reach ConfirmAfter of uptime with a successful check-in, it
//     restores <exe>.prev and exits again, and that version is not tried
//     again on this machine.
//
// An agent installed from a package (.deb, .rpm, .msi, .pkg) does steps 2-6
// with the release's package instead of its binary: the verified package is
// handed to the platform's installer, outside the agent's service, and the
// package's own scripts restart the agent. See package.go.
//
// What the agent will not do: update a per-user install, an -insecure agent,
// or one that no service manager would restart; take a version older than
// its own unless the signed descriptor says it is a rollback; or act on an
// offer whose signed sequence number is at or below the highest it has acted
// on (State.HighestSeq), so a replayed old start or rollback is refused.
package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/privdir"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	// MaxStarts is how many times a new binary may start without proving
	// itself before the previous one is restored.
	MaxStarts = 3
	// ConfirmAfter is how long a new binary must run, with a successful
	// heartbeat, before it is trusted and no longer counted.
	ConfirmAfter = 10 * time.Minute
	// RestartExitCode is what the agent exits with to be restarted into the
	// new binary. Non-zero, so that Windows service recovery, which acts
	// only on a failure, restarts it; systemd and launchd restart it anyway.
	RestartExitCode = 75
)

// ErrRestart is returned by the agent's Run when it stopped to be restarted
// into a new binary; the caller exits with RestartExitCode.
var ErrRestart = errors.New("selfupdate: restarting into a new agent binary")

// Phases of State.
const (
	phaseNone    = ""
	phasePending = "pending" // swapped, not yet confirmed
	phaseDone    = "done"    // confirmed
	phaseFailed  = "failed"  // abandoned
)

// State is what survives a restart, in <data-dir>/update/state.json.
type State struct {
	Phase string `json:"phase"`
	// Target is the version swapped in, and TargetSHA256 its hash.
	Target       string `json:"target,omitempty"`
	TargetSHA256 string `json:"target_sha256,omitempty"`
	// Previous is the version that ran before Target, kept as <exe>.prev;
	// PreviousSHA256 is the hash of that file, "" when unknown.
	Previous       string `json:"previous,omitempty"`
	PreviousSHA256 string `json:"previous_sha256,omitempty"`
	// Starts counts starts of Target while pending.
	Starts    int       `json:"starts,omitempty"`
	SwappedAt time.Time `json:"swapped_at,omitempty"`
	// HighestSeq is the largest update sequence number this device has
	// swapped in an offer for, or been offered the version it already runs
	// at. Offers at or below it are out of order for this machine and are
	// not applied: the control plane numbers every start and rollback, so a
	// lower number means the offer describes a step the device is already
	// past. Zero is the value before a device has ever acted on a sequenced
	// offer.
	HighestSeq int64 `json:"highest_seq,omitempty"`
	// Status is the last thing reported to the control plane.
	Status protocol.AgentUpdateStatus `json:"status"`
	// Package is the package kind when Target was handed to the platform's
	// installer rather than swapped in (package.go): there is no <exe>.prev
	// to restore, and a start of any other version means the install did
	// not take. PackageFile is the downloaded package, removed once done.
	Package     string `json:"package,omitempty"`
	PackageFile string `json:"package_file,omitempty"`
	// HoldKey (version@sha256) is an offer whose install failed, not tried
	// again before HoldUntil: kept here because a failed package install may
	// have restarted the agent, which must not retry it at once.
	HoldKey   string    `json:"hold_key,omitempty"`
	HoldUntil time.Time `json:"hold_until,omitempty"`
	// Abandoned lists version@sha256 that did not stay up here. Not tried
	// again: the same bytes would fail the same way, or crash-loop.
	Abandoned []string `json:"abandoned,omitempty"`
}

func (s State) abandoned(version, sha string) bool {
	for _, k := range s.Abandoned {
		if k == version+"@"+sha {
			return true
		}
	}
	return false
}

func (s *State) abandon(version, sha string) {
	if !s.abandoned(version, sha) {
		s.Abandoned = append(s.Abandoned, version+"@"+sha)
	}
	// A handful is history enough; the list must not grow for ever.
	if len(s.Abandoned) > 10 {
		s.Abandoned = s.Abandoned[len(s.Abandoned)-10:]
	}
}

// Dir is where update state and downloads live.
func Dir(dataDir string) string { return filepath.Join(dataDir, "update") }

func statePath(dataDir string) string { return filepath.Join(Dir(dataDir), "state.json") }

// LoadState reads the state; a missing file is the zero State.
//
// A file that exists but does not parse -- the tail of a state.json that died
// mid-write, or one damaged by hand -- is returned flagged as corrupt, with
// the zero State. It is not treated as "this device has already seen every
// update": the floor is gone with the file, so the caller must not act on the
// half-read bytes. Because the state is written atomically (a synced temp
// file renamed over the old one), the only file that ever exists there is one
// this device wrote whole, so a truncated or unparseable one means the write
// did not complete and there is nothing trustworthy to keep.
func LoadState(dataDir string) (State, error) {
	b, err := os.ReadFile(statePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, &CorruptStateError{Err: fmt.Errorf("selfupdate: corrupt state: %w", err)}
	}
	return s, nil
}

// CorruptStateError is a state.json that could not be read. Err is the
// underlying parse error, for logging.
type CorruptStateError struct{ Err error }

func (e *CorruptStateError) Error() string { return e.Err.Error() }
func (e *CorruptStateError) Unwrap() error { return e.Err }

// IsCorruptState reports whether err is a corrupt (present-but-unparseable)
// state file, as opposed to a missing one (the zero State) or an I/O error.
func IsCorruptState(err error) bool {
	var c *CorruptStateError
	return errors.As(err, &c)
}

// resetCorruptState rewrites a state.json that does not parse as the zero
// State, so a truncated pending record is discarded instead of being acted
// on. The floor the file held is gone with the parse, and the control plane
// re-teaches it on the next offer.
func resetCorruptState(dataDir string) error {
	if err := SaveState(dataDir, State{}); err != nil {
		return fmt.Errorf("selfupdate: reset the corrupt state: %w", err)
	}
	return nil
}

// SaveState writes the state atomically.
func SaveState(dataDir string, s State) error {
	if err := privdir.Ensure(Dir(dataDir)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(statePath(dataDir), b, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes a rename durable where the platform allows it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
