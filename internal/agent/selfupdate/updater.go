package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// maxBinaryBytes caps a download. The agent is tens of megabytes; a response
// ten times that is not an agent.
const maxBinaryBytes = 256 << 20

// retryAfterFailure is how long the updater waits before trying an offer
// again after a download, verification or swap failed.
const retryAfterFailure = 30 * time.Minute

// Options configure an Updater.
type Options struct {
	DataDir string
	// Exe is the running binary's path, the one the service manager starts.
	Exe string
	// Running is this binary's version.
	Running string
	// GOOS and GOARCH pick the release file; default to this build's.
	GOOS, GOARCH string
	// Key is the bundle signing key pinned at enrolment.
	Key ed25519.PublicKey

	UserMode   bool
	Insecure   bool
	Supervised bool
	// PackageManaged is a deb or rpm install; see PackageManaged.
	PackageManaged bool
	// ReadOnlyDir reports whether the executable's directory is read-only to
	// this process; the default asks the kernel (Linux only). A seam for tests.
	ReadOnlyDir func(dir string) bool
	// RenameAside swaps by renaming the running binary away first; the
	// default is true on Windows only. See Install.
	RenameAside *bool

	// Download opens version's file from the control plane.
	Download func(ctx context.Context, version, file string) (io.ReadCloser, error)
	// CheckBinary proves a staged binary runs and is the version it should
	// be; the default runs it with `version`.
	CheckBinary func(ctx context.Context, path, version string, rollback bool) error
	// Restart is called once the new binary is in place. The agent reports
	// and exits; the service manager starts the new binary.
	Restart func()
	// Metered reports a metered connection (PRD Part L). An update is held
	// while it is, unless the control plane has said this version is below
	// the minimum it supports (SetRequired): an unsupported agent updates on
	// whatever network it has. Nil never holds.
	Metered func() bool

	Log *slog.Logger
	Now func() time.Time
}

// Updater applies update offers from the heartbeat.
type Updater struct {
	opt         Options
	renameAside bool

	mu        sync.Mutex
	st        State
	started   time.Time
	checkedIn bool
	// retryAt holds back an offer that failed for a while, keyed by
	// version@sha256.
	retryKey string
	retryAt  time.Time

	offers chan protocol.AgentUpdate

	// required is set while the control plane reports this version below
	// its minimum supported one.
	required atomic.Bool
}

// SetRequired records whether the control plane says this agent must update
// (its version is below the minimum supported). A required update is not held
// for a metered connection.
func (u *Updater) SetRequired(required bool) { u.required.Store(required) }

// New loads the update state and returns an Updater.
func New(opt Options) (*Updater, error) {
	if opt.GOOS == "" {
		opt.GOOS = runtime.GOOS
	}
	if opt.GOARCH == "" {
		opt.GOARCH = runtime.GOARCH
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.CheckBinary == nil {
		opt.CheckBinary = RunVersion
	}
	if opt.Restart == nil {
		opt.Restart = func() {}
	}
	if opt.ReadOnlyDir == nil {
		opt.ReadOnlyDir = readOnlyDir
	}
	aside := opt.GOOS == "windows"
	if opt.RenameAside != nil {
		aside = *opt.RenameAside
	}
	st, err := LoadState(opt.DataDir)
	if err != nil {
		if IsCorruptState(err) {
			// The file does not parse (a truncated or hand-damaged
			// state.json). It is not "the device has already seen every
			// update": the floor it held is gone, so start over at no floor
			// and let the next offer re-teach it. Rewrite the file as the
			// zero state so a restart does not keep tripping on the same
			// bytes.
			opt.Log.Warn("agent update state corrupt; starting over and re-syncing from the control plane",
				"err", err)
			if err := resetCorruptState(opt.DataDir); err != nil {
				opt.Log.Warn("could not rewrite the corrupt state; the next offer re-syncs it", "err", err)
			}
		} else {
			// An I/O error reading the state file must not stop the agent;
			// start over.
			opt.Log.Warn("agent update state unreadable; starting afresh", "err", err)
		}
		st = State{}
	}
	return &Updater{opt: opt, renameAside: aside, st: st, started: opt.Now(),
		offers: make(chan protocol.AgentUpdate, 1)}, nil
}

// Status is what the next heartbeat reports, nil when there is nothing.
func (u *Updater) Status() *protocol.AgentUpdateStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.st.Status.State == "" {
		return nil
	}
	s := u.st.Status
	return &s
}

// Offer hands an offer from a heartbeat response to Run. It never blocks: a
// newer offer replaces one not yet picked up.
func (u *Updater) Offer(o protocol.AgentUpdate) {
	for {
		select {
		case u.offers <- o:
			return
		default:
		}
		select {
		case <-u.offers:
		default:
		}
	}
}

// CheckedIn records a successful heartbeat; the first one after
// ConfirmAfter of uptime confirms a pending update.
func (u *Updater) CheckedIn() {
	u.mu.Lock()
	u.checkedIn = true
	u.mu.Unlock()
	u.maybeConfirm()
}

func (u *Updater) maybeConfirm() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.st.Phase != phasePending || u.st.Target != u.opt.Running || !u.checkedIn ||
		u.opt.Now().Sub(u.started) < ConfirmAfter {
		return
	}
	u.st.Phase = phaseDone
	u.st.Starts = 0
	u.st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateUpdated, Target: u.st.Target,
		Previous: u.st.Previous, At: u.opt.Now().UTC()}
	if err := SaveState(u.opt.DataDir, u.st); err != nil {
		u.opt.Log.Warn("could not record the agent update as confirmed", "err", err)
		return
	}
	u.opt.Log.Info("agent update confirmed", "version", u.st.Target, "previous", u.st.Previous)
}

// Run applies offers until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			u.maybeConfirm()
		case o := <-u.offers:
			if err := u.Handle(ctx, o); err != nil && ctx.Err() == nil {
				u.opt.Log.Warn("agent update not applied", "version", o.Version, "err", err)
			}
		}
	}
}

func (u *Updater) setStatus(state, target, detail string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.st.Status.State == state && u.st.Status.Target == target && u.st.Status.Detail == detail {
		return
	}
	u.st.Status = protocol.AgentUpdateStatus{State: state, Target: target, Previous: u.opt.Running,
		Detail: detail, At: u.opt.Now().UTC()}
	if err := SaveState(u.opt.DataDir, u.st); err != nil {
		u.opt.Log.Warn("could not record the agent update state", "err", err)
	}
}

// Handle verifies and applies one offer. Synchronous: Run calls it, and a
// test can call it directly. On success it has called Restart.
func (u *Updater) Handle(ctx context.Context, upd protocol.AgentUpdate) error {
	file := agentversion.FileName(u.opt.GOOS, u.opt.GOARCH)
	offer, err := VerifyOffer(upd, u.opt.Key, file)
	if err != nil {
		u.setStatus(protocol.UpdateFailed, upd.Version, err.Error())
		return err
	}

	paths := Paths{Exe: u.opt.Exe}
	_, prevErr := os.Stat(paths.Previous())
	u.mu.Lock()
	st := u.st
	u.mu.Unlock()
	env := Env{
		Running: u.opt.Running, UserMode: u.opt.UserMode, Insecure: u.opt.Insecure,
		Supervised: u.opt.Supervised, PackageManaged: u.opt.PackageManaged,
		State: st, HavePrevious: prevErr == nil,
	}
	if dir := filepath.Dir(u.opt.Exe); !u.opt.PackageManaged && u.opt.ReadOnlyDir(dir) {
		env.ReadOnlyDir = dir
	}
	d := Decide(offer, env)
	switch d.Action {
	case Nothing:
		if offer.Version == u.opt.Running {
			u.adoptSeq(offer.Seq)
		}
		return nil
	case Refuse, Managed, Unavailable:
		// Not applied, but the device has been shown its ring's newest step:
		// adopt that sequence as the floor. This is the re-sync a device does
		// when its state.json is missing or corrupt (so its floor was lost):
		// it takes the highest sequence the server has issued for its ring as
		// its floor, so a replayed older signed rollback is out of order from
		// then on and the device re-fetches rather than half-applying a
		// rollback it never actually saw. The floor only ever rises, so a
		// device already at or past the offer is untouched: adoption is a
		// floor, not a regression. The apply path records the floor on a
		// *successful* swap only, so a swap that fails still leaves room to
		// retry it; these Decide-level outcomes are terminal and are not
		// retried as applies, so recording the floor here is safe.
		u.adoptSeq(offer.Seq)
		switch d.Action {
		case Refuse:
			u.setStatus(protocol.UpdateRefused, offer.Version, d.Reason)
		case Managed:
			u.setStatus(protocol.UpdateManaged, offer.Version, d.Reason)
		case Unavailable:
			u.setStatus(protocol.UpdateFailed, offer.Version, d.Reason)
		}
		if d.Action == Unavailable {
			return errors.New(d.Reason)
		}
		return nil
	}

	key := offer.Version + "@" + offer.SHA256
	u.mu.Lock()
	wait := u.retryKey == key && u.opt.Now().Before(u.retryAt)
	u.mu.Unlock()
	if wait {
		return nil
	}

	if d.Action != RestorePrevious && u.opt.Metered != nil && !u.required.Load() && u.opt.Metered() {
		// Held, not failed: the offer comes again on every heartbeat, and is
		// taken on the first one made over an unmetered connection.
		u.opt.Log.Info("agent update waits for an unmetered network connection", "version", offer.Version)
		return nil
	}

	if d.Action == RestorePrevious {
		err = u.restorePrevious(offer, paths)
	} else {
		err = u.install(ctx, offer, paths)
	}
	if err != nil {
		u.mu.Lock()
		u.retryKey, u.retryAt = key, u.opt.Now().Add(retryAfterFailure)
		u.mu.Unlock()
		u.setStatus(protocol.UpdateFailed, offer.Version, err.Error())
		return err
	}
	u.opt.Restart()
	return nil
}

// adoptSeq is the ratchet for the persisted floor. It raises it to seq and
// persists it atomically; it never lowers it, so a device that is already at
// or past seq is untouched and a restart does not re-adopt.
//
// Every outcome of a verified offer that the server issued numbers the step
// it put the device at: an applied swap (recorded in swap, before the swap,
// so a swap that fails still leaves room to retry it), an offer of the
// version already running (the machine is at that step without a swap), and
// an outcome that ends without applying (refused, managed, unavailable). The
// last is the re-sync a device does when its state.json is missing or
// corrupt: it adopts the highest sequence the server has issued for its ring
// as its floor, so a replayed older signed rollback is out of order from then
// on and the device re-fetches rather than half-applying a rollback it never
// actually saw. The server selects the offer, so its signed sequence is the
// floor.
func (u *Updater) adoptSeq(seq int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if seq <= u.st.HighestSeq {
		return
	}
	u.st.HighestSeq = seq
	if err := SaveState(u.opt.DataDir, u.st); err != nil {
		u.opt.Log.Warn("could not record the agent update sequence", "err", err)
		return
	}
	u.opt.Log.Info("adopted the agent update sequence as the local floor", "seq", seq)
}

// install downloads, verifies, stages and swaps in offer.
func (u *Updater) install(ctx context.Context, offer Offer, p Paths) error {
	if err := p.InPlace(); err != nil {
		return err
	}
	u.setStatus(protocol.UpdateDownloading, offer.Version, "")
	downloaded, err := u.download(ctx, offer)
	if err != nil {
		return err
	}
	defer os.Remove(downloaded)

	staged := p.Staged()
	_ = os.Remove(staged)
	if err := copyFile(downloaded, staged); err != nil {
		return fmt.Errorf("stage the new binary beside %s: %w", filepath.Base(p.Exe), err)
	}
	if err := os.Chmod(staged, 0o755); err != nil { // #nosec G302 -- the staged agent binary must be executable
		os.Remove(staged)
		return fmt.Errorf("stage the new binary: %w", err)
	}
	// The copy is checked again: what runs is what was verified.
	if sum, err := FileSHA256(staged); err != nil || sum != offer.SHA256 {
		os.Remove(staged)
		return errors.New("the staged copy does not match the verified download")
	}
	if err := u.opt.CheckBinary(ctx, staged, offer.Version, offer.Rollback); err != nil {
		os.Remove(staged)
		return err
	}
	prevSum, _ := FileSHA256(p.Exe)

	return u.swap(offer, prevSum, func() error {
		return Install(p.Exe, staged, p.Previous(), u.renameAside)
	}, func() { os.Remove(staged) })
}

// restorePrevious answers a rollback with the binary kept from before.
func (u *Updater) restorePrevious(offer Offer, p Paths) error {
	if err := p.InPlace(); err != nil {
		return err
	}
	return u.swap(offer, "", func() error {
		return Restore(p.Exe, p.Previous(), p.Failed(), u.renameAside)
	}, func() {})
}

// swap records the pending update, then swaps. The record goes first so a
// process that dies mid-swap starts next time knowing what it was doing.
func (u *Updater) swap(offer Offer, prevSum string, do func() error, undo func()) error {
	u.mu.Lock()
	before := u.st
	u.st.Phase = phasePending
	u.st.Target, u.st.TargetSHA256 = offer.Version, offer.SHA256
	u.st.Previous, u.st.PreviousSHA256 = u.opt.Running, prevSum
	u.st.Starts = 0
	u.st.SwappedAt = u.opt.Now().UTC()
	// Recorded with the pending swap, before it: once the swap is under way
	// this offer is the step the machine is on, and anything signed earlier
	// is out of order. A failed swap restores before, and with it the old
	// mark, so the same offer can be retried.
	if offer.Seq > u.st.HighestSeq {
		u.st.HighestSeq = offer.Seq
	}
	u.st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateRestarting, Target: offer.Version,
		Previous: u.opt.Running, At: u.opt.Now().UTC()}
	err := SaveState(u.opt.DataDir, u.st)
	if err != nil {
		u.st = before
		u.mu.Unlock()
		undo()
		return fmt.Errorf("record the pending update: %w", err)
	}
	u.mu.Unlock()

	if err := do(); err != nil {
		u.mu.Lock()
		u.st = before
		_ = SaveState(u.opt.DataDir, u.st)
		u.mu.Unlock()
		undo()
		return err
	}
	u.opt.Log.Info("agent update in place; restarting", "from", u.opt.Running, "to", offer.Version,
		"rollback", offer.Rollback)
	return nil
}

// download fetches offer into the data directory and verifies it there.
func (u *Updater) download(ctx context.Context, offer Offer) (string, error) {
	if u.opt.Download == nil {
		return "", errors.New("no way to download from the control plane")
	}
	dir := Dir(u.opt.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	body, err := u.opt.Download(ctx, offer.Version, offer.File)
	if err != nil {
		return "", fmt.Errorf("download %s %s: %w", offer.Version, offer.File, err)
	}
	defer body.Close()

	part := filepath.Join(dir, offer.File+".part")
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxBinaryBytes+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(part)
		return "", fmt.Errorf("download %s: %w", offer.File, err)
	}
	if n > maxBinaryBytes {
		os.Remove(part)
		return "", fmt.Errorf("download %s: larger than %d MB, not an agent", offer.File, maxBinaryBytes>>20)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != offer.SHA256 {
		os.Remove(part)
		return "", fmt.Errorf("download %s: SHA-256 does not match the signed release", offer.File)
	}
	final := filepath.Join(dir, offer.File)
	if err := os.Rename(part, final); err != nil {
		os.Remove(part)
		return "", err
	}
	return final, nil
}

// RunVersion runs `<path> version` and requires it to print version. This
// catches a binary for the wrong platform and one not stamped with the
// version it is offered as, which would otherwise be downloaded again at
// every heartbeat.
//
// Agents from before the `version` command answer it with a usage error.
// That is accepted for a rollback only, which may well restore one of them;
// a new version always has the command.
func RunVersion(ctx context.Context, path, version string, rollback bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		var exit *exec.ExitError
		if rollback && errors.As(err, &exit) && strings.Contains(stderr.String(), `unknown command "version"`) {
			return nil
		}
		return fmt.Errorf("the new binary does not run here: %v", err)
	}
	if got := strings.TrimSpace(stdout.String()); got != version {
		return fmt.Errorf("the new binary says it is %q, not %q", got, version)
	}
	return nil
}
