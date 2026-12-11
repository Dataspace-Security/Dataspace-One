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
	// Package is how the agent was installed: "" for a plain binary, else
	// the package kind; see DetectPackage and package.go.
	Package string
	// RunInstaller starts a package install outside the agent's service;
	// the default is the platform's launcher (systemd-run, msiexec,
	// launchd). A seam for tests.
	RunInstaller func(Job) error
	// PackageWait bounds the wait for an installer's result, and PollEvery
	// is how often the result file is read; defaults packageWait, pollEvery.
	PackageWait, PollEvery time.Duration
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
	if opt.RunInstaller == nil {
		opt.RunInstaller = launchInstaller
	}
	if opt.PackageWait <= 0 {
		opt.PackageWait = packageWait
	}
	if opt.PollEvery <= 0 {
		opt.PollEvery = pollEvery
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
	u := &Updater{opt: opt, renameAside: aside, st: st, started: opt.Now(),
		offers: make(chan protocol.AgentUpdate, 1)}
	if st.HoldKey != "" && opt.Now().Before(st.HoldUntil) {
		u.retryKey, u.retryAt = st.HoldKey, st.HoldUntil
	}
	return u, nil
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
	u.st.Package, u.st.PackageFile = "", ""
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
	offer, viaPackage := u.choosePackage(offer)

	paths := Paths{Exe: u.opt.Exe}
	_, prevErr := os.Stat(paths.Previous())
	u.mu.Lock()
	st := u.st
	u.mu.Unlock()
	env := Env{
		Running: u.opt.Running, UserMode: u.opt.UserMode, Insecure: u.opt.Insecure,
		Supervised: u.opt.Supervised, Package: u.opt.Package, ViaPackage: viaPackage,
		State: st, HavePrevious: prevErr == nil,
	}
	if dir := filepath.Dir(u.opt.Exe); !viaPackage && !SystemPackage(u.opt.Package) && u.opt.ReadOnlyDir(dir) {
		env.ReadOnlyDir = dir
	}
	d := Decide(offer, env)
	switch d.Action {
	case Nothing:
		if offer.Version == u.opt.Running {
			u.adoptSeq(offer.Seq)
		}
		return nil
	case Refuse, Unavailable:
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

	switch d.Action {
	case RestorePrevious:
		err = u.restorePrevious(offer, paths)
	case InstallPackage:
		err = u.installPackage(ctx, offer)
	default:
		err = u.install(ctx, offer, paths)
	}
	if err != nil && d.Action == InstallPackage && ctx.Err() != nil {
		// The agent is stopping mid-install (the installer restarts it):
		// not a failure. The next start reports how the install ended.
		return nil
	}
	if err != nil {
		u.hold(key)
		u.setStatus(protocol.UpdateFailed, offer.Version, err.Error())
		return err
	}
	u.opt.Restart()
	return nil
}

// hold keeps an offer that failed from being tried again for
// retryAfterFailure, across a restart too: a failed package install may
// have restarted the agent on its way out, and a device must not loop on a
// broken release. Each failure is reported, so a version failing across a
// ring halts its rollout (agentupdate.Judge) rather than being retried by
// every device.
func (u *Updater) hold(key string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.retryKey, u.retryAt = key, u.opt.Now().Add(retryAfterFailure)
	u.st.HoldKey, u.st.HoldUntil = u.retryKey, u.retryAt.UTC()
	if err := SaveState(u.opt.DataDir, u.st); err != nil {
		u.opt.Log.Warn("could not record the failed update's hold", "err", err)
	}
}

// choosePackage narrows a verified offer to this install's package when it
// is one: the release's .deb, .rpm, .msi or .pkg for this architecture, with
// its signed hash. A deb or rpm install takes nothing else (File and SHA256
// are cleared when the release has no package for it, so Decide reports it
// unavailable). An MSI or pkg install with no package in the release keeps
// the binary offer and swaps, as before; so does an MSI rollback, which the
// MSI's MajorUpgrade would refuse as a downgrade.
func (u *Updater) choosePackage(o Offer) (Offer, bool) {
	kind := u.opt.Package
	if kind == "" || (kind == agentversion.PackageMSI && o.Rollback) {
		return o, false
	}
	if name := agentversion.ChoosePackage(o.Files, kind, u.opt.GOARCH, o.Version); name != "" {
		o.File, o.SHA256 = name, o.Files[name]
		return o, true
	}
	if SystemPackage(kind) {
		o.File, o.SHA256 = "", ""
		return o, true
	}
	return o, false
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
		if serr := SaveState(u.opt.DataDir, u.st); serr != nil {
			u.opt.Log.Error("could not record the rolled-back update state; the next start may think a swap is pending",
				"err", serr)
		}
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

// installPackage downloads and verifies the release's package, records the
// pending update, hands the package to the platform's installer outside the
// agent's service, and waits for the installer's result. The installer's
// package scripts normally restart the agent before that, ending this wait
// with ctx; the new version then confirms itself (OnStart). A result that
// arrives says either the installer failed (the update is undone here and
// reported) or that it succeeded without restarting the agent, in which case
// the caller restarts it.
func (u *Updater) installPackage(ctx context.Context, offer Offer) error {
	u.setStatus(protocol.UpdateDownloading, offer.Version, "")
	pkg, err := u.download(ctx, offer)
	if err != nil {
		return err
	}
	// Checked again: what the installer is given is what was verified.
	if sum, err := FileSHA256(pkg); err != nil || sum != offer.SHA256 {
		os.Remove(pkg)
		return errors.New("the downloaded package does not match the verified download")
	}
	job := newJob(u.opt.DataDir, u.opt.Package, pkg, offer.Version, offer.Rollback)
	_ = os.Remove(job.Result)
	_ = os.Remove(job.Log)

	u.mu.Lock()
	before := u.st
	now := u.opt.Now().UTC()
	u.st.Phase = phasePending
	u.st.Target, u.st.TargetSHA256 = offer.Version, offer.SHA256
	u.st.Previous, u.st.PreviousSHA256 = u.opt.Running, ""
	u.st.Starts = 0
	u.st.SwappedAt = now
	u.st.Package, u.st.PackageFile = job.Kind, pkg
	// As for a swap: once the install is under way this offer is the step
	// the machine is on. A failure restores before, and with it the old
	// mark, so the same offer can be retried after its hold.
	if offer.Seq > u.st.HighestSeq {
		u.st.HighestSeq = offer.Seq
	}
	u.st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateInstalling, Target: offer.Version,
		Previous: u.opt.Running, At: now,
		Detail: "the system installer is installing " + filepath.Base(pkg)}
	if err := SaveState(u.opt.DataDir, u.st); err != nil {
		u.st = before
		u.mu.Unlock()
		os.Remove(pkg)
		return fmt.Errorf("record the pending update: %w", err)
	}
	u.mu.Unlock()

	undo := func() {
		u.mu.Lock()
		u.st = before
		if serr := SaveState(u.opt.DataDir, u.st); serr != nil {
			u.opt.Log.Error("could not record the undone update state; the next start may think an install is pending",
				"err", serr)
		}
		u.mu.Unlock()
		os.Remove(pkg)
	}
	if err := u.opt.RunInstaller(job); err != nil {
		undo()
		return err
	}
	u.opt.Log.Info("agent update handed to the system installer", "from", u.opt.Running, "to", offer.Version,
		"package", filepath.Base(pkg), "log", job.Log)

	code, err := u.waitForInstaller(ctx, job)
	switch {
	case ctx.Err() != nil:
		// Stopping, almost always because the installer is restarting the
		// agent. The pending record stays: the next start reads the result.
		return ctx.Err()
	case err != nil:
		undo()
		return err
	case !installerSucceeded(job.Kind, code):
		undo()
		return errors.New(installFailure(job, code))
	}
	os.Remove(pkg)
	u.opt.Log.Info("the system installer finished without restarting the agent; restarting into the new version",
		"version", offer.Version)
	return nil
}

// waitForInstaller polls a job's result file until it appears, ctx ends, or
// PackageWait passes.
func (u *Updater) waitForInstaller(ctx context.Context, j Job) (int, error) {
	deadline := time.NewTimer(u.opt.PackageWait)
	defer deadline.Stop()
	tick := time.NewTicker(u.opt.PollEvery)
	defer tick.Stop()
	for {
		code, done, err := readResult(j.Result)
		if done || err != nil {
			return code, err
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-deadline.C:
			return 0, fmt.Errorf("the system installer did not finish installing %s within %s; see %s",
				filepath.Base(j.Package), u.opt.PackageWait, j.Log)
		case <-tick.C:
		}
	}
}
