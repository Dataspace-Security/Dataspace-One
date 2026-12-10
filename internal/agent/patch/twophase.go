package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/failclass"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The two-phase patch manager.
//
// Phase 1 (background, no user involvement): the server assigns a package by
// sending an `update` command carrying a signed ticket. The manager verifies
// the ticket, stages the assignment on disk, downloads the payload with resume
// and a bandwidth cap, and checks it against the hash in the TICKET.
//
// Phase 2 (a decision): a staged package is installed when (a) an administrator
// triggers it, (b) the end user answers the local prompt with "install now", or
// (c) the deadline passes and the maintenance window is open. decide() holds
// those rules; nothing else installs.
//
// This is the FAIL-SAFE path. It is a separate goroutine set from the DLP
// loops: an error here is logged and retried, a panic here is recovered here,
// and neither can stop a collector, the decision loop, the spool or the event
// upload. DLP stays fail-open (ADR-0004); this path installs nothing on doubt.

// ErrInstallNotAllowed: policy does not allow this trigger to install now.
var ErrInstallNotAllowed = errors.New("patch manager: install not allowed now")

// MeteredHoldBytes is the smallest payload held back on a metered connection.
// Below it (a definition update, a small hotfix) the cost to the user is
// negligible and the protection is worth having now. A variable so a test can
// lower it.
var MeteredHoldBytes int64 = 5 << 20

// ErrNothingStaged: no staged assignment matches the request.
var ErrNothingStaged = fmt.Errorf("%w: no such staged assignment", ErrNotStaged)

const (
	// maxDownloadFailures is how many failed download rounds end an assignment
	// as failed (the server may re-assign it).
	maxDownloadFailures = 5
	// idleSyncEvery is how often a device with nothing staged still checks in
	// (fresh inventory, cancellations).
	idleSyncEvery = inventoryTTL
	// stagedSyncEvery is how often a device holding parked work checks in.
	stagedSyncEvery = 5 * time.Minute
	// preflightRetry is how long a failed disk/battery check holds a target.
	preflightRetry = 15 * time.Minute
	// defaultManagerInterval is the manager's loop period.
	defaultManagerInterval = 30 * time.Second
)

// PatchAPI is the control-plane surface the manager needs; internal/agent/client
// implements it.
type PatchAPI interface {
	DownloadSource
	PatchSync(ctx context.Context, req protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error)
	PatchInstallAllowed(ctx context.Context, deploymentID, packageID string) (bool, error)
}

// ManagerOptions assemble a Manager.
type ManagerOptions struct {
	DataDir  string
	Trust    Trust
	Platform Platform
	API      PatchAPI
	// Prompter asks the end user; nil disables prompting (admin trigger and
	// deadline still work).
	Prompter     Prompter
	Log          *slog.Logger
	Now          func() time.Time
	Interval     time.Duration
	AgentVersion string
	// AllowHTTP permits a plain-http presigned URL (the agent's insecure
	// transport lab flag).
	AllowHTTP bool
	StageCap  int64
	// Fatal reports an API error after which the manager must stop for good
	// (the control plane rejected the device certificate).
	Fatal func(error) bool
	// Downloader and Preflight replace the defaults (tests).
	Downloader *Downloader
	// Relay and OnFetched configure the default downloader (feature 35).
	Relay     *RelayClient
	OnFetched func(path, sha string)
	// Region returns the device's distribution region from the signed ops
	// document (nil for none); its relays and object store are tried when
	// the grant names no site relay or mirror.
	Region    func() *protocol.DistributionSettings
	Preflight func(ctx context.Context, size int64) string
	// Metered reports whether the machine's connection is metered (a phone
	// hotspot, a connection the user marked metered). A payload of
	// MeteredHoldBytes or more is held while it is (PRD Part L): the user
	// pays for those bytes, and the patch can wait for the office network.
	// Nil never holds.
	Metered func() bool
	// Keys applies patch signing key rotations delivered on the sync channel.
	// Nil disables rotation (no document is applied).
	Keys KeyStore

	// native replaces the host tools native-source installs use (tests).
	native *nativeEnv
	// Scripts runs a pre/post-install script carried in a verified ticket
	// (prepost.go); the agent wires the script runner. Nil: a ticket with
	// a script fails its install, never installs without it.
	Scripts ScriptRunner
	// NICs lists this machine's network interfaces for Wake-on-LAN
	// (wol.go); nil uses the system's.
	NICs func() []protocol.PatchNIC
	// Busy reports a call or presentation in progress (busy.go); nil uses
	// the platform's check.
	Busy func(ctx context.Context) (bool, string)
}

// Manager runs the two-phase flow.
type Manager struct {
	opt   ManagerOptions
	store *StageStore
	dl    *Downloader
	log   *slog.Logger

	wake       chan struct{}
	dlWake     chan struct{}
	syncWake   chan struct{}
	syncForced atomic.Bool
	// rescan makes the next sync carry a fresh inventory whatever its age.
	rescan atomic.Bool
	cancel context.CancelFunc

	// mu serialises read-modify-write of an item's files and guards prompting.
	mu        sync.Mutex
	prompting map[string]bool
	// installMu allows one installer at a time.
	installMu sync.Mutex
	// blocked is the server kill switch, persisted across restarts.
	blocked map[string]struct{}

	// owned by the main loop goroutine
	lastSync  time.Time
	lastClean time.Time
	invAt     time.Time
	// osReboot is the restart-pending flag of the last inventory, re-sent on
	// syncs that do not collect one; started is when this manager started
	// (a restart pending since before then has happened if the OS no longer
	// reports one).
	osReboot bool
	started  time.Time
	// restartQueued: an MSU installed earlier in this evaluation pass asked
	// for a restart. Further MSU installs wait for it instead of failing in
	// wusa (0x80070BC9).
	restartQueued bool
}

// NewManager opens the staging store and builds the manager.
func NewManager(opt ManagerOptions) (*Manager, error) {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Interval <= 0 {
		opt.Interval = defaultManagerInterval
	}
	store, err := OpenStageStore(opt.DataDir)
	if err != nil {
		return nil, fmt.Errorf("patch manager: %w", err)
	}
	if opt.StageCap > 0 {
		store.CapBytes = opt.StageCap
	}
	dl := opt.Downloader
	if dl == nil {
		dl = &Downloader{Source: opt.API, AllowHTTP: opt.AllowHTTP, Log: opt.Log, Relay: opt.Relay, OnFetched: opt.OnFetched, Region: opt.Region,
			// The nearest source per site, remembered beside the staged
			// patches (sources.go).
			Sources: NewSourceMemory(filepath.Dir(store.Root))}
	}
	m := &Manager{
		opt: opt, store: store, dl: dl, log: opt.Log,
		wake: make(chan struct{}, 1), dlWake: make(chan struct{}, 1), syncWake: make(chan struct{}, 1),
		prompting: map[string]bool{}, blocked: map[string]struct{}{}, started: opt.Now(),
	}
	m.loadBlocked()
	return m, nil
}

func (m *Manager) now() time.Time { return m.opt.Now() }

// Wake asks the loops to run now (a command arrived, or a state changed that
// the server should hear about).
func (m *Manager) Wake() {
	m.syncForced.Store(true)
	for _, c := range []chan struct{}{m.wake, m.dlWake, m.syncWake} {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// Rescan asks for a fresh inventory on a sync starting now (the console's
// "Scan now"): the inventory's own cache is skipped once.
func (m *Manager) Rescan() {
	m.rescan.Store(true)
	m.Wake()
}

// Run blocks until ctx ends or the control plane rejects the certificate. A
// panic in one pass is recovered and logged; the loop continues.
func (m *Manager) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	defer cancel()

	m.recoverInterrupted(ctx)

	// Three goroutines so a long installer or a slow download never keeps the
	// server from hearing about state changes: downloads, syncing, and the
	// install decisions (which may block for the length of an installer).
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		m.downloadLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		m.syncLoop(ctx)
	}()
	defer wg.Wait()

	t := time.NewTicker(m.opt.Interval)
	defer t.Stop()
	for {
		m.safe("decision pass", func() { m.evaluatePass(ctx) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func (m *Manager) syncLoop(ctx context.Context) {
	t := time.NewTicker(m.opt.Interval)
	defer t.Stop()
	for {
		m.safe("sync pass", func() { m.syncPass(ctx) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.syncWake:
		}
	}
}

// safe runs one pass and turns a panic into a log line: the loop goes on.
func (m *Manager) safe(what string, fn func()) {
	defer func() {
		if v := recover(); v != nil {
			m.log.Error("patch manager "+what+" panicked; continuing", "panic", v)
		}
	}()
	fn()
}

// cycle is one decision pass followed by one sync pass (what Run does on its
// separate goroutines); tests drive it directly.
func (m *Manager) cycle(ctx context.Context) {
	m.evaluatePass(ctx)
	m.syncPass(ctx)
}

func (m *Manager) safeCycle(ctx context.Context) { m.safe("pass", func() { m.cycle(ctx) }) }

func (m *Manager) fatal(err error) bool {
	if err != nil && m.opt.Fatal != nil && m.opt.Fatal(err) {
		m.log.Error("control plane rejected our certificate; patch manager stopping")
		if m.cancel != nil {
			m.cancel()
		}
		return true
	}
	return false
}

// evaluatePass looks at every staged or deferred item and starts what policy
// calls for, nudges the downloader, and cleans up now and then.
// restartQueued is reset each pass: it is set when an MSU earlier this pass
// asked for a servicing restart, and defers later MSU installs.
func (m *Manager) evaluatePass(ctx context.Context) {
	m.restartQueued = false
	items, errs := m.store.List()
	for _, e := range errs {
		m.log.Debug("unreadable staged item", "err", e)
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return
		}
		switch it.State.State {
		case TargetStaged, TargetDeferred:
			m.evaluate(ctx, it)
		case TargetAssigned, TargetDownloading:
			select {
			case m.dlWake <- struct{}{}:
			default:
			}
		}
	}
	// A restart an install left pending, under the tenant's reboot policy.
	m.rebootPass(ctx)
	if now := m.now(); now.Sub(m.lastClean) >= time.Hour {
		m.lastClean = now
		if n, err := m.store.Cleanup(nil, now); err != nil {
			m.log.Debug("staging cleanup failed", "err", err)
		} else if n > 0 {
			m.log.Info("staging cleanup removed items", "count", n)
		}
	}
}

// syncPass decides whether the server needs to hear from this device now.
// urgent: the server has not heard the latest state (or a download is reporting
// progress). holding: work is parked on this device (staged, deferred...) and
// the server may cancel or re-issue it.
func (m *Manager) syncPass(ctx context.Context) {
	items, _ := m.store.List()
	urgent, holding := false, false
	for _, it := range items {
		if it.State.Reported != it.State.State || it.State.State == TargetDownloading {
			urgent = true
		}
		if !it.State.terminal() && it.State.State != TargetNotApplicable {
			holding = true
		}
	}
	m.maybeSync(ctx, urgent, holding)
}

// recoverInterrupted runs once at start. Confirm the exact target and its
// health before reporting success. An uncertain outcome is held for review,
// never automatically reinstalled.
func (m *Manager) recoverInterrupted(ctx context.Context) {
	items, _ := m.store.List()
	for _, it := range items {
		if it.State.State != TargetInstalling {
			continue
		}
		if tk, pkg, err := m.opt.Trust.VerifyTicket(it.Signed); err == nil &&
			m.confirmInterruptedInstall(ctx, tk, pkg) {
			_, merr := m.mutate(it.Name(), func(s *StageState) {
				s.State = TargetInstalled
				s.AdminRequested = false
				s.Interrupted = false
				s.LastError = ""
				s.Detail = "install finished before the agent stopped; confirmed from inventory"
				s.ExitCode = 0
			})
			if merr != nil {
				m.log.Warn("could not record a completed interrupted install", "item", it.Name(), "err", merr)
				continue
			}
			m.log.Info("interrupted install confirmed from inventory", "item", it.Name())
			continue
		}
		_, err := m.mutate(it.Name(), func(s *StageState) {
			s.State = TargetFailed
			s.AdminRequested = false
			s.Interrupted = true
			s.LastError = protocol.PatchInterruptedDetail
			s.Detail = s.LastError
			s.ExitCode = -1
		})
		if err != nil {
			m.log.Warn("could not record an interrupted install", "item", it.Name(), "err", err)
			continue
		}
		m.log.Warn("install was interrupted by a restart; reporting it failed/unknown", "item", it.Name())
	}
}

// confirmInterruptedInstall is deliberately stricter than normal inventory
// verification. A repair can leave the same version behind even if it never
// completed, and a rollback needs evidence of the prior recovered version.
func (m *Manager) confirmInterruptedInstall(ctx context.Context, tk protocol.PatchTicket, pkg manifest.Package) bool {
	if m.opt.Platform == nil || tk.Operation != protocol.PatchOpInstall || ctx.Err() != nil {
		return false
	}
	inv, reboot, err := m.opt.Platform.Inventory()
	if err != nil || reboot {
		return false
	}
	proven := false
	for _, it := range inv {
		switch pkg.Kind {
		case "msu":
			proven = pkg.KB != "" && it.Kind == "kb" && strings.EqualFold(pkg.KB, it.ID)
		case "msi":
			proven = pkg.ProductCode != "" && it.Kind == "product" && it.Scope != "user" &&
				strings.EqualFold(pkg.ProductCode, it.ID) && pkg.Version != "" && pkg.Version == it.Version
		case "deb", "rpm", "pkg", manifest.KindApk, manifest.KindPacman:
			kindMatches := it.Kind == "pkg" || (pkg.Kind == "pkg" && it.Kind == "app")
			proven = pkg.PackageName != "" && kindMatches && pkg.PackageName == it.ID &&
				pkg.Version != "" && pkg.Version == it.Version
		}
		if proven {
			break
		}
	}
	if !proven || ctx.Err() != nil {
		return false
	}
	if len(tk.HealthChecks) == 0 {
		return true
	}
	checks := make([]patchtypes.HealthCheck, len(tk.HealthChecks))
	for i, check := range tk.HealthChecks {
		checks[i] = patchtypes.HealthCheck{Type: check.Type, Name: check.Name}
	}
	healthy, _ := m.opt.Platform.Health(ctx, checks)
	return healthy && ctx.Err() == nil
}

// mutate applies fn to the item's state under the lock and saves it.
func (m *Manager) mutate(name string, fn func(*StageState)) (*Staged, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, err := m.store.Load(name)
	if err != nil {
		return nil, err
	}
	fn(&it.State)
	if err := it.Save(m.now()); err != nil {
		return it, err
	}
	return it, nil
}

// noteVerifyFailure records why a staged item cannot be acted on. It changes no
// state: an expired or not-yet-entitled ticket may be refreshed by the server.
func (m *Manager) noteVerifyFailure(it *Staged, err error) {
	msg := err.Error()
	if it.State.LastError == msg {
		return
	}
	m.log.Warn("staged ticket does not verify; nothing will be installed from it", "item", it.Name(), "err", err)
	_, _ = m.mutate(it.Name(), func(s *StageState) { s.LastError = msg })
}

// --- accepting an assignment -------------------------------------------------

// Accept verifies a ticket and stages the assignment (state "assigned"). It
// returns immediately; the download runs in the background.
func (m *Manager) Accept(sig protocol.SignedPatchTicket) (patchtypes.Report, error) {
	tk, _, err := m.opt.Trust.VerifyTicket(sig)
	if err != nil {
		return failedReport(tk, err), err
	}
	m.mu.Lock()
	it, perr := m.store.Put(sig, tk, m.now())
	m.mu.Unlock()
	if perr != nil {
		return failedReport(tk, perr), perr
	}
	if kept := it.State.State; kept == TargetInstalled || kept == TargetPendingReboot || kept == TargetInstalling {
		state, detail := m.readBack(tk, kept)
		return patchtypes.Report{
			DeploymentID: tk.DeploymentID, PackageID: tk.PackageID,
			State: state, Detail: detail,
		}, nil
	}
	m.Wake()
	return patchtypes.Report{
		DeploymentID: tk.DeploymentID, PackageID: tk.PackageID,
		State: it.State.State, Detail: "accepted; the download runs in the background",
	}, nil
}

// readBack is what a duplicate delivery reports. The installer is not run
// again. The state is what the machine's inventory says when it can be read;
// otherwise the state already recorded for this deployment is kept.
func (m *Manager) readBack(tk protocol.PatchTicket, recorded string) (string, string) {
	if m.opt.Platform == nil {
		return recorded, "recorded state kept; the machine was not read"
	}
	items, _, err := m.opt.Platform.Inventory()
	if err != nil {
		return recorded, "could not read the machine: " + err.Error()
	}
	if seenOnMachine(tk, items) {
		if recorded == TargetPendingReboot {
			return TargetPendingReboot, "read back from the machine"
		}
		return TargetInstalled, "read back from the machine"
	}
	return recorded, "the machine does not show it yet; no second install was started"
}

func seenOnMachine(tk protocol.PatchTicket, items []patchtypes.InventoryItem) bool {
	var pkg manifest.Package
	if json.Unmarshal(tk.Package, &pkg) != nil {
		return false
	}
	if pkg.Kind == manifest.KindNative {
		for _, it := range items {
			if nativePresent(pkg, it) {
				return true
			}
		}
		return false
	}
	if pkg.Kind == manifest.KindDriver && pkg.Driver != nil {
		// One INF binds several devices; an older copy left on one of them
		// means the install did not take (the server's rule too).
		seen := false
		for _, it := range items {
			if it.Kind != "driver" || !strings.EqualFold(it.ID, pkg.Driver.InfName) {
				continue
			}
			if !copyAtVersion(pkg, it) {
				return false
			}
			seen = true
		}
		return seen
	}
	for _, it := range items {
		if copyAtVersion(pkg, it) {
			return true
		}
	}
	return false
}

// copyAtVersion: inventory line it is pkg at pkg's version or later. P7: an
// ID match alone also matches an older copy, which is not the install.
func copyAtVersion(pkg manifest.Package, it patchtypes.InventoryItem) bool {
	switch pkg.Kind {
	case "msu":
		return pkg.KB != "" && it.Kind == "kb" && strings.EqualFold(it.ID, pkg.KB)
	case "msi":
		return pkg.ProductCode != "" && it.Kind == "product" && strings.EqualFold(it.ID, pkg.ProductCode) &&
			versionAtLeastKnown(it.Version, pkg.Version)
	case "deb", "rpm", "pkg", manifest.KindApk, manifest.KindPacman:
		return pkg.PackageName != "" && (it.Kind == "pkg" || (pkg.Kind == "pkg" && it.Kind == "app")) &&
			it.ID == pkg.PackageName && versionAtLeastKnown(it.Version, pkg.Version)
	case manifest.KindDriver, manifest.KindFirmware, manifest.KindFeature:
		want, why := channelInventory(pkg)
		return why == "" && it.Kind == want.Kind && strings.EqualFold(it.ID, want.ID) &&
			want.Version != "" && versionAtLeastKnown(it.Version, want.Version)
	}
	return pkg.PackageID != "" && strings.EqualFold(it.ID, pkg.PackageID) && versionAtLeastKnown(it.Version, pkg.Version)
}

// nativeSources is what this device can install natively, for the sync.
func (m *Manager) nativeSources() []string {
	if m.opt.native != nil {
		return nativeSourcesWith(m.opt.native.run, m.opt.native.powershell != nil)
	}
	return NativeSources()
}

// versionAtLeastKnown: have is at or past want. When want is set, an
// unknown have proves nothing.
func versionAtLeastKnown(have, want string) bool {
	if want == "" {
		return true
	}
	return have != "" && patchtypes.VersionAtLeast(have, want)
}

func failedReport(tk protocol.PatchTicket, err error) patchtypes.Report {
	return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: "failed", ExitCode: -1, Detail: err.Error()}
}

// --- download loop -----------------------------------------------------------

func (m *Manager) downloadLoop(ctx context.Context) {
	t := time.NewTicker(m.opt.Interval)
	defer t.Stop()
	for {
		m.safeDownloadPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.dlWake:
		}
	}
}

func (m *Manager) safeDownloadPass(ctx context.Context) {
	defer func() {
		if v := recover(); v != nil {
			m.log.Error("patch download pass panicked; continuing", "panic", v)
		}
	}()
	items, _ := m.store.List()
	for _, it := range items {
		if ctx.Err() != nil {
			return
		}
		if s := it.State.State; s == TargetAssigned || s == TargetDownloading {
			m.fetchOne(ctx, it)
		}
	}
}

func (m *Manager) fetchOne(ctx context.Context, it *Staged) {
	now := m.now()
	if now.Before(it.State.RetryAfter) {
		return
	}
	name := it.Name()
	// An install/repair ticket or a prestage (download-only) ticket: both
	// fetch the same way, under the same bandwidth cap and gates. What a
	// prestaged payload may become is decided later, by VerifyTicket.
	tk, pkg, err := m.opt.Trust.verifyForDownload(it.Signed)
	if err != nil {
		m.noteVerifyFailure(it, err)
		return
	}

	// A payload already on disk (downloaded before approval) is re-hashed
	// against THIS ticket and kept when it matches: no second download.
	if protocol.OperationHasPayload(tk.Operation) && pkg.Kind != manifest.KindNative {
		if _, serr := os.Stat(it.PayloadPath()); serr == nil {
			if it.Verify(tk) == nil {
				m.log.Info("payload already downloaded; not fetching it again", "item", name)
				m.markFetched(name, tk.Size, false)
				return
			}
			it.RemovePayload()
		}
	}

	if tk.Operation == protocol.PatchOpRollback || pkg.Kind == manifest.KindNative {
		// A rollback has no payload, and neither has a native-source
		// package (the OS's own tool fetches it from the vendor at install
		// time): either is "staged" as soon as it is verified.
		_, _ = m.mutate(name, func(s *StageState) {
			s.State, s.StagedAt, s.BytesTotal, s.LastError = TargetStaged, now, 0, ""
		})
		m.Wake()
		return
	}

	// A large payload waits for an unmetered connection. Held, not failed:
	// no attempt is counted, so a laptop that spends a week on a hotspot
	// does not exhaust its retries.
	if m.opt.Metered != nil && tk.Size >= MeteredHoldBytes && m.opt.Metered() {
		why := "waiting for an unmetered network connection"
		m.log.Info("download held back", "item", name, "why", why, "bytes", tk.Size)
		_, _ = m.mutate(name, func(s *StageState) { s.RetryAfter, s.LastError = now.Add(preflightRetry), why })
		return
	}

	// Disk and battery gate the download too (a download that fills the system
	// volume is worse than a late one).
	if why := m.preflight(ctx, tk.Size, pkg.Applicability.OS); why != "" {
		m.log.Info("download held back", "item", name, "why", why)
		_, _ = m.mutate(name, func(s *StageState) { s.RetryAfter, s.LastError = now.Add(preflightRetry), why })
		return
	}

	_, _ = m.mutate(name, func(s *StageState) { s.State, s.BytesTotal = TargetDownloading, tk.Size })

	var lastSave time.Time
	progress := func(done int64) {
		if t := time.Now(); t.Sub(lastSave) >= 5*time.Second {
			lastSave = t
			_, _ = m.mutate(name, func(s *StageState) { s.BytesDone = done })
		}
	}
	err = m.dl.Fetch(ctx, it, tk, progress)
	switch {
	case err == nil:
		m.markFetched(name, tk.Size, it.FetchedFromSite)
	case ctx.Err() != nil:
		return // shutting down; the partial file is resumed next time
	case m.fatal(err):
		return
	default:
		m.log.Warn("patch download failed", "item", name, "err", err)
		_, _ = m.mutate(name, func(s *StageState) {
			s.Attempts++
			s.LastError = err.Error()
			wait := 30 * time.Second << min(s.Attempts, 5)
			s.RetryAfter = m.now().Add(retryJitter(min(wait, 15*time.Minute)))
			if s.Attempts >= maxDownloadFailures {
				s.State = TargetFailed
				s.Detail = "download failed: " + err.Error()
				s.ExitCode = -1
			}
		})
		if it2, lerr := m.store.Load(name); lerr == nil && it2.State.State == TargetFailed {
			it2.RemovePayload()
		}
		m.Wake()
	}
}

// markFetched records a verified payload. The item becomes "staged" when it
// is held under an install ticket, or "prestaged" (downloaded, waiting for
// approval) under a prestage ticket. The ticket is read under the lock, so an
// approved ticket that replaced the prestage one during the download is seen.
func (m *Manager) markFetched(name string, size int64, fromSite bool) {
	m.mu.Lock()
	it, err := m.store.Load(name)
	if err != nil {
		m.mu.Unlock()
		return
	}
	now := m.now()
	st := &it.State
	st.State = TargetStaged
	if it.isPrestage() {
		st.State = TargetPrestaged
	}
	st.StagedAt, st.BytesDone, st.BytesTotal, st.Attempts = now, size, size, 0
	st.LastError, st.RetryAfter = "", time.Time{}
	st.FromSite = fromSite
	if st.State == TargetPrestaged {
		st.Detail = "downloaded, waiting for approval"
	}
	_ = it.Save(now)
	m.mu.Unlock()
	if st.State == TargetPrestaged {
		m.log.Info("patch downloaded before approval; nothing installs until the approved ticket arrives", "item", name)
	} else {
		m.log.Info("patch staged", "item", name)
	}
	m.Wake()
}

// TargetNotApplicable: the installer said the package does not apply to this
// machine (wusa 0x80240017, an unsupported kind or channel). P10: it is not a
// failure and uses no retry; the server records it as not_applicable.
const TargetNotApplicable = "not_applicable"

// --- install decision loop ---------------------------------------------------

// evaluate looks at one staged or deferred item and starts what policy calls
// for: a remembered admin request, the deadline install, or the user prompt.
// An update installed earlier in this cycle needs a restart: the next MSU
// waits for it instead of failing in wusa (0x80070BC9).
func (m *Manager) evaluate(ctx context.Context, it *Staged) {
	st := it.State
	now := m.now()
	if now.Before(st.RetryAfter) {
		return
	}
	tk, pkg, err := m.opt.Trust.VerifyTicket(it.Signed)
	if err != nil {
		m.noteVerifyFailure(it, err)
		return
	}
	p := tk.Policy

	// A restart an earlier MSU asked for this cycle is still pending: defer
	// later MSU installs until the machine restarts.
	// P10: so is one wusa reported (0x80070BC9) in an earlier pass, until the
	// machine restarts (restartWanted), so wusa is not run again every pass.
	if tk.Kind == "msu" && tk.Operation == protocol.PatchOpInstall && (m.restartQueued || m.restartPending()) {
		if st.State != TargetDeferred || !strings.HasPrefix(st.Detail, restartFirst) {
			_, _ = m.mutate(it.Name(), func(s *StageState) {
				s.State, s.DeferredUntil = TargetDeferred, time.Time{}
				s.LastError, s.Detail = restartFirst, restartFirst
			})
			m.Wake()
		}
		return
	}

	switch {
	case st.AdminRequested:
		trig := Trigger{Kind: TriggerAdmin, IgnoreWindow: st.AdminIgnoreWindow}
		if decide(p, now, trig).Action == ActInstall {
			m.runInstall(ctx, it.Name(), trig, st.TriggerID)
		}
	case pastDeadline(p, now):
		trig := Trigger{Kind: TriggerDeadline}
		if decide(p, now, trig).Action == ActInstall {
			m.runInstall(ctx, it.Name(), trig, "")
		}
	case m.opt.Prompter != nil && promptDue(p, st, now):
		m.startPrompt(ctx, it.Name(), tk, pkg)
	}
}

// restartPending: a servicing restart recorded by markRestartWanted is still
// outstanding on this boot.
func (m *Manager) restartPending() bool {
	return m.opt.DataDir != "" && m.restartWanted()
}

func (m *Manager) runInstall(ctx context.Context, name string, trig Trigger, triggerID string) {
	rep, err := m.installNow(ctx, name, trig, triggerID)
	if err != nil {
		m.log.Warn("install not performed", "item", name, "trigger", trig.Kind, "state", rep.State, "err", err)
		return
	}
	m.log.Info("install finished", "item", name, "trigger", trig.Kind, "state", rep.State, "detail", rep.Detail)
}

// InstallStaged is the administrator trigger (the install_staged command). It
// installs a staged or deferred assignment regardless of admin_only or earlier
// deferrals, but still only after the signed ticket verifies and the staged
// file re-hashes clean. Outside the maintenance window the request is
// remembered and runs when the window opens, unless the admin asked to ignore
// the window and the deployment allows it.
func (m *Manager) InstallStaged(ctx context.Context, deploymentID, packageID, triggerID string, ignoreWindow bool) (patchtypes.Report, error) {
	it, ok := m.store.Find(deploymentID, packageID)
	if !ok {
		return patchtypes.Report{DeploymentID: deploymentID, PackageID: packageID, State: "failed", ExitCode: -1,
			Detail: ErrNothingStaged.Error()}, ErrNothingStaged
	}
	tk, _, err := m.opt.Trust.VerifyTicket(it.Signed)
	if err != nil {
		return failedReport(tk, err), err
	}
	if s := it.State.State; s != TargetStaged && s != TargetDeferred {
		e := fmt.Errorf("%w: the target is %s, not staged", ErrNotStaged, s)
		return patchtypes.Report{DeploymentID: deploymentID, PackageID: packageID, State: s, Detail: e.Error()}, e
	}
	trig := Trigger{Kind: TriggerAdmin, IgnoreWindow: ignoreWindow}
	d := decide(tk.Policy, m.now(), trig)
	if d.Action != ActInstall {
		_, merr := m.mutate(it.Name(), func(s *StageState) {
			s.AdminRequested, s.AdminIgnoreWindow, s.TriggerID = true, ignoreWindow, triggerID
		})
		if merr != nil {
			return failedReport(tk, merr), merr
		}
		m.Wake()
		return patchtypes.Report{DeploymentID: deploymentID, PackageID: packageID, State: it.State.State, Detail: d.Reason}, nil
	}
	return m.installNow(ctx, it.Name(), trig, triggerID)
}

// installNow is the only code that reaches Platform.Install / Uninstall. In
// order: reload the item, VerifyTicket (signature, device, expiry, approval,
// entitlement), the trigger's decision, the fresh hash+size check of the staged
// file, preflight (a failure defers), fresh control-plane permission,
// `installing` persisted BEFORE the installer runs, then the installer. Any
// failure before the installer installs nothing.
func (m *Manager) installNow(ctx context.Context, name string, trig Trigger, triggerID string) (patchtypes.Report, error) {
	m.installMu.Lock()
	defer m.installMu.Unlock()

	it, err := m.store.Load(name)
	if err != nil {
		return patchtypes.Report{State: "failed", ExitCode: -1, Detail: err.Error()}, err
	}
	tk, pkg, err := m.opt.Trust.VerifyTicket(it.Signed)
	if err != nil {
		m.noteVerifyFailure(it, err)
		return failedReport(tk, err), err
	}
	if tk.Operation != protocol.PatchOpRollback && m.packageBlocked(tk.PackageID) {
		e := fmt.Errorf("package %s is blocked", tk.PackageID)
		_, _ = m.mutate(name, func(s *StageState) {
			s.State, s.LastError, s.Detail, s.ExitCode = TargetFailed, e.Error(), e.Error(), -1
		})
		m.Wake()
		return failedReport(tk, e), e
	}
	rep := patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: it.State.State}

	if s := it.State.State; s != TargetStaged && s != TargetDeferred {
		e := fmt.Errorf("%w: the target is %s, not staged", ErrNotStaged, s)
		rep.Detail = e.Error()
		return rep, e
	}
	now := m.now()
	if d := decide(tk.Policy, now, trig); d.Action != ActInstall {
		e := fmt.Errorf("%w: %s", ErrInstallNotAllowed, d.Reason)
		rep.Detail = e.Error()
		return rep, e
	}

	if protocol.OperationHasPayload(tk.Operation) && pkg.Kind != manifest.KindNative {
		if verr := it.Verify(tk); verr != nil {
			// Corrupted or swapped after staging: install nothing, drop the
			// file, and fail the target so the server can re-assign it.
			it.RemovePayload()
			_, _ = m.mutate(name, func(s *StageState) {
				s.State, s.LastError, s.Detail, s.ExitCode = TargetFailed, verr.Error(), verr.Error(), -1
				s.AdminRequested = false
			})
			m.Wake()
			return failedReport(tk, verr), verr
		}
	}

	var size int64
	if protocol.OperationHasPayload(tk.Operation) {
		size = tk.Size
	}
	if why := m.preflight(ctx, size, pkg.Applicability.OS); why != "" {
		// Not enough disk or battery: wait, do not fail.
		_, _ = m.mutate(name, func(s *StageState) { s.RetryAfter, s.LastError = now.Add(preflightRetry), why })
		rep.State, rep.Detail = TargetDeferred, why
		return rep, nil
	}

	// Do not consume a retry, discard the payload, or cache a prior allow.
	// All staged operations, including repair and rollback, come through here.
	var allowed bool
	if m.opt.API != nil {
		allowed, err = m.opt.API.PatchInstallAllowed(ctx, tk.DeploymentID, tk.PackageID)
	}
	if err != nil || !allowed {
		detail := "control plane did not authorize this install to start"
		if err != nil {
			m.fatal(err)
			detail = "could not confirm permission to start with the control plane"
		}
		_, _ = m.mutate(name, func(s *StageState) {
			s.RetryAfter, s.LastError = m.now().Add(preflightRetry), detail
		})
		rep.Detail = detail
		return rep, fmt.Errorf("%w: %s", ErrInstallNotAllowed, detail)
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	if now := m.now(); !now.Before(tk.NotAfter) || decide(tk.Policy, now, trig).Action != ActInstall {
		rep.Detail = "ticket or install window expired while checking permission"
		return rep, fmt.Errorf("%w: %s", ErrInstallNotAllowed, rep.Detail)
	}

	// The pre-install script, from the signed ticket (prepost.go). If it
	// fails, this device's install stops here: nothing is installed and the
	// failure is reported in the pre_script class, which is not retried.
	var scripts []protocol.PatchScriptOutcome
	if tk.PreScript != nil {
		out := m.runPatchScript(ctx, tk, protocol.PatchScriptPre, tk.PreScript)
		scripts = append(scripts, out)
		if out.ExitCode != 0 || out.TimedOut || out.Error != "" {
			detail := preScriptDetail(out)
			_, _ = m.mutate(name, func(s *StageState) {
				s.State, s.LastError, s.Detail, s.ExitCode = TargetFailed, detail, detail, out.ExitCode
				s.FailureClass, s.Scripts, s.AdminRequested = string(failclass.PreScript), scripts, false
			})
			m.Wake()
			return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: TargetFailed,
				ExitCode: out.ExitCode, Detail: detail}, nil
		}
	}

	// Persist `installing` BEFORE running the installer. If this write fails
	// nothing is installed: we could not recover from a crash otherwise.
	if _, err := m.mutate(name, func(s *StageState) {
		s.State, s.Trigger, s.TriggerID = TargetInstalling, string(trig.Kind), triggerID
		s.Attempts++
		s.FailureClass = ""
		s.LastError, s.Detail, s.ExitCode = "", "", 0
	}); err != nil {
		e := fmt.Errorf("could not persist the installing state, install not started: %w", err)
		return failedReport(tk, e), e
	}

	res := m.runPlatform(ctx, tk, pkg, it.PayloadPath())

	final := TargetFailed
	detail := res.Detail
	switch res.State {
	case "installed":
		final = TargetInstalled
	case "pending_reboot":
		final = TargetPendingReboot
	case "not_applicable":
		// P10: not a failure, and no retry is used.
		final = TargetNotApplicable
		detail = "not applicable: " + res.Detail
	case "deferred":
		// P10: Windows must restart for an earlier change first (wusa
		// 0x80070BC9). Nothing was installed: keep the payload and wait for
		// the restart instead of failing and using a retry.
		final = TargetDeferred
	}

	// G-07: run post-install health checks when the ticket carries them.
	if final == TargetInstalled && len(tk.HealthChecks) > 0 && m.opt.Platform != nil {
		hcs := make([]patchtypes.HealthCheck, len(tk.HealthChecks))
		for i, c := range tk.HealthChecks {
			hcs[i] = patchtypes.HealthCheck{Type: c.Type, Name: c.Name}
		}
		ok, hd := m.opt.Platform.Health(ctx, hcs)
		if !ok {
			final = TargetFailed
			detail = "health_check_failed: " + hd
		}
	}

	// The post-install script runs after an install that took (or waits
	// for a restart). Its failure is recorded, not a reason to call a
	// successful install failed.
	if tk.PostScript != nil && (final == TargetInstalled || final == TargetPendingReboot) {
		scripts = append(scripts, m.runPatchScript(ctx, tk, protocol.PatchScriptPost, tk.PostScript))
	}

	it2, merr := m.mutate(name, func(s *StageState) {
		s.State, s.Detail, s.ExitCode, s.AdminRequested = final, detail, res.ExitCode, false
		s.Scripts, s.FailureClass = scripts, ""
		s.RebootPending = final == TargetPendingReboot
		if final == TargetFailed || final == TargetDeferred {
			s.LastError = detail
		}
		if final == TargetDeferred {
			s.DeferredUntil, s.RetryAfter = time.Time{}, m.now().Add(preflightRetry)
		}
	})
	if merr != nil {
		m.log.Error("could not persist the install result", "item", name, "err", merr)
	}
	if it2 != nil && final != TargetFailed && final != TargetDeferred {
		it2.RemovePayload()
	}
	if final == TargetPendingReboot {
		m.maybeReboot(ctx, tk)
	}
	// A servicing restart was needed: later MSU installs in this cycle wait
	// for it (wusa would fail with 0x80070BC9).
	if res.State == "deferred" && tk.Kind == "msu" && uint32(res.ExitCode) == exitFailRebootRequired {
		m.restartQueued = true
		m.markRestartWanted()
	}
	if final == TargetPendingReboot && tk.Kind == "msu" {
		m.restartQueued = true
	}
	// G-12: trigger a fresh inventory after a successful install so the
	// server verifies the new version promptly (within ~20 s).
	if final == TargetInstalled {
		m.rescan.Store(true)
	}
	m.Wake()
	return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: final, ExitCode: res.ExitCode, Detail: detail}, nil
}

// runPlatform calls the OS installer (or uninstaller for a rollback) and maps a
// panic to a failed Result. The installer is never cancelled by a shutdown: a
// half-applied update is worse than a late stop.
func (m *Manager) runPlatform(ctx context.Context, tk protocol.PatchTicket, pkg manifest.Package, payload string) (res Result) {
	defer func() {
		if v := recover(); v != nil {
			res = Result{State: "failed", ExitCode: -1, Detail: fmt.Sprintf("installer panicked: %v", v)}
		}
	}()
	plat := m.opt.Platform
	if plat == nil {
		return Result{State: "failed", ExitCode: -1, Detail: "no platform integration on this device"}
	}
	// KeepAppsOpen=true means do NOT close apps (close = !tk.KeepAppsOpen).
	ictx := withCloseApps(context.WithoutCancel(ctx), !tk.KeepAppsOpen)
	if tk.Operation == protocol.PatchOpRollback {
		u, ok := plat.(uninstaller)
		if !ok {
			return Result{State: "failed", ExitCode: -1, Detail: "rollback is not supported on platform " + plat.Name()}
		}
		return m.afterRollback(pkg, u.Uninstall(ictx, pkg))
	}
	if pkg.Kind == manifest.KindNative {
		// Installed by the OS's own tool from the vendor's source, pinned
		// to the signed version and read back afterwards (native.go).
		if tk.Operation == protocol.PatchOpRollback {
			return Result{State: "failed", ExitCode: -1, Detail: "native-source packages are not rolled back by a deployment"}
		}
		env := defaultNativeEnv()
		if m.opt.native != nil {
			env = *m.opt.native
		}
		return installNative(ictx, env, pkg)
	}
	if stopped, stop := m.beforeWrite(ictx, pkg); stop {
		return stopped
	}
	if tk.Operation == protocol.PatchOpRepair {
		if r, ok := plat.(repairer); ok {
			return r.Repair(ictx, pkg, payload)
		}
		// A platform without its own repair re-runs the installer. That is
		// what an EXE silent install and a macOS pkg reinstall already do.
		return plat.Install(ictx, pkg, payload)
	}
	return plat.Install(ictx, pkg, payload)
}

// repairer re-applies a package that is already on the machine.
type repairer interface {
	Repair(ctx context.Context, p manifest.Package, file string) Result
}

// maybeReboot restarts only if the signed reboot policy allows it right now.
func (m *Manager) maybeReboot(ctx context.Context, tk protocol.PatchTicket) {
	if tk.Policy.RebootPolicy != protocol.RebootNever && m.rebootManaged() {
		// G-11: record health checks for evaluation after the restart, so the
		// Manager itself (not only the legacy agent loop) re-checks them.
		if len(tk.HealthChecks) > 0 {
			hcs := make([]patchtypes.HealthCheck, len(tk.HealthChecks))
			for i, c := range tk.HealthChecks {
				hcs[i] = patchtypes.HealthCheck{Type: c.Type, Name: c.Name}
			}
			m.rememberRebootHealth(tk.DeploymentID, tk.PackageID, hcs, 0, "")
		}
		// The tenant's reboot policy decides when (reboot.go): ask, defer,
		// then force in the window.
		m.noteRebootPending()
		m.log.Info("restart required; handled by the tenant reboot policy")
		m.Wake()
		return
	}
	if !rebootAllowed(tk.Policy, m.now()) {
		m.log.Info("restart required; withheld by the reboot policy", "policy", tk.Policy.RebootPolicy)
		return
	}
	if m.opt.Platform == nil {
		return
	}
	if err := m.opt.Platform.Reboot(ctx, "Restart required to finish installing an approved update."); err != nil {
		m.log.Error("restart failed", "err", err)
		return
	}
	// G-11: record health checks for evaluation after the restart.
	if len(tk.HealthChecks) > 0 {
		hcs := make([]patchtypes.HealthCheck, len(tk.HealthChecks))
		for i, c := range tk.HealthChecks {
			hcs[i] = patchtypes.HealthCheck{Type: c.Type, Name: c.Name}
		}
		m.rememberRebootHealth(tk.DeploymentID, tk.PackageID, hcs, 0, "")
	}
	m.log.Info("restart scheduled to finish the update")
}

// --- preflight ---------------------------------------------------------------

func (m *Manager) preflight(ctx context.Context, size int64, osName string) string {
	if m.opt.Preflight != nil {
		return m.opt.Preflight(ctx, size)
	}
	var cond hostConditions = nativeConditions{}
	if c, ok := m.opt.Platform.(hostConditions); ok {
		cond = c
	}
	pol := defaultPreinstall(osName)
	return preflightCheck(ctx, cond, m.log, []string{systemVolume(), m.store.Root}, size, pol)
}

// preflightCheck is the disk and battery gate shared by download and install.
// "" means go ahead; otherwise the reason to wait. An unreadable disk or power
// state never blocks (the OS does not tell us).
func preflightCheck(ctx context.Context, cond hostConditions, log *slog.Logger, paths []string, size int64, pol patchtypes.PreinstallPolicy) string {
	need := 2 * size
	if min := int64(pol.MinFreeDiskMB) << 20; min > need {
		need = min
	}
	seen := map[string]bool{}
	for _, path := range paths {
		if seen[path] {
			continue
		}
		seen[path] = true
		_ = os.MkdirAll(path, 0o700)
		free, err := cond.FreeDisk(path)
		if err != nil {
			log.Warn("free disk space unknown; not blocking", "path", path, "err", err)
			continue
		}
		if free < need {
			return fmt.Sprintf("not enough free disk space on %s: %s free, need %s; will retry", path, fmtSize(free), fmtSize(need))
		}
	}
	if pol.MinBatteryPct > 0 {
		p, err := cond.Power(ctx)
		if err != nil {
			log.Warn("power status unknown; not blocking", "err", err)
		} else if p.HasBattery && !p.OnAC && p.Percent >= 0 && p.Percent < pol.MinBatteryPct {
			return fmt.Sprintf("on battery at %d%% (need AC power or at least %d%%); will retry", p.Percent, pol.MinBatteryPct)
		}
	}
	return ""
}

// --- the end-user prompt -------------------------------------------------------

func (m *Manager) startPrompt(ctx context.Context, name string, tk protocol.PatchTicket, pkg manifest.Package) {
	m.mu.Lock()
	if m.prompting[name] {
		m.mu.Unlock()
		return
	}
	m.prompting[name] = true
	m.mu.Unlock()

	go func() {
		defer func() {
			if v := recover(); v != nil {
				m.log.Error("patch prompt panicked; continuing", "panic", v)
			}
			m.mu.Lock()
			delete(m.prompting, name)
			m.mu.Unlock()
		}()
		m.promptAndAct(ctx, name, tk, pkg)
	}()
}

// promptAndAct asks once and applies the answer through decide(). NoAnswer
// changes nothing: it is not consent, and it does not move the deferral clock.
func (m *Manager) promptAndAct(ctx context.Context, name string, tk protocol.PatchTicket, pkg manifest.Package) {
	now := m.now()
	// Marked before asking: a crash during the dialog must not re-prompt in a
	// tight loop.
	_, _ = m.mutate(name, func(s *StageState) { s.PromptedAt = now })

	pr := buildPrompt(tk, pkg, now)
	choice, err := m.opt.Prompter.Ask(ctx, pr)
	if err != nil {
		if !errors.Is(err, ErrPromptUnsupported) {
			m.log.Debug("prompt failed; treated as no answer", "item", name, "err", err)
		}
		choice = NoAnswer
	}
	if !pr.CanDefer {
		choice = NoAnswer // an informational notice carries no decision
	}

	switch choice {
	case InstallNow:
		m.runInstall(ctx, name, Trigger{Kind: TriggerUser}, "")
	case Defer:
		d := decide(tk.Policy, m.now(), Trigger{Kind: TriggerDefer})
		if d.Action != ActDefer {
			m.log.Info("deferral refused by policy", "item", name, "why", d.Reason)
			return
		}
		_, derr := m.mutate(name, func(s *StageState) {
			s.State, s.DeferredUntil, s.PromptedAt = TargetDeferred, d.DeferUntil, m.now()
			s.DeferCount++
		})
		if derr != nil {
			m.log.Warn("could not record the deferral", "item", name, "err", derr)
			return
		}
		m.Wake()
	}
}

func buildPrompt(tk protocol.PatchTicket, pkg manifest.Package, now time.Time) Prompt {
	title := strings.TrimSpace(pkg.Title)
	if title == "" {
		title = tk.PackageID
	}
	pr := Prompt{Title: "Software update ready"}
	canDefer := tk.Policy.DeadlineAt != nil && !pastDeadline(tk.Policy, now)
	pr.CanDefer = canDefer
	if tk.Policy.DeadlineAt != nil {
		pr.DeadlineAt = *tk.Policy.DeadlineAt
	}
	switch {
	case canDefer:
		pr.Message = fmt.Sprintf("%s is ready to install on this computer.\n\nInstall now, or later? It will be installed automatically after %s.\n\nYes = install now, No = remind me later.",
			title, pr.DeadlineAt.Local().Format("Mon 2 Jan 15:04"))
	default:
		pr.Message = fmt.Sprintf("%s is ready and will be installed automatically at the scheduled time.", title)
	}
	return pr
}

// --- sync ----------------------------------------------------------------------

// graph of the states a device may report in order (the server rejects a skip).
var reportEdges = map[string][]string{
	TargetAssigned:    {TargetDownloading, TargetFailed},
	TargetDownloading: {TargetStaged, TargetFailed},
	TargetStaged:      {TargetInstalling, TargetDeferred, TargetFailed},
	TargetDeferred:    {TargetStaged},
	// P10: an installer that says "not applicable", or a wusa run that must
	// wait for a restart, is reported as such, not as a failure.
	TargetInstalling:    {TargetInstalled, TargetFailed, TargetPendingReboot, TargetNotApplicable, TargetDeferred},
	TargetPendingReboot: {TargetInstalled, TargetFailed},
}

// nextHop returns the next state to report on the way from `reported` (what the
// server last accepted) to `state` (what the device is in). The server's state
// machine forbids skipping, so a device that went staged -> installing ->
// installed while offline reports installing first, then installed.
func nextHop(reported, state string) (string, bool) {
	if reported == state || state == TargetAssigned {
		return "", false
	}
	type step struct{ at, first string }
	seen := map[string]bool{reported: true}
	queue := []step{}
	for _, n := range reportEdges[reported] {
		queue = append(queue, step{n, n})
		seen[n] = true
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if s.at == state {
			return s.first, true
		}
		for _, n := range reportEdges[s.at] {
			if !seen[n] {
				seen[n] = true
				queue = append(queue, step{n, s.first})
			}
		}
	}
	return state, true // unknown path: say what we are and let the server judge
}

type sentReport struct {
	name, deployment, hop string
	prestage              bool
}

// prestageReport is what a pre-download tells the server: sent when its state
// changed since the server last heard, and as a progress heartbeat while it
// downloads.
func prestageReport(tk protocol.PatchTicket, st StageState) (protocol.PatchPrestageReport, bool) {
	var state string
	switch st.State {
	case TargetDownloading:
		state = protocol.PatchPrestageDownloading
	case TargetPrestaged:
		state = protocol.PatchPrestageDownloaded
	case TargetFailed:
		state = protocol.PatchPrestageFailed
	default:
		return protocol.PatchPrestageReport{}, false // assigned: nothing yet
	}
	if st.Reported == st.State && st.State != TargetDownloading {
		return protocol.PatchPrestageReport{}, false
	}
	detail := st.Detail
	if detail == "" {
		detail = st.LastError
	}
	return protocol.PatchPrestageReport{
		DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: state, Detail: detail,
		BytesDone: st.BytesDone, BytesTotal: st.BytesTotal, TicketID: tk.TicketID,
	}, true
}

// maybeSync syncs when the server has news to hear (urgent), a state change
// forced it, or the interval has passed: stagedSyncEvery while work is parked on
// the device (so cancellations and re-issued tickets arrive), idleSyncEvery
// otherwise (fresh inventory). The loop itself runs every 30s, but an idle or
// merely waiting device does not call the server that often. It returns true
// when the manager must stop.
func (m *Manager) maybeSync(ctx context.Context, urgent, holding bool) bool {
	now := m.now()
	forced := m.syncForced.Swap(false)
	every := idleSyncEvery
	if holding {
		every = stagedSyncEvery
	}
	if !forced && !urgent && now.Sub(m.lastSync) < every {
		return false
	}
	if m.opt.API == nil {
		return false
	}
	return m.sync(ctx, now)
}

func (m *Manager) sync(ctx context.Context, now time.Time) (stop bool) {
	req := protocol.PatchSyncRequest{AgentVersion: m.opt.AgentVersion, LenientTickets: true, PrestageCapable: true}
	if m.opt.Keys != nil {
		req.KeyRotationSeq = m.opt.Keys.Seq()
		// A device with no patch key asks for the bootstrap document.
		req.NoPatchKeys = m.needsKeyBootstrap()
	}
	// A "Scan now" is taken off the flag only once a sync carrying the fresh
	// inventory got through: a failed sync puts it back, and the inventory
	// time with it, so the next sync carries it rather than waiting a TTL.
	rescan, prevInvAt := m.rescan.Swap(false), m.invAt
	if plat := m.opt.Platform; plat != nil && (rescan || m.invAt.IsZero() || now.Sub(m.invAt) >= inventoryTTL) {
		if f, err := plat.Facts(); err == nil {
			req.Hostname, req.OS, req.OSVersion, req.Build, req.Arch = f.Hostname, f.OS, f.OSVersion, f.Build, f.Arch
		}
		if inv, reboot, err := plat.Inventory(); err == nil {
			m.osReboot = reboot
			if !reboot {
				// G-11: the OS no longer reports a restart pending — run the
				// post-reboot health checks that were recorded before the
				// restart (legacy reboothealth.go logic, now in the Manager).
				m.runPostRebootHealth(ctx, reboot)
				// The OS no longer reports a restart pending: if ours was
				// scheduled, or pending since before this agent started,
				// it has happened.
				m.mu.Lock()
				st := m.loadReboot()
				m.mu.Unlock()
				if !st.PendingSince.IsZero() && (!st.ForcedAt.IsZero() || st.PendingSince.Before(m.started)) {
					m.noteRebootDone()
				}
			}
			req.Inventory = make([]protocol.PatchInventoryItem, 0, len(inv))
			for _, it := range inv {
				req.Inventory = append(req.Inventory, protocol.PatchInventoryItem{
					Kind: it.Kind, ID: it.ID, Name: it.Name, Version: it.Version, Source: it.Source,
					Scope: it.Scope, Hidden: it.Hidden, View: it.View, Provisioned: it.Provisioned,
					UpgradeCode: it.UpgradeCode, Ref: it.Ref,
				})
			}
			req.NativeSources = m.nativeSources()
		} else {
			m.log.Debug("inventory unavailable for the patch sync", "err", err)
		}
		m.invAt = now // retry after the TTL either way
	}

	req.RebootPending = m.osReboot
	m.rebootReport(&req)
	// Wake-on-LAN addresses and the nearest download source (wol.go,
	// sources.go).
	req.NICs = m.nics()
	if m.dl != nil && m.dl.Sources != nil {
		req.Source = m.dl.Sources.Latest()
	}

	var sent []sentReport
	items, _ := m.store.List()
	for _, it := range items {
		tk, ok := peekTicket(it.Signed) // ids only; nothing acts on this
		if !ok {
			continue
		}
		st := it.State
		if tk.Operation == protocol.PatchOpPrestage {
			// A pre-download has no server target (the deployment waits for
			// approval): it is reported on its own list, never as a target
			// (which the server would reject as "no such assignment").
			if r, ok := prestageReport(tk, st); ok {
				req.Prestaged = append(req.Prestaged, r)
				sent = append(sent, sentReport{name: it.Name(), deployment: tk.DeploymentID, hop: st.State, prestage: true})
			}
			continue
		}
		hop, has := nextHop(st.Reported, st.State)
		if !has && st.State != TargetDownloading {
			continue
		}
		if !has {
			hop = TargetDownloading // progress heartbeat
		}
		r := protocol.PatchTargetReport{
			DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: hop,
			Detail: st.Detail, ExitCode: st.ExitCode, Trigger: st.Trigger,
			BytesDone: st.BytesDone, BytesTotal: st.BytesTotal, TicketID: tk.TicketID,
			Interrupted: hop == TargetFailed && st.Interrupted,
			FromSite:    hop == TargetStaged && st.FromSite,
			Scripts:     st.Scripts,
		}
		if hop == TargetFailed {
			r.FailureClass = st.FailureClass
		}
		if r.Detail == "" {
			r.Detail = st.LastError
		}
		if hop == TargetDeferred {
			// A zero time is a wait for a restart (P10): send none.
			if !st.DeferredUntil.IsZero() {
				r.DeferredUntil = st.DeferredUntil.UTC().Format(time.RFC3339)
			}
			r.DeferCount = st.DeferCount
		}
		req.Targets = append(req.Targets, r)
		sent = append(sent, sentReport{name: it.Name(), deployment: tk.DeploymentID, hop: hop})
	}

	resp, err := m.opt.API.PatchSync(ctx, req)
	if err != nil {
		if rescan {
			m.rescan.Store(true)
		}
		if req.Inventory != nil {
			m.invAt = prevInvAt
		}
		if m.fatal(err) {
			return true
		}
		// The loop's own cadence retries; there is no tight retry here.
		m.log.Debug("patch sync failed", "err", err)
		return false
	}
	m.lastSync = now

	// Reports the server took: remember them, and keep going if more hops remain.
	more := false
	for _, s := range sent {
		if s.prestage {
			// Remember what the server heard, only while the item is still
			// the pre-download that was reported.
			m.mu.Lock()
			if it, lerr := m.store.Load(s.name); lerr == nil && it.isPrestage() && it.State.State == s.hop {
				it.State.Reported = s.hop
				_ = it.Save(m.now())
			}
			m.mu.Unlock()
			continue
		}
		if reason, rejected := resp.Reject[s.deployment]; rejected {
			m.log.Warn("patch report rejected by the server", "deployment", s.deployment, "state", s.hop, "reason", reason)
			if strings.Contains(reason, "no such assignment") {
				m.purge(s.name)
			}
			continue
		}
		it, merr := m.mutate(s.name, func(st *StageState) { st.Reported = s.hop })
		if merr == nil && it != nil {
			if _, again := nextHop(it.State.Reported, it.State.State); again {
				more = true
			}
		}
	}
	for dep, reason := range resp.Reject {
		if strings.HasPrefix(dep, "ticket:") {
			m.log.Warn("server could not refresh a ticket", "key", dep, "reason", reason)
		}
	}
	m.applyBlocked(resp.Blocked)
	m.applyCancel(resp.Cancel)
	m.setRebootPolicy(resp.RebootPolicy)
	// Keys first: a re-issued ticket may be signed by a key this very
	// response introduces. A bootstrap (keyless device only) comes before
	// the rotations, which chain from the keys it pins.
	m.applyKeyBootstrap(resp.KeyBootstrap)
	m.applyKeyRotations(resp.KeyRotations)
	m.applyTickets(resp.Tickets)
	m.applyDiscardPrestage(resp.DiscardPrestage)
	m.applyPrestage(resp.Prestage)
	if resp.RestartRequested && m.opt.Platform != nil {
		if err := m.opt.Platform.Reboot(ctx, "Administrator requested a restart."); err != nil {
			m.log.Warn("remote restart failed", "err", err)
		}
	}
	if more {
		m.Wake()
	}
	return false
}

// purge removes an item unless it is mid-install.
func (m *Manager) purge(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, err := m.store.Load(name)
	if err != nil || it.State.State == TargetInstalling {
		return
	}
	_ = it.Remove()
}

func (m *Manager) applyCancel(deployments []string) {
	if len(deployments) == 0 {
		return
	}
	want := map[string]bool{}
	for _, d := range deployments {
		want[d] = true
	}
	items, _ := m.store.List()
	for _, it := range items {
		if tk, ok := peekTicket(it.Signed); ok && want[tk.DeploymentID] {
			m.log.Info("deployment cancelled by the server; purging the staged item", "item", it.Name())
			m.purge(it.Name())
		}
	}
}

// applyTickets replaces the ticket of an item with a re-issued one, but only
// after it verifies like any other ticket.
func (m *Manager) applyTickets(tickets []protocol.SignedPatchTicket) {
	for _, sig := range tickets {
		tk, _, err := m.opt.Trust.VerifyTicket(sig)
		if err != nil {
			m.log.Warn("re-issued ticket does not verify; keeping the current one", "err", err)
			continue
		}
		m.mu.Lock()
		if it, ok := m.store.Find(tk.DeploymentID, tk.PackageID); ok {
			if it.isPrestage() {
				// The approved ticket for a pre-download: Put turns it into
				// an ordinary assignment, keeping the verified payload.
				if _, err := m.store.Put(sig, tk, m.now()); err != nil {
					m.log.Warn("could not take the approved ticket for a pre-download", "item", it.Name(), "err", err)
				}
			} else if err := it.ReplaceTicket(sig); err != nil {
				m.log.Warn("could not store the re-issued ticket", "item", it.Name(), "err", err)
			}
		}
		m.mu.Unlock()
	}
	if len(tickets) > 0 {
		m.Wake()
	}
}

// applyPrestage takes the prestage (download-only) tickets of deployments
// still waiting for approval. Each must verify as a prestage ticket; the
// payload is then downloaded in the background like any other, and nothing
// installs from it.
func (m *Manager) applyPrestage(tickets []protocol.SignedPatchTicket) {
	added := false
	for _, sig := range tickets {
		tk, _, err := m.opt.Trust.VerifyPrestageTicket(sig)
		if err != nil {
			m.log.Warn("prestage ticket does not verify; not downloading", "err", err)
			continue
		}
		m.mu.Lock()
		_, perr := m.store.PutPrestage(sig, tk, m.now())
		m.mu.Unlock()
		if perr != nil {
			m.log.Warn("could not record a pre-download", "deployment", tk.DeploymentID, "err", perr)
			continue
		}
		added = true
	}
	if added {
		m.Wake()
	}
}

// applyDiscardPrestage deletes the pre-downloaded payload of each named
// deployment (rejected, cancelled, superseded, or this device left the
// approved scope). An item already held under the approved install ticket is
// not a pre-download any more and is left alone.
func (m *Manager) applyDiscardPrestage(deployments []string) {
	if len(deployments) == 0 {
		return
	}
	want := map[string]bool{}
	for _, d := range deployments {
		want[d] = true
	}
	items, _ := m.store.List()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range items {
		tk, ok := peekTicket(it.Signed)
		if !ok || !want[tk.DeploymentID] {
			continue
		}
		cur, err := m.store.Load(it.Name())
		if err != nil || !cur.isPrestage() {
			continue
		}
		m.log.Info("deployment will not be installed here; discarding the pre-downloaded payload", "item", it.Name())
		_ = cur.Remove()
	}
}
