// Package agent wires the endpoint agent together.
//
// The shape is the one in docs/ARCHITECTURE.md §4:
//
//	collectors -> decision loop -> verdict -> spool -> sync
//
// Nothing in the observation path waits on the network. The decision loop reads
// policy from a local cache and writes results to a local spool; uploading is a
// separate goroutine that can fail, back off, and retry for a week without the
// endpoint noticing.
package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/activitylog"
	"github.com/dataspace-security/dssone/internal/agent/avinventory"
	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/agent/devicefacts"
	"github.com/dataspace-security/dssone/internal/agent/discovery"
	agentexc "github.com/dataspace-security/dssone/internal/agent/exceptions"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/agent/policycache"
	"github.com/dataspace-security/dssone/internal/agent/printstamp"
	"github.com/dataspace-security/dssone/internal/agent/procstat"
	"github.com/dataspace-security/dssone/internal/agent/quarantine"
	"github.com/dataspace-security/dssone/internal/agent/quietfim"
	agentremote "github.com/dataspace-security/dssone/internal/agent/remote"
	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/agent/software"
	"github.com/dataspace-security/dssone/internal/agent/spool"
	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/agent/throttle"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// observationBuffer is how many observations may queue ahead of the decision
// loop.
//
// Bounded on purpose. An unbounded channel turns a burst -- a sync client
// rewriting ten thousand files -- into unbounded memory growth on someone's
// laptop, and the agent's memory ceiling is a hard product requirement. When
// this fills, collectors block, which is the correct backpressure: better to
// notice a file late than to be killed by the OOM killer and notice nothing.
const observationBuffer = 1024

// Agent is a running endpoint agent.
type Agent struct {
	cfg config.Config
	// actions tracks quarantine and encryption work started off the
	// decision path (goAction), so shutdown waits for their events to be
	// spooled before closing the spool.
	actions sync.WaitGroup
	id      config.Identity
	// relaySrv is the patch relay while this device is one (relay_glue.go).
	relaySrv relaySrvPtr
	// identityCopied: see Options.IdentityCopied.
	identityCopied bool
	// Presence (presence.go). hbInterval is the server-requested interval in
	// nanoseconds, zero until one is asked for; beatNow wakes the heartbeat
	// loop early; departedAt is when a goodbye was sent (unix nanoseconds),
	// zero once the machine is back; announces is Health.AnnouncesDeparture.
	hbInterval atomic.Int64
	beatNow    chan struct{}
	departedAt atomic.Int64
	// vault is the quarantine vault (quarantine_glue.go); nil when it could
	// not be opened, in which case a quarantine verdict still blocks.
	vault *quarantine.Vault
	// appCtl is the compiled app-control list (appcontrol_glue.go).
	appCtl appControlState
	// fileKeys are the workspace's file keys (encrypt verdict, filekeys.go).
	fileKeys *fileKeyStore
	// networkObserver mirrors the heartbeat answer's designation (network.go).
	networkObserver atomic.Bool
	// avProducts is the last look at the antivirus and EDR products here
	// (Rule 22, avscan.go).
	avProducts avinventory.Cache
	// decideTimes is how long synchronous decisions took (latency.go).
	decideTimes decisionWindow
	// enforcementMu orders kill-switch readings (applyEnforcement).
	enforcementMu   sync.Mutex
	enforcementAsOf time.Time
	announces       bool
	powerEvents     <-chan PowerEvent
	log             *slog.Logger
	// user is the account the agent attributes activity to when a
	// collector cannot say -- also what an approval request names as the
	// person waiting on it.
	user  string
	spool *spool.Spool
	cache *policycache.Cache
	loop  *decision.Loop
	// ocr is whether tesseract was found at start, for the heartbeat.
	ocr bool
	// shim answers the kernel enforcement driver. Present on every platform;
	// only Windows has a driver to talk to it.
	shim *verdict.Server
	// scanner finds sensitive data at rest. The collectors see data in motion;
	// this is the other half of "where is our data".
	scanner *discovery.Scanner
	// browser answers the web channel: uploads and pastes into pages, which no
	// file collector can see and no proxy can decrypt (ADR-0005).
	browser *browser.Server
	// software reports installed applications on a schedule -- fleet
	// visibility's first slice, a different question from anything the
	// decision loop answers: not "did sensitive data move" but "what is on
	// this device".
	software *software.Reporter
	// patch installs OS updates/applications. It is the absorbed offline
	// patcher engine, folded in so there is one agent binary that does both
	// DLP and patch install. It is a DISTINCT path from the DLP decision loop
	// above: command-driven (update/uninstall/patch_status over the long-poll
	// channel) and FAIL-SAFE (it installs nothing without a verified, approved,
	// entitled patch), the opposite posture to the fail-open DLP core.
	patch *patchengine.CommandEngine
	// patchMgr runs the two-phase patch flow (stage, download, then install on
	// a trigger or at the deadline) in its own goroutines. Nil on a device that
	// has no pinned patch key and nothing staged: an unpatched fleet runs
	// nothing. patchHook replaces its Run (tests only: it proves a panic in the
	// patch path leaves the DLP loops running).
	patchMgr  *patchengine.Manager
	patchHook func(ctx context.Context)

	// updater replaces this binary when the control plane offers a new
	// agent version (internal/agent/selfupdate). Nil when the agent was not
	// told its own path, which only tests do.
	updater *selfupdate.Updater
	// stopRun ends Run early, and restarting says it was to be restarted
	// into a new binary.
	stopRun    context.CancelFunc
	restarting atomic.Bool

	// client is replaced on certificate renewal, so it is guarded.
	clientMu sync.RWMutex
	client   *client.Client

	collectors []collector.Collector
	// printStamps correlates Windows print-path stamp ACKs with spooler jobs.
	// Nil-safe: Took returns false when unset.
	printStamps *printstamp.Cache

	started time.Time
	// procMeter measures this process for the heartbeat's cpu_percent and
	// rss_bytes. Set by Run; nil before it, when the heartbeat falls back to
	// the runtime's own figure and no CPU.
	procMeter *procstat.Meter
	// facts reads the machine facts the heartbeat carries (devicefacts).
	facts      *devicefacts.Collector
	crashes    atomic.Int64
	suppressed atomic.Bool
	// dropped is events decided but not written to the spool, and
	// evalErrors observations the loop could not evaluate. DLP-5: both are
	// reported on the heartbeat; neither used to be read by anything.
	dropped    atomic.Int64
	evalErrors atomic.Int64
	// updateRequired: the control plane last said this version is below
	// its minimum supported one.
	updateRequired atomic.Bool
	inspects       atomic.Int64
	verdicts       atomic.Int64

	// activity is the device's full activity log (activity.go), nil when
	// switched off; actCounts the per-channel counts the heartbeat carries.
	activity  *activitylog.Store
	actCounts activityCounters

	// guard is tamper protection: the signed settings, the pinned fields,
	// the uninstall code and service hardening (tamper_hooks.go).
	guard *tamper.Guard
	// tamperEvents is the guard's detection count as of the heartbeat in
	// flight, so its answer clears only what it carried.
	tamperEvents atomic.Int64

	// exceptions are the approved exceptions this device enforces, and the
	// offline codes typed into it (exceptions.go). exceptionKick asks the
	// exceptions loop to fetch now; exceptionFastUntil (unix nanoseconds)
	// is when it may go back to its slow interval.
	exceptions         *agentexc.Store
	exceptionKick      chan struct{}
	exceptionFastUntil atomic.Int64
	exceptionInterval  time.Duration

	// scripts runs the console's signed script jobs (scripts.go); built on
	// the first one.
	scripts *scriptJobs
	// ops is the signed ops document and network isolation; quietFIM is
	// file-integrity monitoring of the built-in watch sets (ops.go).
	ops      *isolation.Manager
	quietFIM *quietfim.Monitor
	// remote runs remote connect sessions: verifies each grant and relays
	// between the helper in the person's desktop session and the control
	// plane (remotesession.go).
	remote *agentremote.Manager
}

// Options assemble an agent.
type Options struct {
	Config   config.Config
	Identity config.Identity
	// IdentityCopied: Identity was enrolled on another machine (PRD 32).
	// Reported on every heartbeat so the console flags the clone.
	IdentityCopied bool
	// PowerEvents carries the service manager's suspend, shutdown and resume
	// notices (Windows); nil where there is none.
	PowerEvents <-chan PowerEvent
	Version     string
	Log         *slog.Logger

	// Collectors overrides the default set. Empty means every channel this
	// platform supports.
	//
	// A real product requirement, not only a test seam: an admin investigating
	// agent load needs to be able to turn a channel off without uninstalling.
	//
	// This used to say that licence tiers gate which channels a device may
	// watch. They do not, and nothing has ever made them: licensing counts seats
	// and a term and deliberately carries no feature field, because a field in
	// every licence that gates nothing is worse than no field. See
	// internal/license.
	Collectors []collector.Collector

	// PatchRun replaces the patch manager's Run. A test seam only: it lets a
	// test prove that a failing or panicking patch path leaves the DLP loops
	// running. Production leaves it nil.
	PatchRun func(ctx context.Context)

	// Executable is this binary's path, which self-update replaces; empty
	// leaves self-update off. Supervised says a service manager restarts the
	// agent when it exits, without which it will not update itself.
	Executable string
	Supervised bool
	// Harden and Hardened apply and read service hardening for tamper
	// protection. Set by the command only for a Windows system service; nil
	// everywhere else, where there is nothing to harden.
	Harden   func(on bool) error
	Hardened func() (bool, error)

	// ExceptionInterval overrides DefaultExceptionInterval: how often the
	// device asks whether its approved exceptions changed. Tests only.
	ExceptionInterval time.Duration
}

func New(opt Options) (*Agent, error) {
	if err := opt.Config.Validate(); err != nil {
		return nil, err
	}
	if !opt.Identity.Valid() {
		return nil, errors.New("agent: identity is not enrolled")
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}

	// Before anything reads the configuration: while tamper protection is
	// on, the server address and mode are the signed ones, whatever
	// config.json or a flag now says.
	//
	// The guard keeps its settings floor and the pinned fields of the
	// document at it in identity.json. Until the agent below exists nothing
	// else writes that file, so Open writes it directly; after, every write
	// goes through saveSettingsFloor, under the lock a certificate renewal
	// takes, so neither can put back an older value than the other wrote.
	var self *Agent
	id := opt.Identity
	guard, enforced := tamper.Open(opt.Config, tamper.Options{
		Identity: opt.Identity, Log: opt.Log, Harden: opt.Harden, Hardened: opt.Hardened,
		SaveFloor: func(seq int64, pin config.SettingsPin) error {
			if self != nil {
				return self.saveSettingsFloor(seq, pin)
			}
			next, ok := config.WithSettingsFloor(id, seq, pin)
			if !ok {
				return nil
			}
			if err := config.SaveIdentity(opt.Config.DataDir, next); err != nil {
				return err
			}
			id = next
			return nil
		},
	})
	opt.Config, opt.Identity = enforced, id

	key, err := config.SpoolKey(opt.Config.DataDir)
	if err != nil {
		return nil, err
	}
	cipher, err := spool.NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	queue, err := spool.Open(spool.Options{
		Dir:      opt.Config.DataDir + string(os.PathSeparator) + "spool",
		MaxBytes: opt.Config.SpoolMaxBytes,
		Cipher:   cipher,
	})
	if err != nil {
		return nil, err
	}
	// The activity log is sealed with the spool's key: on disk it is no more
	// readable than the spool is.
	actLog, err := openActivity(opt.Config.DataDir+string(os.PathSeparator)+"activity",
		opt.Config.ActivityLogDisabled, opt.Config.ActivityRetentionDays, opt.Config.ActivityMaxBytes, cipher)
	if err != nil {
		return nil, err
	}

	if len(opt.Identity.BundleSigningKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("agent: enrollment did not supply a bundle signing key to pin")
	}
	cache, err := policycache.Open(
		opt.Config.DataDir+string(os.PathSeparator)+"policy",
		ed25519.PublicKey(opt.Identity.BundleSigningKey))
	if err != nil {
		return nil, err
	}

	api, err := client.New(opt.Config.ServerURL, opt.Identity, opt.Config.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}

	user := collectors.CurrentUser()
	actor := func() collector.Actor {
		return collector.Actor{User: user, Process: "dssone-agent"}
	}

	stampCache := printstamp.NewCache(0)
	enabled := opt.Collectors
	if len(enabled) == 0 {
		printCol := collectors.NewPrintCollector(actor)
		printCol.SetStampCache(stampCache)
		enabled = []collector.Collector{
			collectors.NewFileCollector(opt.Config.WatchPaths, actor),
			collectors.NewRemovableCollector(actor),
			collectors.NewNetworkShareCollector(actor),
			// OneDrive, Google Drive, Dropbox and iCloud Drive folders, read
			// from each client's own configuration: cloud_sync.
			collectors.NewCloudSyncCollector(actor),
			collectors.NewClipboardCollector(actor),
			printCol,
			collectors.NewFIMCollector(opt.Config.FIMPaths, opt.Config.DataDir,
				opt.Config.FIMInterval, actor),
		}
	} else {
		for _, c := range enabled {
			if pc, ok := c.(*collectors.PrintCollector); ok {
				pc.SetStampCache(stampCache)
			}
		}
	}

	// OCR when tesseract or dssone-ocr-worker is installed; nothing changes
	// when neither is present, and the heartbeat says so.
	ocr := extract.NewEnterpriseOCR(extract.FindTesseract(), extract.FindOCRWorker())
	scheduler := decision.NewPriorityScheduler(decision.SchedulerConfig{})

	grants := agentexc.Open(agentexc.Options{
		Dir:      opt.Config.DataDir,
		DeviceID: opt.Identity.DeviceID,
		Pinned:   ed25519.PublicKey(opt.Identity.BundleSigningKey),
		Log:      opt.Log,
	})

	a := &Agent{
		guard:          guard,
		cfg:            opt.Config,
		id:             opt.Identity,
		identityCopied: opt.IdentityCopied,
		beatNow:        make(chan struct{}, 1),
		announces:      announcesDeparture(opt.PowerEvents != nil, opt.Config.UserMode),
		powerEvents:    opt.PowerEvents,
		log:            opt.Log,
		user:           user,
		spool:          queue,
		activity:       actLog,
		vault:          openVaultOrNil(opt.Config.DataDir, opt.Log),
		fileKeys:       openFileKeysOrNil(opt.Config.DataDir, opt.Log),
		cache:          cache,
		ocr:            ocr.Available(),
		// The device's approved exceptions are laid over the verified bundle
		// on every decision; the cache itself is never changed.
		loop: decision.New(grantedBundles{Cache: cache, grants: grants}, decision.Options{
			MaxInspectBytes: opt.Config.MaxInspectBytes,
			Enforce:         opt.Config.Mode == config.ModeEnforce,
			AgentVersion:    opt.Version,
			DefaultUser:     user,
			DeviceID:        opt.Identity.DeviceID,
			OS:              decision.AgentOS(),
			OCR:             ocr,
			Scheduler:       scheduler,
			// "Approve once": a decision claims the single-use grant it
			// was waived by, and the caller spends it once the operation
			// went ahead (decision.Loop.Settle).
			Grants: grants,
			Log:    opt.Log,
		}),
		client:      api,
		collectors:  enabled,
		printStamps: stampCache,
		patchHook:   opt.PatchRun,

		exceptions:        grants,
		exceptionKick:     make(chan struct{}, 1),
		exceptionInterval: opt.ExceptionInterval,
	}
	self = a
	a.newOps(opt.Executable)
	a.wirePolicyContext()
	a.remote = newRemoteManager(a)
	a.shim = verdict.New(verdict.Options{
		Decider: shimDecider{a}, Log: opt.Log,
		// Per-policy fail-closed (ADR-0004 control 2): consulted only when the
		// decision budget expires, and only true in enforce mode with an
		// applicable fail-closed blocking policy. Never a default.
		FailClosed: func(r verdict.Request) bool {
			return a.loop.FailClosedFor(verdict.ObservationOf(r))
		},
		// The kernel shims report NT paths and SIDs (Windows) or a uid
		// (macOS); this turns them into the drive-letter paths and account
		// names policy is written in. Nil on Linux.
		Enrich: verdict.PlatformEnrich(),
		// The engine's content byte budget charges what the loop will in fact
		// hold: at most the loop's inspect budget of content per decision.
		// Without it the engine's worst case is MaxInFlight full-size
		// inspections, a gigabyte, and the OOM killer takes the agent down
		// instead of shedding requests it cannot fit.
		InspectBytes: opt.Config.MaxInspectBytes,
	})
	a.browser = browser.New(browser.Options{
		Decider: browserDecider{a}, Log: opt.Log,
		AssistantHosts: opt.Config.AssistantHosts,
		// ai_prompt is a paid DLP add-on. The assistant channels are watched
		// only when the verified bundle makes the feature effective; the base
		// web-channel enforcement (uploads, pastes) is never gated here, so the
		// core DLP path stays fail-open (ADR-0004). Consulted live so a bundle
		// change takes effect on the next request.
		AIAssistantEnabled: func() bool { return a.cache.FeatureOn("dlp", "ai_prompt") },
		// Offline exception codes typed into the block panel, and the outcome
		// of exception requests, from the store above (exceptions.go).
		Exceptions: exceptionDesk{a},
	})
	a.scanner = discovery.New(discovery.Options{
		Roots:        opt.Config.ScanPaths,
		DataDir:      opt.Config.DataDir,
		DeviceID:     opt.Identity.DeviceID,
		Bundles:      cache,
		Detectors:    a.loop.Detectors,
		Publisher:    findingPublisher{a},
		Log:          opt.Log,
		Interval:     opt.Config.ScanInterval,
		OCR:          ocr,
		EnableDAROCR: cache.FeatureOn("dlp", "dar_ocr"),
		// A new agent version may classify differently, so it starts the
		// incremental index over (discovery/index.go).
		ContentVersion: opt.Version,
		// Rule 21 / PRD Part L: the background scan waits while the laptop
		// is on battery, and while someone is using the machine (for at most
		// four hours at a stretch, so a machine in use all day is still
		// scanned); it holds the agent to a tenth of a core while it runs, on
		// a thread at the OS's background CPU and I/O priority.
		Busy: (&throttle.Gate{
			OnBattery: onBatteryCached(time.Minute),
			IdleFor:   throttle.IdleFor,
		}).Busy,
		Pace:       throttle.NewLimiter(throttle.DefaultScanShare).Pace,
		Background: throttle.RunInBackground,
	})
	// Fold in the OS patch install engine. It is command-driven (no loop of
	// its own; see Run) and fail-safe. The platform is the per-OS integration;
	// its logs live under the agent data dir alongside everything else. A
	// platform that cannot be built on this OS leaves a.patch able to refuse
	// cleanly rather than nil-panic, so the agent still runs DLP.
	plat, perr := patchengine.NativePlatform(opt.Config.DataDir + string(os.PathSeparator) + "patch-logs")
	if perr != nil {
		opt.Log.Warn("patch install engine unavailable on this platform; patch commands will fail safe", "err", perr)
	}
	// G-13: when the state was enrolled with -platform sim, build the sim
	// platform instead of the native one.
	if s, err := patchengine.LoadState(opt.Config.DataDir); err == nil && s.Platform == "sim" {
		if plat, err = patchengine.PlatformFor(s, opt.Config.DataDir); err != nil {
			opt.Log.Warn("sim platform unavailable; patch commands will fail safe", "err", err)
		}
	}
	// Tickets are verified under the patch signing keys pinned at enrollment,
	// never the policy key. A device enrolled while the patch control plane
	// was off has none: it refuses every install until its patch sync fetches
	// the keys in a bootstrap document signed by the pinned bundle key
	// (patchengine.ApplyBootstrap). Without a bundle key it cannot verify that
	// either, and only re-enrolling helps.
	trust, pinned := patchTrust(opt.Identity, cache)
	canBootstrap := pinned == 0 && len(opt.Identity.BundleSigningKey) == ed25519.PublicKeySize
	switch {
	case canBootstrap:
		opt.Log.Warn("no patch signing key is pinned on this device yet; it will be fetched automatically from the server, and patch installs are refused until then")
	case pinned == 0:
		opt.Log.Warn("no patch signing key and no bundle signing key are pinned on this device; patch installs will be refused until it re-enrolls")
	}
	a.patch = patchengine.NewCommandEngine(plat, opt.Log, trust)
	// Off Windows the installed-software list comes from the patch
	// platform's package inventory (software.DefaultLister covers Windows
	// only); a nil platform keeps the default.
	var invSrc inventorySource
	if plat != nil {
		invSrc = plat
	}
	a.software = software.New(software.Options{
		Lister:    softwareLister(runtime.GOOS, invSrc),
		Publisher: softwarePublisher{a},
		Log:       opt.Log,
		Interval:  opt.Config.SoftwareInventoryInterval,
	})
	a.software.SetAssess(func(ctx context.Context, items []software.Item) {
		a.assessVulnerabilities(ctx, plat, items)
	})

	// The two-phase manager exists only where patching can happen: a device
	// with a pinned patch key, one that can fetch its key (bootstrap), or one
	// that still holds staged work from before. Its failure to build is
	// logged and leaves DLP untouched.
	if pinned > 0 || canBootstrap || patchengine.HasStagedState(opt.Config.DataDir) {
		mgr, merr := patchengine.NewManager(patchengine.ManagerOptions{
			DataDir:      opt.Config.DataDir,
			Trust:        trust,
			Platform:     plat,
			API:          patchAPI{a},
			Keys:         newPatchKeyStore(a, trust.Ring),
			Prompter:     patchengine.NewPrompter(),
			Log:          opt.Log,
			AgentVersion: opt.Version,
			// PRD Part L: large payloads wait for an unmetered network.
			Metered: throttle.Metered,
			// A presigned URL must be https unless the control plane itself
			// is plain http (the lab/insecure-transport setup).
			AllowHTTP: api.BaseIsHTTP(),
			// Fetch from the site's relays first, and serve what this
			// device downloads when it is a relay (feature 35).
			Relay:     &patchengine.RelayClient{Identity: a.relayIdentity},
			OnFetched: a.relayAdd,
			// Pre/post-install scripts carried in signed tickets run
			// through the script runner (patchops.go).
			Scripts: a.runPatchScript,
			// The device's distribution region from the signed ops
			// document: its relays and object store when the site has none.
			Region: a.ops.Distribution,
			// No Fatal: a rejected certificate is retried like any other
			// failure on the next cycle. See rejectedRetry.
		})
		if merr != nil {
			opt.Log.Warn("patch manager unavailable; staged patches will not be processed", "err", merr)
		} else {
			a.patchMgr = mgr
			a.patch.SetManager(mgr)
		}
	}

	if opt.Executable != "" {
		u, err := selfupdate.New(selfupdate.Options{
			DataDir: opt.Config.DataDir, Exe: opt.Executable, Running: opt.Version,
			Key:        ed25519.PublicKey(opt.Identity.BundleSigningKey),
			UserMode:   opt.Config.UserMode,
			Insecure:   opt.Config.InsecureSkipVerify,
			Supervised: opt.Supervised,
			// A package install (.deb, .rpm, .msi, .pkg) takes the new
			// version as the release's package, installed by the system's
			// installer; see selfupdate/package.go.
			Package: selfupdate.DetectPackage(runtime.GOOS, opt.Executable),
			Download: func(ctx context.Context, version, file string) (io.ReadCloser, error) {
				return a.api().AgentUpdateFile(ctx, version, file)
			},
			Restart: a.restartForUpdate,
			// PRD Part L: tens of megabytes wait for an unmetered network,
			// unless the server says this version is no longer supported.
			Metered: throttle.Metered,
			Log:     opt.Log,
		})
		if err != nil {
			opt.Log.Warn("agent self-update unavailable", "err", err)
		} else {
			a.updater = u
		}
	}
	return a, nil
}

// restartForUpdate runs once a new binary is in place, or when the console
// asks for a restart: one more heartbeat, so the console hears "restarting"
// from this binary rather than silence, then Run winds down and returns
// selfupdate.ErrRestart, and the service manager starts the agent again.
func (a *Agent) restartForUpdate() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := a.api().Heartbeat(ctx, a.heartbeat()); err != nil {
		a.log.Debug("could not report the restart", "err", err)
	}
	a.restarting.Store(true)
	if a.stopRun != nil {
		a.stopRun()
	}
}

// Run starts every loop and returns when ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	ctx, a.stopRun = context.WithCancel(ctx)
	defer a.stopRun()
	a.started = time.Now()
	a.procMeter = procstat.NewMeter()
	a.facts = devicefacts.New()
	a.log.Info("agent starting",
		"device_id", a.id.DeviceID,
		"mode", a.cfg.Mode,
		"bundle_version", a.cache.Version(),
		"collectors", len(a.collectors))

	observations := make(chan collector.Observation, observationBuffer)

	var wg sync.WaitGroup
	start := func(name string, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer a.recoverLoop(name)
			fn()
		}()
	}

	for _, c := range a.collectors {
		c := c
		// Each collector writes to its own small channel, and collector.Tag
		// stamps the collector's name on what it emits before it reaches the
		// shared one: that name becomes the event's source_component.
		tagged := make(chan collector.Observation, 16)
		start("collector-tag:"+c.Name(), func() { collector.Tag(ctx, c.Name(), tagged, observations) })
		start("collector:"+c.Name(), func() {
			if err := c.Run(ctx, tagged); err != nil && ctx.Err() == nil {
				a.log.Warn("collector stopped", "collector", c.Name(), "err", err)
			}
		})
	}
	// Print-path stamp ACKs (Windows named pipe). Off Windows this idles until
	// cancel; without a loaded print processor every stamp stays false.
	start("printstamp", func() {
		if err := printstamp.ListenNamedPipe(ctx, a.printStamps, a.log); err != nil && ctx.Err() == nil {
			a.log.Warn("printstamp stopped", "err", err)
		}
	})

	// One decision worker per core, capped. Content inspection is CPU-bound and
	// the agent's whole budget is 2% of one core averaged -- more workers would
	// finish a burst faster and blow the ceiling doing it.
	workers := min(runtime.NumCPU(), 4)
	for i := 0; i < workers; i++ {
		start("decide", func() { a.decideLoop(ctx, observations) })
	}

	start("upload", func() { a.uploadLoop(ctx) })
	start("heartbeat", func() { a.heartbeatLoop(ctx) })
	start("wake-watch", func() { a.wakeWatch(ctx) })
	start("network", func() { a.networkLoop(ctx) })
	start("network-scan", func() { a.networkScanLoop(ctx) })
	start("av-inventory", func() { a.avInventoryLoop(ctx) })
	start("app-control", func() { a.appControlLoop(ctx) })
	start("host-report", func() { a.hostReportLoop(ctx) })
	start("file-keys", func() { a.fileKeysLoop(ctx) })
	start("open-socket", func() { a.openSocketLoop(ctx) })
	start("session", func() { a.sessionLoop(ctx) })
	start("app-channels", func() { a.appChannelsLoop(ctx) })
	start("screen-capture", func() { a.screenCaptureLoop(ctx) })
	start("print-gate", func() { a.printGateLoop(ctx) })
	start("patch-relay", func() { a.relayLoop(ctx) })
	if a.powerEvents != nil {
		start("power", func() { a.powerLoop(ctx, a.powerEvents) })
	}
	start("policy", func() { a.policyLoop(ctx) })
	start("commands", func() { a.commandLoop(ctx) })
	start("shim", func() { a.shimLoop(ctx) })
	if addr := strings.TrimSpace(a.cfg.AIProxyListen); addr != "" {
		start("ai-proxy", func() { a.serveAIProxy(ctx, addr) })
	}
	// The patch manager is the FAIL-SAFE path and shares nothing with the DLP
	// loops above except this recover wrapper: if it panics or errors, the
	// collectors, decision loop, spool and upload keep running (ADR-0004).
	if a.patchMgr != nil || a.patchHook != nil {
		start("patch", func() {
			if a.patchHook != nil {
				a.patchHook(ctx)
				return
			}
			a.patchMgr.Run(ctx)
		})
	}
	// Discovery (data-at-rest scanning) is a paid DLP add-on. It runs only
	// when the operator has not disabled it AND the verified bundle makes the
	// feature effective for this device. FeatureOn fails closed with no
	// verified bundle. This gate withholds only the add-on scanner; the
	// collectors and decision loop (the core DLP path) start unconditionally
	// above, so gating never turns core protection off (ADR-0004 fail-open).
	if !a.cfg.ScanDisabled && a.cache.FeatureOn("dlp", "discovery") {
		start("discovery", func() { a.scanner.Run(ctx) })
	} else if !a.cfg.ScanDisabled {
		a.log.Info("discovery scanner not started: feature not effective for this device")
	}
	if !a.cfg.SoftwareInventoryDisabled {
		start("software", func() { a.software.Run(ctx) })
	}
	if !a.cfg.BrowserDisabled {
		start("browser", func() { a.browserLoop(ctx) })
	}
	// Unconditional, unlike browserLoop: it drains a.browser's own filing
	// queue and polls, work that is meaningful whenever anything -- the
	// built-in listener above or a test's own, via ServeBrowser -- is
	// driving that same browser.Server. A deployment with the channel
	// disabled just never has anything to drain or poll.
	start("approvals", func() { a.approvalLoop(ctx) })
	start("false-positives", func() { a.falsePositiveLoop(ctx) })
	start("activity", func() { a.activityLoop(ctx) })
	start("exceptions", func() { a.exceptionLoop(ctx) })
	// IT operations: the ops document, isolation (which puts back an
	// isolation held from before a restart, and ends one whose time is up,
	// network or not) and quiet FIM. Each capability is off until the
	// tenant's owner switches it on.
	start("ops", func() { a.opsLoop(ctx) })
	// Windows Update for Business and configuration baselines, from the
	// same signed document (osconfig_glue.go).
	start("osconfig", func() { a.osConfigLoop(ctx) })
	start("isolation", func() { a.ops.Run(ctx, 0) })
	start("fim", func() { a.quietFIM.Run(ctx) })
	start("remote", func() { a.remoteLoop(ctx) })
	if a.updater != nil {
		start("selfupdate", func() { a.updater.Run(ctx) })
	}

	<-ctx.Done()
	a.log.Info("agent stopping")

	// Collectors exit on ctx; draining observations lets in-flight work finish
	// rather than being lost.
	wg.Wait()
	a.drain(observations)
	a.waitActions(actionDrainTimeout)
	a.closeActivity()

	err := a.spool.Close()
	if a.restarting.Load() {
		if err != nil {
			a.log.Warn("spool did not close cleanly before the restart", "err", err)
		}
		return selfupdate.ErrRestart
	}
	return err
}

// recoverLoop keeps one failing loop from taking the process down.
//
// A crashed agent is a machine with no protection and no telemetry saying so.
// The crash counter goes to the server on the next heartbeat, which is what
// makes a bad release visible during a staged rollout instead of after it.
func (a *Agent) recoverLoop(name string) {
	if v := recover(); v != nil {
		a.crashes.Add(1)
		a.log.Error("loop panicked", "loop", name, "panic", v)
	}
}

func (a *Agent) decideLoop(ctx context.Context, in <-chan collector.Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-in:
			if !ok {
				return
			}
			a.handle(obs)
		}
	}
}

// handle evaluates one observation and spools the result.
func (a *Agent) handle(obs collector.Observation) {
	defer func() {
		if v := recover(); v != nil {
			// One malformed file must not stop the loop. This is the code that
			// parses attacker-influenced content, so it is where a panic is
			// most likely and least acceptable.
			a.crashes.Add(1)
			a.log.Error("decision panicked", "path", obs.Object.Path, "panic", v)
		}
	}()

	result, err := a.loop.Evaluate(obs)
	if err != nil {
		a.evalFailed(obs, err)
		return
	}
	// A collector reports what already happened, or what enforcement has
	// already stopped: a single-use grant that waived it is spent unless the
	// operation was stopped after all.
	a.loop.Settle(result, !result.Applied)
	a.verdicts.Add(1)
	if result.Inspected {
		a.inspects.Add(1)
	}
	// Every evaluated observation goes to the activity log, flagged or not;
	// the branches below decide only what also becomes an event.
	a.noteActivity(result,
		a.shouldQuarantine(result) || a.shouldEncrypt(result) || worthReporting(result), obs.Channel)

	// Allowed-and-uninteresting activity is not worth a round trip. Without
	// this an idle laptop still ships tens of thousands of events a day saying
	// nothing happened, and the 100 MB/day uplink budget is gone.
	if a.shouldQuarantine(result) {
		a.goAction(func() { a.quarantineAndRecord(result, "collector") })
		return
	}
	if a.shouldEncrypt(result) {
		a.goAction(func() { a.encryptAndRecord(result, "collector") })
		return
	}
	if !worthReporting(result) {
		return
	}

	if err := a.spool.Append(result.Event); err != nil {
		a.dropped.Add(1)
		a.log.Warn("could not spool event", "err", err)
	}
}

// evalFailed records an observation the decision loop could not evaluate.
//
// DLP-5: these used to be dropped without a trace. Counted always and
// reported on the heartbeat as eval_errors; logged first and then every
// hundredth, so a systematic failure -- every file on a share erroring the
// same way -- is a few lines rather than one per file.
func (a *Agent) evalFailed(obs collector.Observation, err error) {
	n := a.evalErrors.Add(1)
	if n == 1 || n%100 == 0 {
		a.log.Warn("could not evaluate an observation; nothing was recorded for it",
			"channel", obs.Channel, "path", obs.Object.Path, "err", err, "eval_errors", n)
	}
}

// worthReporting decides what leaves the endpoint.
func worthReporting(r decision.Result) bool {
	if r.Excluded {
		// Outside the monitoring scope: there is nothing to report, and the
		// empty event must not be spooled as if there were.
		return false
	}
	switch r.Verdict {
	case "", "allow":
		// Any detector hit is reported, whatever the label: a single match
		// under an allow verdict is exactly what a false-negative review
		// looks for, and it used to vanish unless a rule logged it
		// (docs/design/ACTIVITY_LOG.md §3b).
		if len(r.Event.Matches) > 0 {
			return true
		}
		// Still report an allowed operation when sensitive data was involved:
		// "restricted data went to a USB stick and policy permitted it" is
		// exactly what a compliance review needs to see. Every label above
		// INTERNAL counts, including HIGHLY_RESTRICTED and tenant labels —
		// not only the two names this used to hard-code.
		return sensitiveLabel(r.Event.Classification.Label)
	default:
		return true
	}
}

func sensitiveLabel(label string) bool {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "", "PUBLIC", "INTERNAL":
		return false
	default:
		return true
	}
}

func (a *Agent) drain(in <-chan collector.Observation) {
	for {
		select {
		case obs, ok := <-in:
			if !ok {
				return
			}
			a.handle(obs)
		default:
			return
		}
	}
}

// --- Sync loops -----------------------------------------------------------

// NonPersistentUpload is the upload interval on a non-persistent VDI
// desktop (PRD 32): the queue lives on a disk the next logout discards.
const NonPersistentUpload = 5 * time.Second

// actionDrainTimeout bounds how long shutdown waits for quarantine and
// encryption already under way to spool their events.
const actionDrainTimeout = 10 * time.Second

// goAction runs f (a quarantine or encryption and its event) off the
// decision path, tracked so shutdown can wait for it.
func (a *Agent) goAction(f func()) {
	a.actions.Add(1)
	go func() {
		defer a.actions.Done()
		f()
	}()
}

// waitActions waits up to d for goAction work to finish; reports false
// (and logs) when some was still running.
func (a *Agent) waitActions(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		a.actions.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		a.log.Warn("quarantine or encryption still running at shutdown; its event may be lost", "waited", d)
		return false
	}
}

// finalFlush uploads what is queued, for a few seconds, as the agent stops.
func (a *Agent) finalFlush() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		sent, _, err := a.uploadBatch(ctx)
		if err != nil {
			// A transient failure (the network coming back up, a 5xx) is
			// retried within the same budget; a rejected credential is not.
			if errors.Is(err, client.ErrUnauthorized) {
				return
			}
			select {
			case <-ctx.Done():
			case <-time.After(finalFlushRetry):
			}
			continue
		}
		if sent == 0 {
			return
		}
	}
}

// finalFlushRetry is the pause between attempts of the final flush.
const finalFlushRetry = 500 * time.Millisecond

func (a *Agent) uploadLoop(ctx context.Context) {
	backoff := newBackoff()
	ticker := time.NewTicker(a.cfg.UploadInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// A non-persistent VDI desktop loses its disk at logout, and
			// with it every event still queued: one last bounded flush.
			if a.cfg.Instance != nil && a.cfg.Instance.NonPersistent {
				a.finalFlush()
			}
			return
		case <-ticker.C:
		}

		for {
			sent, ack, err := a.uploadBatch(ctx)
			if err != nil {
				if errors.Is(err, client.ErrUnauthorized) {
					if !a.waitAfterRejection(ctx) {
						return
					}
					break
				}
				wait := uploadPause(err, ack, backoff)
				a.log.Debug("upload failed, backing off", "err", err, "retry_in", wait)
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				break
			}
			if sent == 0 {
				backoff.reset()
				break // spool is empty
			}
			// The batch was taken. If the server asked us to slow down, honour
			// that before the next batch rather than draining in a tight loop;
			// nothing was dropped, the rest stays in the spool.
			if wait := uploadPause(nil, ack, backoff); wait > 0 {
				a.log.Debug("control plane asked for backpressure, pacing uploads", "retry_in", wait)
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}
	}
}

// Caps on how long one upload pause may last. A 429 hint is honoured up to the
// client's own clamp; a soft-backpressure hint on a 200 is advice about pacing,
// so it gets a tighter ceiling.
const (
	maxRateLimitPause    = 15 * time.Minute
	maxBackpressurePause = 5 * time.Minute
)

// uploadPause decides how long the upload loop waits after one attempt. It is
// pure so the policy can be tested without a network:
//
//   - A rate-limited error waits at least what the server asked (and at least
//     a second), jittered upward only so the fleet spreads out without anyone
//     retrying early. It does not grow the exponential backoff: the server is
//     healthy, it is just asking for room.
//   - Any other error is a failure and uses the exponential backoff.
//   - A success that carried backpressure waits the jittered hint (capped) and
//     resets the backoff, because the server did answer.
//   - A plain success waits for nothing.
func uploadPause(err error, ack protocol.BatchAck, b *backoff) time.Duration {
	if err != nil {
		var limited *client.RateLimitedError
		if errors.As(err, &limited) {
			d := max(limited.RetryAfter, time.Second)
			// Jitter is symmetric; keep only the upward half so the pause is
			// never shorter than the server's hint.
			return min(max(jitter(d), d), maxRateLimitPause)
		}
		return b.next()
	}
	b.reset()
	if ack.Backpressure {
		return min(jitter(ack.RetryAfter), maxBackpressurePause)
	}
	return 0
}

// uploadBatch sends one batch and acknowledges what the server took. It also
// returns the server's acknowledgement so the caller can pace itself on the
// backpressure hint it carries.
func (a *Agent) uploadBatch(ctx context.Context) (int, protocol.BatchAck, error) {
	entries, err := a.spool.Peek(a.cfg.UploadBatchSize)
	if err != nil {
		return 0, protocol.BatchAck{}, err
	}
	if len(entries) == 0 {
		return 0, protocol.BatchAck{}, nil
	}

	batch := protocol.EventBatch{Events: make([]protocol.Event, 0, len(entries))}
	byEventID := make(map[string]string, len(entries))
	for _, e := range entries {
		e.Event.SentAt = time.Now().UTC()
		batch.Events = append(batch.Events, e.Event)
		byEventID[e.Event.EventID] = e.Name
	}

	ack, err := a.api().Upload(ctx, batch)
	if err != nil {
		return 0, ack, err
	}

	// Remove everything the server has a final answer about. Rejected events
	// are removed too: the server will never accept them, and retrying forever
	// would wedge the queue behind one bad event.
	var done []string
	for _, id := range ack.Accepted {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
		}
	}
	for _, id := range ack.Duplicate {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
		}
	}
	for id, reason := range ack.Rejected {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
			a.log.Warn("event rejected by control plane", "event_id", id, "reason", reason)
		}
	}

	if err := a.spool.Ack(done); err != nil {
		return 0, ack, err
	}
	return len(done), ack, nil
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	backoff := newBackoff()
	// Set after a recovery: the first renewal supersedes the certificate the
	// recovery was proved with, which stays usable for recovery until then.
	renewSoon := false
	// Jitter the first beat so a fleet restarted together does not arrive in
	// lockstep for the rest of its life.
	timer := time.NewTimer(jitter(a.heartbeatEvery()))
	defer timer.Stop()

	// A loop that is stuck (not failing) logs nothing of its own, and the
	// device just goes quiet in the console. Watch it from outside.
	var lastOK atomic.Int64
	lastOK.Store(time.Now().UnixNano())
	go a.watchHeartbeats(ctx, &lastOK)
	failures := 0

	for {
		select {
		case <-ctx.Done():
			// The machine is shutting down or the agent is being stopped:
			// say so, unless a power notice already did, so the silence that
			// follows is not reported as a lost device.
			a.sayGoodbye(stopReason())
			return
		case <-timer.C:
		case <-a.beatNow:
		}
		if a.holdingBeats(time.Now()) {
			timer.Reset(goodbyeHold)
			continue
		}

		// A certificate that has already expired cannot reach the control plane
		// at all -- the handshake fails -- so no heartbeat, upload or poll below
		// would get an answer. Recover it first. This is what lets a laptop that
		// was off the network for longer than the certificate lasts report again
		// by itself; the events it queued meanwhile are still on disk.
		if client.CertificateExpired(a.id, time.Now()) {
			err := a.recoverCertificate(ctx)
			switch {
			case errors.Is(err, client.ErrRecoveryRefused):
				// Not the end of the device. The server answers every refusal the
				// same way, and that includes the ones that pass: its list of
				// issuers failing to load, an administrator reinstating a device
				// they had revoked. Stopping for good would turn a bad minute on
				// the server into a machine nobody can reach until someone visits
				// it, so ask again, slowly. It costs the server one small request
				// an hour from a device that is being refused.
				a.log.Error("the control plane will not renew our expired certificate; "+
					"re-enrollment may be required, trying again later", "retry_in", recoveryRefusedRetry)
				timer.Reset(recoveryRefusedRetry)
				continue
			case err != nil:
				a.log.Warn("certificate recovery failed", "err", err)
				timer.Reset(backoff.next())
				continue
			}
			backoff.reset()
			renewSoon = true

			// A certificate issued a moment ago that this machine already thinks
			// has expired means its clock is wrong, by more than the certificate's
			// whole life. Recovering again would only issue another one every
			// beat; saying so, and waiting, is the useful thing to do.
			if client.CertificateExpired(a.id, time.Now()) {
				a.log.Error("the system clock is far ahead of the control plane's; "+
					"a newly issued certificate already looks expired", "retry_in", recoveryRefusedRetry)
				timer.Reset(recoveryRefusedRetry)
				continue
			}
		}

		a.beforeBeat(ctx)
		beat := a.heartbeat()
		resp, err := a.api().Heartbeat(ctx, beat)
		switch {
		case errors.Is(err, client.ErrUnauthorized):
			a.log.Error("control plane rejected our certificate; re-enrollment may be required, "+
				"trying again later", "retry_in", rejectedRetry)
			timer.Reset(rejectedRetry)
			continue
		case err != nil:
			failures++
			if failures == 3 || failures%12 == 0 {
				a.log.Warn("heartbeat failed", "err", err, "consecutive", failures)
			} else {
				a.log.Debug("heartbeat failed", "err", err)
			}
			timer.Reset(backoff.next())
			continue
		}
		failures = 0
		lastOK.Store(time.Now().UnixNano())
		backoff.reset()
		// Heard from as an ordinary beat: any goodbye before it is over.
		a.departedAt.Store(0)
		a.adoptServerInterval(resp.HeartbeatSeconds)
		a.networkObserver.Store(resp.NetworkObserver)

		// Only now is the discard count safe to clear. A spool overflows
		// because the uplink is down, which is exactly when a heartbeat fails
		// -- so clearing the counter when it is read rather than when it is
		// acknowledged would lose the number in the one situation it exists to
		// report. Committed rather than zeroed, so events discarded while this
		// beat was in flight are still counted.
		a.spool.CommitDrops(beat.Health.Drops)
		a.actCounts.commit(beat.Health.ActivityCounts)

		// Rules are never judged at a time earlier than this: a clock set
		// back must not keep an expired allow alive.
		a.loop.ObserveServerTime(resp.ServerTime)

		if resp.RenewCertificate || renewSoon {
			if err := a.renew(ctx); err != nil {
				a.log.Warn("certificate renewal failed", "err", err)
			} else {
				renewSoon = false
			}
		}

		if !resp.EnforcementUnknown {
			a.applyEnforcement(resp.EnforcementDisabled, resp.EnforcementReason, resp.ServerTime)
		}
		a.afterBeat(resp)

		if resp.UpdateRequired != nil && !a.updateRequired.Swap(true) {
			a.log.Warn("this agent version is no longer supported by the control plane; updating as soon as an update is offered",
				"running", resp.UpdateRequired.RunningVersion, "minimum", resp.UpdateRequired.MinimumVersion)
		} else if resp.UpdateRequired == nil {
			a.updateRequired.Store(false)
		}
		if a.updater != nil {
			a.updater.SetRequired(resp.UpdateRequired != nil)
			a.updater.CheckedIn()
			if resp.AgentUpdate != nil {
				a.updater.Offer(*resp.AgentUpdate)
			}
		}

		timer.Reset(jitter(a.heartbeatEvery()))
	}
}

// BundleVersion is the policy version the agent currently holds.
//
// Zero means it has never received one, in which case it allows and logs
// everything -- so this is the difference between "nothing matched" and
// "nothing was evaluated", which is worth being able to ask from outside.
func (a *Agent) BundleVersion() int64 { return a.cache.Version() }

// ExtensionStaleAfter is how long the browser extension may go without saying
// hello before the device is reported as not having one.
//
// The extension says hello on every browser start and on a timer, so a gap
// longer than this means it was disabled, removed, or the browser has not been
// opened. All three are worth seeing in the console and none is distinguishable
// from the agent's side -- which is exactly why ADR-0005 says detection rather
// than prevention is the goal here.
const ExtensionStaleAfter = 4 * time.Hour

// watchHeartbeats warns, at most every 15 minutes, while no heartbeat has
// succeeded for three intervals.
func (a *Agent) watchHeartbeats(ctx context.Context, lastOK *atomic.Int64) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var warned time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			since := now.Sub(time.Unix(0, lastOK.Load()))
			if since > 3*a.heartbeatEvery() && now.Sub(warned) > 15*time.Minute {
				warned = now
				a.log.Warn("no heartbeat has reached the control plane", "for", since.Round(time.Second).String())
			}
		}
	}
}

func (a *Agent) heartbeat() protocol.Heartbeat {
	// Resolved here rather than read from the last evaluation: a laptop that has
	// received a content pack and not yet inspected a file is still running that
	// pack, and reporting the built-in set would be a lie the console acts on.
	contentVersion, contentRejected := a.loop.ContentState()
	// Per-detector failures, the part the pack version cannot express: a set
	// of tenant detectors can mostly work while one in it is dropped on
	// *this* build. Empty (not nil) when everything runs, so the server can
	// clear a drop it recorded once the detector is fixed.
	customRejected := a.loop.CustomRejected()
	depth, bytes := a.spool.Stats()
	shim := a.shim.Stats()
	web := a.browser.Stats()

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	// Resident memory and CPU since the last beat, from the OS. Where the OS
	// cannot say (macOS has no cgo-free resident figure), the runtime's own
	// total stands in for memory, as it always did.
	rss, cpuPercent := int64(mem.Sys), 0.0
	if a.procMeter != nil {
		if cpu, r, ok := a.procMeter.Read(); ok {
			cpuPercent = cpu
			if r > 0 {
				rss = r
			}
		}
	}

	var update *protocol.AgentUpdateStatus
	if a.updater != nil {
		update = a.updater.Status()
	}

	decisionP95, decisionSamples := a.decideTimes.p95()

	// Everything the spool has lost since the last acknowledged beat: the
	// count, and why, how important and when (spool/ledger.go). Read from a
	// ledger on disk, so a restart while the uplink was down does not erase it.
	drops := a.spool.DropReport()
	dropped := 0
	if drops != nil {
		dropped = drops.Count
	}

	hb := protocol.Heartbeat{
		Update:        update,
		DeviceID:      a.id.DeviceID,
		SentAt:        time.Now().UTC(),
		AgentVersion:  a.loop.Version(),
		BundleVersion: a.cache.Version(),
		Mode:          string(a.cfg.Mode),
		Health: protocol.Health{
			UptimeSeconds: int64(time.Since(a.started).Seconds()),
			RSSBytes:      rss,
			CPUPercent:    cpuPercent,
			SpoolDepth:    depth,
			SpoolBytes:    bytes,
			// Events this endpoint has already thrown away. The spool has
			// counted them since it was written and the count reached nothing:
			// the function that read it had no caller outside its own tests, so
			// a device silently lost telemetry and the console showed a healthy
			// green row.
			EventsDropped: dropped,
			Drops:         drops,
			SpoolBlocked:  a.spool.Blocked(),
			Crashes:       a.crashes.Load(),
			// Both of these gate staged-rollout promotion (ADR-0004 §3). A
			// build whose shim stops getting answers is failing open, which
			// means protection is off on every endpoint that took it while
			// everything outwardly looks healthy.
			VerdictTimeout: shim.Timeouts,
			// A saturated engine answers "available, allow" for every operation
			// it cannot decide: a cache-miss storm fails the whole device open,
			// and without this counter that failure is invisible.
			VerdictOverload: shim.Overloaded,
			ShimHealthy:     a.shim.ShimAttached(),
			// A disabled extension is a blind spot on the channel most people
			// actually exfiltrate through, and it is a blind spot the user
			// chooses. Reporting it turns "we have browser coverage" from a
			// claim into something the console can contradict.
			ExtensionOK: !web.LastHello.IsZero() &&
				time.Since(web.LastHello) < ExtensionStaleAfter,

			// What detection content this endpoint is actually running, as opposed
			// to what the control plane sent. The two come apart for ordinary
			// reasons and for one alarming one; see 0023_content_health.sql.
			// Reported every beat rather than once at enrollment: a device whose
			// config was edited on disk, or which was re-enrolled by hand, tells
			// the truth on its next heartbeat rather than for ever carrying what
			// it said the first time.
			InsecureTransport: a.cfg.InsecureSkipVerify,
			UserMode:          a.cfg.UserMode,
			ContentVersion:    contentVersion,
			ContentRejected:   contentRejected,
			// Which of the tenant's own detectors this build dropped, and why.
			// {} for an endpoint that runs everything it was given.
			CustomRejected: customRejected,

			// DLP-5, DLP-2, DLP-4: losses that used to leave no trace.
			EvalErrors:         a.evalErrors.Load(),
			SpoolWriteFailures: a.dropped.Load(),
			WatchOverflows:     collectors.WatchOverflows(),
			VerdictFailOpen:    shim.FailOpen,
			BrowserMissed:      web.Missed,
			IdentityCopied:     a.identityCopied,
			HeartbeatSeconds:   int(a.heartbeatEvery() / time.Second),
			DecisionP95Ms:      decisionP95,
			DecisionSamples:    decisionSamples,
			AnnouncesDeparture: a.announces,
			ActivityCounts:     a.actCounts.snapshot(),
		},
	}
	if a.activity != nil {
		st := a.activity.State()
		hb.Health.ActivityLog = &st
	}
	a.tamperHealth(&hb)
	hb.Health.BrowserInstall = browserInstallState(a.cfg.UserMode)
	if a.facts != nil {
		facts := a.facts.Collect()
		hb.Facts = &facts
	}
	hb.Health.OCR = protocol.OCRUnavailable
	if a.ocr {
		hb.Health.OCR = protocol.OCRAvailable
	}
	hb.Health.SecurityProducts = a.avProducts.Products()
	return hb
}

// policyLoop long-polls for new policy.
func (a *Agent) policyLoop(ctx context.Context) {
	backoff := newBackoff()

	for {
		if ctx.Err() != nil {
			return
		}

		signed, err := a.api().Policy(ctx, a.cache.Version())
		switch {
		case errors.Is(err, client.ErrNoNewPolicy):
			// The ordinary outcome. Poll again immediately: the server holds
			// the connection, so this is not a busy loop.
			backoff.reset()
			continue
		case errors.Is(err, client.ErrUnauthorized):
			if !a.waitAfterRejection(ctx) {
				return
			}
			continue
		case err != nil:
			// Capped well below the shared backoff's five minutes. The PRD
			// gives a published policy five minutes (p95) to reach an online
			// device, and the common failure here is not an outage but a
			// proxy or load balancer cutting a held poll: waiting five
			// minutes after each cut would spend the whole budget idle.
			wait := min(backoff.next(), policyRetryMax)
			a.log.Debug("policy poll failed", "err", err, "retry_in", wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		backoff.reset()

		bundle, err := a.cache.Install(signed)
		if err != nil {
			// A bundle that will not install is a serious signal -- a bad
			// signature, a rollback attempt, or a bundle that fails self-test.
			// The agent keeps enforcing what it has.
			a.log.Error("refused policy bundle", "version", signed.Version, "err", err)
			continue
		}
		a.log.Info("installed policy bundle",
			"version", bundle.Version, "policies", len(bundle.Policies))
	}
}

// policyRetryMax bounds the wait between failed policy polls. A minute, still
// jittered by the backoff below it: one small request a minute from a device
// that cannot hold a poll open costs nothing, and together with the server's
// 30-second recheck of held polls (agentapi.policyRecheck) it keeps the worst
// case for an online device inside the PRD's five-minute propagation target.
const policyRetryMax = time.Minute

// rejectedRetry is how long a sync loop waits after the control plane rejects
// its certificate, and recoveryRefusedRetry after a refused recovery.
//
// Rejection used to end the loop for good, on the reasoning that re-enrolling
// needs a person and asking again helps nobody. But a rejection is not always
// the end: a renewal supersedes the certificate an in-flight request was
// signed with, a clock can disagree with the server's for a while, and an
// administrator can reinstate a device. A loop that has stopped does not notice
// any of that and the machine sits silent until it is restarted. A request
// every quarter of an hour from a device being refused costs nothing.
//
// Variables so that a test can shorten them (see export_test.go); nothing else
// changes them.
var (
	rejectedRetry        = 15 * time.Minute
	recoveryRefusedRetry = time.Hour
)

// waitAfterRejection logs that the control plane rejected our certificate and
// waits rejectedRetry. It reports false if the agent was stopped meanwhile.
func (a *Agent) waitAfterRejection(ctx context.Context) bool {
	a.log.Error("control plane rejected our certificate; re-enrollment may be required, "+
		"trying again later", "retry_in", rejectedRetry)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(rejectedRetry):
		return true
	}
}

// renew swaps in a fresh certificate and rebuilds the client.
func (a *Agent) renew(ctx context.Context) error {
	renewed, err := a.api().RenewCertificate(ctx, a.id)
	if err != nil {
		return err
	}
	return a.adopt(renewed)
}

// recoverCertificate does what renew does for a device whose certificate has
// already expired, which renewal cannot reach: the handshake fails before the
// request is read. It is how a laptop that was dark for longer than the
// certificate lasts comes back with no person and no new token. The device
// proves it still holds the old key; the server decides, from what it recorded,
// whether to answer. See client.RecoverCertificate.
func (a *Agent) recoverCertificate(ctx context.Context) error {
	renewed, err := client.RecoverCertificate(ctx, a.cfg.ServerURL, a.id, a.cfg.InsecureSkipVerify)
	if err != nil {
		return err
	}
	if err := a.adopt(renewed); err != nil {
		return err
	}
	a.log.Info("certificate recovered after it had expired")
	return nil
}

// adopt makes a renewed or recovered identity the one in use, writing it to disk
// only once it is shown to work.
func (a *Agent) adopt(renewed config.Identity) error {
	if client.CARotated(a.id, renewed) {
		// A tenant CA does rotate, and there is no root above it, so this cannot
		// be settled by cryptography. What it can be is visible: a re-pin nobody
		// expected should be in a log rather than something nobody ever learns.
		a.log.Warn("the issuing certificate authority changed during renewal",
			"device_id", a.id.DeviceID)
	}

	// Build the client before writing anything.
	//
	// This ordering is the safety property, and the reverse of it was a real
	// defect. Persisting first meant a response carrying an unusable certificate
	// -- one for a different key, say -- overwrote the working credential and
	// only then failed here. The running process survived on its old in-memory
	// client and the machine was disconnected at the next reboot, long enough
	// after the fact that nobody would connect the two events. Renewal is an
	// mTLS call, so a disconnected agent cannot renew its way out: recovery is
	// a person at the keyboard.
	//
	// RenewCertificate already checks the certificate (see client/renewal.go).
	// This is the belt to that braces: whatever the checks did not anticipate,
	// a credential that cannot even construct a client never reaches the disk.
	api, err := client.New(a.cfg.ServerURL, renewed, a.cfg.InsecureSkipVerify)
	if err != nil {
		return fmt.Errorf("agent: renewed certificate is unusable, keeping the current one: %w", err)
	}

	// Now it is safe to replace what is on disk. If the process dies between
	// this and the swap below, the agent restarts holding the new certificate,
	// which works -- the server recorded it.
	//
	// The write happens under the client lock, and the patch keys and the
	// settings floor are taken from the CURRENT identity there: a key rotation
	// or a settings document applied while the renewal request was in flight
	// must not be overwritten by the older values.
	a.clientMu.Lock()
	defer a.clientMu.Unlock()
	renewed.PatchSigningKeys = a.id.PatchSigningKeys
	renewed.PatchKeySeq = a.id.PatchKeySeq
	renewed.SettingsSeq, renewed.SettingsPin = a.id.SettingsSeq, a.id.SettingsPin
	if err := config.SaveIdentity(a.cfg.DataDir, renewed); err != nil {
		return err
	}
	a.id, a.client = renewed, api

	a.log.Info("certificate renewed")
	return nil
}

// saveSettingsFloor writes the signed settings floor and its pin into
// identity.json in one write, under the lock every identity write takes.
func (a *Agent) saveSettingsFloor(seq int64, pin config.SettingsPin) error {
	a.clientMu.Lock()
	defer a.clientMu.Unlock()
	next, ok := config.WithSettingsFloor(a.id, seq, pin)
	if !ok {
		return nil
	}
	if err := config.SaveIdentity(a.cfg.DataDir, next); err != nil {
		return err
	}
	a.id = next
	return nil
}

func (a *Agent) api() *client.Client {
	a.clientMu.RLock()
	defer a.clientMu.RUnlock()
	return a.client
}

// --- Backoff --------------------------------------------------------------

// backoff is the reconnect schedule from docs/AGENT_PROTOCOL.md §4:
// 1s doubling to 5 minutes, jittered.
type backoff struct {
	current time.Duration
}

func newBackoff() *backoff { return &backoff{} }

func (b *backoff) next() time.Duration {
	const (
		base = time.Second
		max  = 5 * time.Minute
	)
	if b.current == 0 {
		b.current = base
	} else {
		b.current *= 2
		if b.current > max {
			b.current = max
		}
	}
	return jitter(b.current)
}

func (b *backoff) reset() { b.current = 0 }

// jitter spreads retries across a fleet.
//
// Without it, a control plane that comes back after an outage is hit by every
// agent it has at the same instant, and knocks itself over again.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	// ±20%.
	delta := float64(d) * 0.2
	return time.Duration(float64(d) - delta + rand.Float64()*2*delta) // #nosec G404 -- timing jitter, not a secret
}

// setEnforcementSuppressed applies the control plane's kill switch.
//
// The switch stops verdicts being applied; it does not stop the agent. The
// decision loop keeps inspecting, classifying, and reporting, so the incident
// that made someone throw the switch stays visible while it is dealt with --
// and turning it back off does not require redistributing policy.
//
// ADR-0004 §4 also calls for a path that works when the user-mode service is
// unhealthy. That belongs with the kernel shim in M2; this is the half that can
// exist while the agent is the only thing applying anything.
// applyEnforcement applies the switch from either path that carries it -- the
// heartbeat and the command long-poll -- keeping the most recent reading: a
// poll answered from a few-seconds-old cache must not undo what a heartbeat
// read a moment later.
func (a *Agent) applyEnforcement(disabled bool, reason string, asOf time.Time) {
	a.enforcementMu.Lock()
	defer a.enforcementMu.Unlock()
	if !asOf.IsZero() {
		if asOf.Before(a.enforcementAsOf) {
			return
		}
		a.enforcementAsOf = asOf
	}
	a.setEnforcementSuppressed(disabled, reason)
}

func (a *Agent) setEnforcementSuppressed(disabled bool, reason string) {
	if a.suppressed.Swap(disabled) == disabled {
		return
	}
	if disabled {
		a.log.Warn("enforcement disabled by the control plane", "reason", reason)
	} else {
		a.log.Info("enforcement re-enabled by the control plane")
	}
	a.loop.SetSuppressed(disabled)
}

// onBatteryCached reports battery power, re-reading it at most once per
// interval: macOS reads it by running pmset, which the scanner's pause loop
// must not do on every poll.
func onBatteryCached(every time.Duration) func() bool {
	var mu sync.Mutex
	var at time.Time
	var last bool
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) >= every {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			last = patchengine.OnBatteryPower(ctx)
			cancel()
			at = time.Now()
		}
		return last
	}
}

// InspectionCapabilities reports runtime-probed offline OCR capabilities and
// honest per-OS enforcement capabilities so the console never overclaims.
func (a *Agent) InspectionCapabilities() ([]extract.OCRCapabilities, []extract.EnforcementCapability) {
	return extract.ProbeOCRCapabilities(extract.FindTesseract()), decision.EnforcementCapabilityMatrix(decision.AgentOS())
}
