package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// --- fakes ------------------------------------------------------------------

type tpClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *tpClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *tpClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// tpPlat counts every call that could change the machine.
type tpPlat struct {
	mu            sync.Mutex
	installs      int
	uninstalls    int
	reboots       int
	res           Result
	items         []patchtypes.InventoryItem
	rebootPending bool
	unhealthy     bool
}

func (p *tpPlat) Name() string { return "fake" }
func (p *tpPlat) Facts() (Facts, error) {
	return Facts{Hostname: "h1", OS: "windows", OSVersion: "10.0", Build: 22631, Arch: "x64"}, nil
}
func (p *tpPlat) Inventory() ([]patchtypes.InventoryItem, bool, error) {
	if p.items != nil {
		return p.items, p.rebootPending, nil
	}
	return []patchtypes.InventoryItem{{Kind: "kb", ID: "KB1", Name: "x", Version: "1"}}, p.rebootPending, nil
}
func (p *tpPlat) Install(ctx context.Context, pkg manifest.Package, file string) Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installs++
	return p.res
}
func (p *tpPlat) Uninstall(ctx context.Context, pkg manifest.Package) Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uninstalls++
	return p.res
}
func (p *tpPlat) Reboot(ctx context.Context, reason string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reboots++
	return nil
}
func (p *tpPlat) Health(ctx context.Context, checks []patchtypes.HealthCheck) (bool, string) {
	return !p.unhealthy, ""
}
func (p *tpPlat) counts() (installs, uninstalls, reboots int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.installs, p.uninstalls, p.reboots
}

// tpAPI is the control plane: stream grants over a fixed payload, a recorded
// sync log and a canned sync response.
type tpAPI struct {
	*tpGrantSource
	mu           sync.Mutex
	syncs        []protocol.PatchSyncRequest
	resp         protocol.PatchSyncResponse
	contentErr   error
	installCheck func(context.Context, string, string) (bool, error)
}

func (a *tpAPI) PatchInstallAllowed(ctx context.Context, dep, pkg string) (bool, error) {
	if a.installCheck != nil {
		return a.installCheck(ctx, dep, pkg)
	}
	return true, nil
}

func (a *tpAPI) PatchSync(_ context.Context, req protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncs = append(a.syncs, req)
	return a.resp, nil
}

func (a *tpAPI) PatchContent(ctx context.Context, d, p string, start int64) (*http.Response, error) {
	if a.contentErr != nil {
		return nil, a.contentErr
	}
	return a.tpGrantSource.PatchContent(ctx, d, p, start)
}

func (a *tpAPI) syncLog() []protocol.PatchSyncRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]protocol.PatchSyncRequest(nil), a.syncs...)
}

type tpPrompter struct {
	choice Choice
	err    error
	onAsk  func()
	asked  int
	last   Prompt
}

func (p *tpPrompter) Ask(_ context.Context, pr Prompt) (Choice, error) {
	p.asked++
	p.last = pr
	if p.onAsk != nil {
		p.onAsk()
	}
	return p.choice, p.err
}

func tpPackageJSON(pkgID string, payload []byte) json.RawMessage {
	b, _ := json.Marshal(manifest.Package{
		PackageID: pkgID, Title: "Test update", Kind: "msu", KB: "KB5031234",
		Applicability: manifest.Applicability{OS: "windows"},
		File:          manifest.FileRef{Name: "u.msu", Size: int64(len(payload)), SHA256: tpSum(payload)},
	})
	return b
}

// --- environment --------------------------------------------------------------

type tpEnv struct {
	t       *testing.T
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	clk     *tpClock
	plat    *tpPlat
	api     *tpAPI
	prompt  *tpPrompter
	m       *Manager
	engine  *CommandEngine
	payload []byte

	whyMu sync.Mutex
	why   string // preflight verdict
}

func (e *tpEnv) setWhy(s string) {
	e.whyMu.Lock()
	defer e.whyMu.Unlock()
	e.why = s
}

func newTPEnv(t *testing.T, tweak func(*ManagerOptions)) *tpEnv {
	t.Helper()
	pub, priv := newTicketKey(t)
	e := &tpEnv{t: t, pub: pub, priv: priv, clk: &tpClock{t: tkNow}, payload: tpPayload(4096)}
	e.plat = &tpPlat{res: Result{State: "installed", Detail: "ok"}}
	e.api = &tpAPI{tpGrantSource: &tpGrantSource{content: e.payload, grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantStream}}}
	e.prompt = &tpPrompter{}

	trust := goodTrust(pub)
	trust.Now = e.clk.Now
	opt := ManagerOptions{
		DataDir:  t.TempDir(),
		Trust:    trust,
		Platform: e.plat,
		API:      e.api,
		Prompter: e.prompt,
		Log:      slog.New(slog.DiscardHandler),
		Now:      e.clk.Now,
		Preflight: func(context.Context, int64) string {
			e.whyMu.Lock()
			defer e.whyMu.Unlock()
			return e.why
		},
		Downloader: tpDownloader(e.api),
	}
	if tweak != nil {
		tweak(&opt)
	}
	m, err := NewManager(opt)
	if err != nil {
		t.Fatal(err)
	}
	e.m = m
	e.engine = NewCommandEngine(e.plat, slog.New(slog.DiscardHandler), opt.Trust)
	e.engine.SetManager(m)
	return e
}

func (e *tpEnv) signed(mut func(*protocol.PatchTicket)) protocol.SignedPatchTicket {
	tk := tpTicketFor(e.pub, "d-1", e.payload)
	if mut != nil {
		mut(&tk)
	}
	return signTicket(e.t, e.priv, tk)
}

var tpAssignment = patchtypes.Assignment{DeploymentID: "d-1", PackageID: "pkg-1"}

// stage runs the real accept + download path and returns the item's directory name.
func (e *tpEnv) stage(mut func(*protocol.PatchTicket)) string {
	e.t.Helper()
	ctx := context.Background()
	rep, err := e.engine.Stage(ctx, tpAssignment, e.signed(mut))
	if err != nil || rep.State != TargetAssigned {
		e.t.Fatalf("Stage: rep=%+v err=%v", rep, err)
	}
	it, ok := e.m.store.Find("d-1", "pkg-1")
	if !ok {
		e.t.Fatal("the accepted assignment is not on disk")
	}
	e.m.fetchOne(ctx, it)
	got, err := e.m.store.Load(it.Name())
	if err != nil || got.State.State != TargetStaged {
		e.t.Fatalf("after download: state=%+v err=%v", got, err)
	}
	return it.Name()
}

func (e *tpEnv) item(name string) *Staged {
	e.t.Helper()
	it, err := e.m.store.Load(name)
	if err != nil {
		e.t.Fatal(err)
	}
	return it
}

func (e *tpEnv) verified(name string) (protocol.PatchTicket, manifest.Package) {
	e.t.Helper()
	tk, pkg, err := e.m.opt.Trust.VerifyTicket(e.item(name).Signed)
	if err != nil {
		e.t.Fatal(err)
	}
	return tk, pkg
}

func (e *tpEnv) noInstalls() {
	e.t.Helper()
	if i, u, _ := e.plat.counts(); i != 0 || u != 0 {
		e.t.Fatalf("the platform was asked to install %d / uninstall %d: nothing should have run", i, u)
	}
}

// --- accepting and downloading ---------------------------------------------------

func TestStagedInstallRequiresLivePermissionEveryTime(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "workspace or deployment stopped"},
		{name: "server unreachable", err: errors.New("connection refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTPEnv(t, nil)
			name := e.stage(nil)
			ctx := context.Background()
			// A prior sync cannot authorize a later start.
			if _, err := e.api.PatchSync(ctx, protocol.PatchSyncRequest{}); err != nil {
				t.Fatal(err)
			}
			checks := 0
			e.api.installCheck = func(_ context.Context, dep, pkg string) (bool, error) {
				checks++
				if dep != "d-1" || pkg != "pkg-1" {
					t.Fatalf("checked wrong assignment: %q, %q", dep, pkg)
				}
				if checks == 1 {
					return false, tc.err
				}
				return true, nil
			}
			rep, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "trigger", false)
			if rep.State != TargetStaged || !errors.Is(err, ErrInstallNotAllowed) {
				t.Fatalf("denied install = %+v, %v", rep, err)
			}
			e.noInstalls()
			it := e.item(name)
			if it.State.Attempts != 0 || it.State.State != TargetStaged {
				t.Fatalf("denial changed stage or consumed an attempt: %+v", it.State)
			}
			tk, _ := e.verified(name)
			if err := it.Verify(tk); err != nil {
				t.Fatalf("staged payload no longer usable: %v", err)
			}
			rep, err = e.engine.InstallStaged(ctx, "d-1", "pkg-1", "trigger-2", false)
			if rep.State != TargetInstalled || err != nil || checks != 2 {
				t.Fatalf("resume = %+v, %v after %d permission checks", rep, err, checks)
			}
		})
	}
}

func TestAcceptStagesAndTheDownloadVerifies(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	it := e.item(name)
	tk, _ := e.verified(name)
	if err := it.Verify(tk); err != nil {
		t.Fatalf("staged payload does not verify: %v", err)
	}
	if it.State.StagedAt.IsZero() || it.State.BytesDone != int64(len(e.payload)) {
		t.Errorf("state after download: %+v", it.State)
	}
	e.noInstalls()
}

func TestADownloadThatKeepsFailingEndsTheAssignmentAsFailed(t *testing.T) {
	e := newTPEnv(t, nil)
	e.api.contentErr = errors.New("connection refused")
	ctx := context.Background()
	if _, err := e.engine.Stage(ctx, tpAssignment, e.signed(nil)); err != nil {
		t.Fatal(err)
	}
	it, _ := e.m.store.Find("d-1", "pkg-1")
	for i := 0; i < maxDownloadFailures; i++ {
		e.clk.Set(e.clk.Now().Add(time.Hour)) // past RetryAfter
		cur, _ := e.m.store.Load(it.Name())
		e.m.fetchOne(ctx, cur)
	}
	got := e.item(it.Name())
	if got.State.State != TargetFailed || got.State.Attempts < maxDownloadFailures {
		t.Fatalf("state after %d failed rounds: %+v", maxDownloadFailures, got.State)
	}
	e.noInstalls()
}

// --- the install gate: nothing installs on doubt -----------------------------------

func TestNothingInstallsOnAnyVerificationOrIntegrityFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("unsigned assignment", func(t *testing.T) {
		e := newTPEnv(t, nil)
		_, err := e.engine.Stage(ctx, tpAssignment, protocol.SignedPatchTicket{})
		if !errors.Is(err, ErrUnverifiedPatch) {
			t.Fatalf("Stage with no ticket = %v", err)
		}
		if _, err := e.engine.InstallOne(ctx, tpAssignment, protocol.SignedPatchTicket{}); !errors.Is(err, ErrUnverifiedPatch) {
			t.Fatalf("InstallOne with no ticket = %v", err)
		}
		if _, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "", false); !errors.Is(err, ErrNotStaged) {
			t.Fatalf("InstallStaged with nothing staged = %v, want ErrNotStaged", err)
		}
		e.noInstalls()
	})

	t.Run("signed by an unpinned key", func(t *testing.T) {
		e := newTPEnv(t, nil)
		otherPub, otherPriv := newTicketKey(t)
		tk := tpTicketFor(otherPub, "d-1", e.payload)
		_, err := e.engine.Stage(ctx, tpAssignment, signTicket(t, otherPriv, tk))
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("Stage = %v, want ErrBadSignature", err)
		}
		e.noInstalls()
	})

	t.Run("wrong device", func(t *testing.T) {
		e := newTPEnv(t, nil)
		_, err := e.engine.Stage(ctx, tpAssignment, e.signed(func(tk *protocol.PatchTicket) {
			tk.DeviceID = "33333333-3333-3333-3333-333333333333"
		}))
		if !errors.Is(err, ErrWrongDevice) {
			t.Fatalf("Stage = %v, want ErrWrongDevice", err)
		}
		if _, ok := e.m.store.Find("d-1", "pkg-1"); ok {
			t.Error("a ticket for another device was staged")
		}
		e.noInstalls()
	})

	t.Run("un-entitled tenant", func(t *testing.T) {
		e := newTPEnv(t, func(o *ManagerOptions) { o.Trust.Features = gate{} })
		_, err := e.engine.Stage(ctx, tpAssignment, e.signed(nil))
		if !errors.Is(err, ErrNotEntitled) {
			t.Fatalf("Stage = %v, want ErrNotEntitled", err)
		}
		e.noInstalls()
	})

	t.Run("ticket expired after staging", func(t *testing.T) {
		e := newTPEnv(t, nil)
		e.stage(nil)
		e.clk.Set(tkNow.Add(25 * time.Hour)) // NotAfter was +24h
		_, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "t-1", false)
		if !errors.Is(err, ErrTicketExpired) {
			t.Fatalf("InstallStaged = %v, want ErrTicketExpired", err)
		}
		e.noInstalls()
	})

	t.Run("payload corrupted after staging", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(nil)
		p := e.item(name).PayloadPath()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)/2] ^= 0xff
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "t-1", false)
		if !errors.Is(err, ErrStagedMismatch) || !errors.Is(err, ErrUnverifiedPatch) {
			t.Fatalf("InstallStaged = %v, want ErrStagedMismatch", err)
		}
		if rep.State != "failed" || rep.Detail == "" {
			t.Errorf("report = %+v, want failed with a reason", rep)
		}
		e.noInstalls()
		got := e.item(name)
		if got.State.State != TargetFailed {
			t.Errorf("state = %s, want failed so the server can re-assign", got.State.State)
		}
		if _, err := os.Stat(got.PayloadPath()); !os.IsNotExist(err) {
			t.Error("the corrupted payload was kept")
		}
	})

	t.Run("payload swapped for a different size", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(nil)
		if err := os.WriteFile(e.item(name).PayloadPath(), []byte("not the installer"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "", false); !errors.Is(err, ErrStagedMismatch) {
			t.Fatalf("InstallStaged = %v", err)
		}
		e.noInstalls()
	})

	t.Run("install command for a package that was never staged", func(t *testing.T) {
		e := newTPEnv(t, nil)
		_, err := e.engine.InstallOne(ctx, tpAssignment, e.signed(nil))
		if !errors.Is(err, ErrNotStaged) {
			t.Fatalf("InstallOne = %v, want ErrNotStaged", err)
		}
		e.noInstalls()
	})

	t.Run("a ticket for another package", func(t *testing.T) {
		e := newTPEnv(t, nil)
		_, err := e.engine.Stage(ctx, patchtypes.Assignment{PackageID: "pkg-other"}, e.signed(nil))
		if !errors.Is(err, ErrTicketMismatch) {
			t.Fatalf("Stage = %v, want ErrTicketMismatch", err)
		}
		e.noInstalls()
	})
}

func TestUserTriggerAndDeferCannotInstallPastPolicy(t *testing.T) {
	deadline := tkNow.Add(time.Hour)
	policy := func(tk *protocol.PatchTicket) {
		tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, DeferStepMinutes: 60}
	}
	ctx := context.Background()

	t.Run("defer answered after the deadline is refused", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(policy)
		tk, pkg := e.verified(name)
		e.prompt.choice = Defer
		e.prompt.onAsk = func() { e.clk.Set(deadline.Add(time.Minute)) } // the user takes their time
		e.m.promptAndAct(ctx, name, tk, pkg)
		got := e.item(name)
		if got.State.State == TargetDeferred || !got.State.DeferredUntil.IsZero() {
			t.Fatalf("a deferral past the deadline was recorded: %+v", got.State)
		}
		e.noInstalls()
	})

	t.Run("install-now answered after the deadline is refused", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(policy)
		tk, pkg := e.verified(name)
		e.prompt.choice = InstallNow
		e.prompt.onAsk = func() { e.clk.Set(deadline.Add(time.Minute)) }
		e.m.promptAndAct(ctx, name, tk, pkg)
		e.noInstalls()
	})

	t.Run("admin_only refuses the user trigger", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(func(tk *protocol.PatchTicket) {
			tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, AdminOnly: true}
		})
		_, err := e.m.installNow(ctx, name, Trigger{Kind: TriggerUser}, "")
		if !errors.Is(err, ErrInstallNotAllowed) {
			t.Fatalf("installNow(user) = %v, want ErrInstallNotAllowed", err)
		}
		e.noInstalls()
	})

	t.Run("an admin_only target is never prompted", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(func(tk *protocol.PatchTicket) {
			tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, AdminOnly: true}
		})
		e.m.evaluate(ctx, e.item(name))
		if e.prompt.asked != 0 {
			t.Error("the end user was prompted for an admin-only deployment")
		}
	})
}

// --- prompts ------------------------------------------------------------------------

func TestPromptAnswers(t *testing.T) {
	deadline := tkNow.Add(48 * time.Hour)
	policy := func(tk *protocol.PatchTicket) {
		tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, DeferStepMinutes: 60}
	}
	ctx := context.Background()

	t.Run("install now installs through the user trigger", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(policy)
		tk, pkg := e.verified(name)
		e.prompt.choice = InstallNow
		e.m.promptAndAct(ctx, name, tk, pkg)
		if i, _, _ := e.plat.counts(); i != 1 {
			t.Fatalf("installs = %d, want 1", i)
		}
		got := e.item(name)
		if got.State.State != TargetInstalled || got.State.Trigger != string(TriggerUser) {
			t.Errorf("state = %+v", got.State)
		}
		if !e.prompt.last.CanDefer || e.prompt.last.DeadlineAt.IsZero() {
			t.Errorf("prompt = %+v, want a deferrable prompt carrying the deadline", e.prompt.last)
		}
	})

	t.Run("defer moves the clock one step", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(policy)
		tk, pkg := e.verified(name)
		e.prompt.choice = Defer
		e.m.promptAndAct(ctx, name, tk, pkg)
		got := e.item(name)
		if got.State.State != TargetDeferred || got.State.DeferCount != 1 || !got.State.DeferredUntil.Equal(tkNow.Add(time.Hour)) {
			t.Fatalf("state = %+v", got.State)
		}
		e.noInstalls()
	})

	t.Run("no answer is not consent and does not move the clock", func(t *testing.T) {
		for _, err := range []error{nil, ErrPromptUnsupported, errors.New("no active session")} {
			e := newTPEnv(t, nil)
			name := e.stage(policy)
			tk, pkg := e.verified(name)
			e.prompt.choice, e.prompt.err = NoAnswer, err
			e.m.promptAndAct(ctx, name, tk, pkg)
			got := e.item(name)
			if got.State.State != TargetStaged || !got.State.DeferredUntil.IsZero() || got.State.DeferCount != 0 {
				t.Fatalf("err=%v: state = %+v, want untouched staged", err, got.State)
			}
			if got.State.PromptedAt.IsZero() {
				t.Error("the prompt was not recorded, so it would repeat every pass")
			}
			e.noInstalls()
		}
	})

	t.Run("an error with a yes-looking choice is still no answer", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(policy)
		tk, pkg := e.verified(name)
		e.prompt.choice, e.prompt.err = InstallNow, errors.New("session went away")
		e.m.promptAndAct(ctx, name, tk, pkg)
		e.noInstalls()
	})

	t.Run("a notice without a deadline never installs", func(t *testing.T) {
		e := newTPEnv(t, nil)
		name := e.stage(nil) // no deadline: CanDefer is false
		tk, pkg := e.verified(name)
		e.prompt.choice = InstallNow
		e.m.promptAndAct(ctx, name, tk, pkg)
		if e.prompt.last.CanDefer {
			t.Error("a prompt without a deadline offered a deferral")
		}
		e.noInstalls()
	})
}

// --- installing -----------------------------------------------------------------------

func TestBlockedPackageIsNotInstalled(t *testing.T) {
	e := newTPEnv(t, nil)
	e.stage(nil)
	e.m.applyBlocked([]string{"pkg-1"})
	_, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig-1", false)
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("install of a blocked package: %v", err)
	}
	e.noInstalls()
}

func TestAdminInstallRunsTheVerifiedInstall(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig-1", false)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("InstallStaged: rep=%+v err=%v", rep, err)
	}
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs = %d, want 1", i)
	}
	got := e.item(name)
	if got.State.State != TargetInstalled || got.State.TriggerID != "trig-1" || got.State.Trigger != string(TriggerAdmin) {
		t.Errorf("state = %+v", got.State)
	}
	if _, err := os.Stat(got.PayloadPath()); !os.IsNotExist(err) {
		t.Error("the installer payload was kept after a successful install")
	}
	// A second command finds nothing to install.
	if _, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig-2", false); !errors.Is(err, ErrNotStaged) {
		t.Errorf("second InstallStaged = %v, want ErrNotStaged", err)
	}
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Errorf("installs after a repeat = %d, want still 1", i)
	}
}

func TestDuplicateDeliveryDoesNotStartASecondInstall(t *testing.T) {
	e := newTPEnv(t, nil)
	e.stage(nil)
	if _, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig-1", false); err != nil {
		t.Fatal(err)
	}
	e.plat.items = []patchtypes.InventoryItem{{Kind: "kb", ID: "KB5031234"}}
	rep, err := e.engine.Stage(context.Background(), tpAssignment, e.signed(nil))
	if err != nil {
		t.Fatal(err)
	}
	if rep.State != TargetInstalled || rep.Detail != "read back from the machine" {
		t.Fatalf("duplicate delivery = %+v, want the machine's inventory", rep)
	}
	e.m.evaluatePass(context.Background())
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs after the duplicate = %d, want 1", i)
	}
}

func TestAdminTriggerOverridesAdminOnlyAndEarlierDeferral(t *testing.T) {
	deadline := tkNow.Add(48 * time.Hour)
	e := newTPEnv(t, nil)
	name := e.stage(func(tk *protocol.PatchTicket) {
		tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, AdminOnly: true}
	})
	if _, err := e.m.mutate(name, func(s *StageState) {
		s.State, s.DeferredUntil, s.DeferCount = TargetDeferred, tkNow.Add(10*time.Hour), 3
	}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("InstallStaged: rep=%+v err=%v", rep, err)
	}
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs = %d, want 1", i)
	}
}

func TestAdminRequestOutsideTheWindowWaitsForIt(t *testing.T) {
	ctx := context.Background()
	window := func(tk *protocol.PatchTicket) {
		tk.Policy = protocol.DeliveryPolicy{WindowStart: "02:00", WindowEnd: "04:00"}
	}
	e := newTPEnv(t, nil) // clock: 12:00
	name := e.stage(window)

	rep, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "t-9", false)
	if err != nil {
		t.Fatalf("InstallStaged: %v", err)
	}
	if rep.State != TargetStaged || rep.Detail == "" {
		t.Errorf("report = %+v, want staged with the reason it waits", rep)
	}
	e.noInstalls()
	if !e.item(name).State.AdminRequested {
		t.Fatal("the admin request was not remembered")
	}

	e.m.evaluate(ctx, e.item(name)) // still 12:00
	e.noInstalls()

	e.clk.Set(time.Date(2025, 3, 2, 3, 0, 0, 0, time.UTC)) // window open, ticket still valid
	e.m.evaluate(ctx, e.item(name))
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs after the window opened = %d, want 1", i)
	}
	if got := e.item(name); got.State.State != TargetInstalled || got.State.AdminRequested {
		t.Errorf("state = %+v", got.State)
	}
}

func TestAdminIgnoreWindowNeedsThePolicyToAllowIt(t *testing.T) {
	ctx := context.Background()
	for _, allow := range []bool{false, true} {
		e := newTPEnv(t, nil)
		e.stage(func(tk *protocol.PatchTicket) {
			tk.Policy = protocol.DeliveryPolicy{WindowStart: "02:00", WindowEnd: "04:00", IgnoreWindows: allow}
		})
		if _, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "t", true); err != nil {
			t.Fatal(err)
		}
		i, _, _ := e.plat.counts()
		if want := map[bool]int{false: 0, true: 1}[allow]; i != want {
			t.Errorf("ignore_windows=%v: installs = %d, want %d", allow, i, want)
		}
	}
}

func TestDeadlineAutoInstallWaitsForTheWindow(t *testing.T) {
	ctx := context.Background()
	deadline := tkNow.Add(time.Hour) // Mar 1 13:00
	e := newTPEnv(t, nil)
	name := e.stage(func(tk *protocol.PatchTicket) {
		tk.Policy = protocol.DeliveryPolicy{DeadlineAt: &deadline, WindowStart: "02:00", WindowEnd: "04:00", AdminOnly: true}
	})

	e.clk.Set(tkNow.Add(30 * time.Minute)) // before the deadline, inside no window
	e.m.evaluate(ctx, e.item(name))
	e.noInstalls()

	e.clk.Set(tkNow.Add(2 * time.Hour)) // deadline passed, window closed
	e.m.evaluate(ctx, e.item(name))
	e.noInstalls()
	if e.prompt.asked != 0 {
		t.Error("the user was prompted after the deadline")
	}

	e.clk.Set(time.Date(2025, 3, 2, 3, 0, 0, 0, time.UTC)) // window open
	e.m.evaluate(ctx, e.item(name))
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs in the window after the deadline = %d, want 1", i)
	}
	if got := e.item(name); got.State.Trigger != string(TriggerDeadline) {
		t.Errorf("trigger = %q, want deadline", got.State.Trigger)
	}
}

func TestRebootPolicyGatesPlatformReboot(t *testing.T) {
	deadline := tkNow.Add(time.Hour)
	cases := []struct {
		name   string
		policy protocol.DeliveryPolicy
		clock  time.Time
		want   int
	}{
		{"never", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootNever}, tkNow, 0},
		{"unset", protocol.DeliveryPolicy{}, tkNow, 0},
		{"in_window, outside", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootInWindow, WindowStart: "02:00", WindowEnd: "04:00", IgnoreWindows: true}, tkNow, 0},
		{"in_window, inside", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootInWindow, WindowStart: "11:00", WindowEnd: "13:00"}, tkNow, 1},
		{"at_deadline, before", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootAtDeadline, DeadlineAt: &deadline}, tkNow, 0},
		{"at_deadline, after", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootAtDeadline, DeadlineAt: &deadline}, tkNow.Add(2 * time.Hour), 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTPEnv(t, nil)
			e.plat.res = Result{State: "pending_reboot", Detail: "reboot required"}
			name := e.stage(func(tk *protocol.PatchTicket) { tk.Policy = c.policy })
			e.clk.Set(c.clock)
			rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", true)
			if err != nil || rep.State != TargetPendingReboot {
				t.Fatalf("InstallStaged: rep=%+v err=%v", rep, err)
			}
			if _, _, r := e.plat.counts(); r != c.want {
				t.Errorf("reboots = %d, want %d", r, c.want)
			}
			if !e.item(name).State.RebootPending {
				t.Error("pending reboot not recorded")
			}
		})
	}
}

func TestAFailedInstallIsReportedFailedNotInstalled(t *testing.T) {
	e := newTPEnv(t, nil)
	e.plat.res = Result{State: "failed", ExitCode: 1603, Detail: "installer failed"}
	name := e.stage(nil)
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false)
	if err != nil || rep.State != TargetFailed || rep.ExitCode != 1603 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	got := e.item(name)
	if got.State.State != TargetFailed || got.State.LastError == "" {
		t.Errorf("state = %+v", got.State)
	}
	if _, err := os.Stat(got.PayloadPath()); err != nil {
		t.Error("the payload of a failed install was deleted; a retry needs it")
	}
}

func TestPreflightFailureDefersInsteadOfFailing(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	e.setWhy("not enough free disk space")
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false)
	if err != nil {
		t.Fatalf("InstallStaged: %v", err)
	}
	if rep.State != TargetDeferred || rep.Detail == "" {
		t.Errorf("report = %+v, want deferred with the reason", rep)
	}
	e.noInstalls()
	got := e.item(name)
	if got.State.State != TargetStaged || !got.State.RetryAfter.After(tkNow) {
		t.Errorf("state = %+v, want staged and held back, not failed", got.State)
	}
}

// PRD Part L: a large download waits for an unmetered connection, without
// counting as a failed attempt; once the network is unmetered it proceeds.
func TestMeteredConnectionHoldsALargeDownload(t *testing.T) {
	old := MeteredHoldBytes
	MeteredHoldBytes = 1024 // the test payload is 4 KB
	defer func() { MeteredHoldBytes = old }()

	var meteredNow atomic.Bool
	meteredNow.Store(true)
	e := newTPEnv(t, func(o *ManagerOptions) { o.Metered = meteredNow.Load })
	ctx := context.Background()
	if rep, err := e.engine.Stage(ctx, tpAssignment, e.signed(nil)); err != nil || rep.State != TargetAssigned {
		t.Fatalf("Stage: %+v %v", rep, err)
	}
	it, _ := e.m.store.Find("d-1", "pkg-1")
	e.m.fetchOne(ctx, it)
	got := e.item(it.Name())
	if got.State.State == TargetStaged || got.State.Attempts != 0 || !got.State.RetryAfter.After(tkNow) ||
		!strings.Contains(got.State.LastError, "unmetered") {
		t.Fatalf("on a metered network: state %+v, want held with no attempt counted", got.State)
	}

	meteredNow.Store(false)
	e.clk.Set(got.State.RetryAfter.Add(time.Second))
	e.m.fetchOne(ctx, e.item(it.Name()))
	if got := e.item(it.Name()); got.State.State != TargetStaged {
		t.Fatalf("on an unmetered network: state %+v, want staged", got.State)
	}
}

func TestInstallingIsPersistedBeforeTheInstallerRuns(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	var seen string
	e.plat.res = Result{State: "installed"}
	hooked := &tpHookPlat{tpPlat: e.plat, onInstall: func() { seen = e.item(name).State.State }}
	e.m.opt.Platform = hooked
	if _, err := e.m.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false); err != nil {
		t.Fatal(err)
	}
	if seen != TargetInstalling {
		t.Fatalf("state on disk while the installer ran = %q, want installing", seen)
	}
}

type tpHookPlat struct {
	*tpPlat
	onInstall func()
}

func (p *tpHookPlat) Install(ctx context.Context, pkg manifest.Package, file string) Result {
	p.onInstall()
	return p.tpPlat.Install(ctx, pkg, file)
}

func TestARestartWhileInstallingReportsFailureAndNeverReinstalls(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	if _, err := e.m.mutate(name, func(s *StageState) { s.State = TargetInstalling; s.AdminRequested = true }); err != nil {
		t.Fatal(err)
	}
	e.m.recoverInterrupted(context.Background())
	got := e.item(name)
	if got.State.State != TargetFailed || got.State.AdminRequested || !got.State.Interrupted {
		t.Fatalf("state after recovery = %+v", got.State)
	}
	e.m.evaluate(context.Background(), got)
	if _, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false); !errors.Is(err, ErrNotStaged) {
		t.Errorf("InstallStaged after recovery = %v, want ErrNotStaged", err)
	}
	e.noInstalls()
}

func TestInterruptedInstallNeedsExactInventoryAndHealth(t *testing.T) {
	e := newTPEnv(t, nil)
	tk := protocol.PatchTicket{Operation: protocol.PatchOpInstall,
		HealthChecks: []protocol.HealthCheck{{Type: "service", Name: "agent"}}}
	pkg := manifest.Package{Kind: "deb", PackageName: "agent", Version: "2.0"}
	e.plat.items = []patchtypes.InventoryItem{{Kind: "pkg", ID: "agent", Version: "1.0"}}
	ctx := context.Background()
	if e.m.confirmInterruptedInstall(ctx, tk, pkg) {
		t.Fatal("an older version proved the exact install")
	}
	e.plat.items[0].Version = "2.0"
	e.plat.rebootPending = true
	if e.m.confirmInterruptedInstall(ctx, tk, pkg) {
		t.Fatal("confirmed success before reboot")
	}
	e.plat.rebootPending = false
	e.plat.unhealthy = true
	if e.m.confirmInterruptedInstall(ctx, tk, pkg) {
		t.Fatal("confirmed success despite a failed health check")
	}
	e.plat.unhealthy = false
	if !e.m.confirmInterruptedInstall(ctx, tk, pkg) {
		t.Fatal("rejected the exact healthy version")
	}
	for _, operation := range []string{protocol.PatchOpRepair, protocol.PatchOpRollback} {
		tk.Operation = operation
		if e.m.confirmInterruptedInstall(ctx, tk, pkg) {
			t.Fatalf("inventory alone proved %s ran", operation)
		}
	}
	e.noInstalls()
}

func TestRollbackNeedsARollbackTicketAndHasNoPayload(t *testing.T) {
	ctx := context.Background()
	e := newTPEnv(t, nil)
	rollback := func(tk *protocol.PatchTicket) {
		tk.Operation = protocol.PatchOpRollback
		tk.Policy = protocol.DeliveryPolicy{AdminOnly: true}
	}
	sig := e.signed(rollback)

	// An install ticket cannot drive an uninstall, and a rollback ticket cannot
	// drive an install.
	if _, err := e.engine.UninstallOne(ctx, tpAssignment, e.signed(nil)); !errors.Is(err, ErrTicketMismatch) {
		t.Errorf("UninstallOne with an install ticket = %v, want ErrTicketMismatch", err)
	}
	if _, err := e.engine.InstallOne(ctx, tpAssignment, sig); !errors.Is(err, ErrTicketMismatch) {
		t.Errorf("InstallOne with a rollback ticket = %v, want ErrTicketMismatch", err)
	}
	e.noInstalls()

	if rep, err := e.engine.Stage(ctx, tpAssignment, sig); err != nil || rep.State != TargetAssigned {
		t.Fatalf("Stage: rep=%+v err=%v", rep, err)
	}
	it, _ := e.m.store.Find("d-1", "pkg-1")
	e.m.fetchOne(ctx, it)
	if got := e.item(it.Name()); got.State.State != TargetStaged {
		t.Fatalf("a rollback should be staged without a download, state = %+v", got.State)
	}
	if e.api.contents.Load() != 0 || e.api.grants.Load() != 0 {
		t.Error("a rollback asked the server for a payload")
	}

	rep, err := e.engine.UninstallOne(ctx, tpAssignment, sig)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("UninstallOne: rep=%+v err=%v", rep, err)
	}
	if i, u, _ := e.plat.counts(); i != 0 || u != 1 {
		t.Errorf("installs=%d uninstalls=%d, want 0 and 1", i, u)
	}
}

// --- sync -----------------------------------------------------------------------------------

func TestSyncReportsOneServerStateAtATime(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	ctx := context.Background()
	e.stage(nil)

	e.m.cycle(ctx) // assigned -> downloading
	e.m.cycle(ctx) // downloading -> staged
	e.m.cycle(ctx) // nothing new, nothing urgent: no sync

	log := e.api.syncLog()
	if len(log) != 2 {
		t.Fatalf("syncs = %d, want 2", len(log))
	}
	if got := log[0].Targets; len(got) != 1 || got[0].State != protocol.PatchStateDownloading || got[0].DeploymentID != "d-1" || got[0].TicketID != "t-1" {
		t.Errorf("first sync targets = %+v", got)
	}
	if got := log[1].Targets; len(got) != 1 || got[0].State != protocol.PatchStateStaged {
		t.Errorf("second sync targets = %+v", got)
	}
	if len(log[0].Inventory) == 0 || log[0].Hostname != "h1" {
		t.Errorf("the first sync should carry facts and inventory: %+v", log[0])
	}
	if len(log[1].Inventory) != 0 {
		t.Error("inventory was resent within its TTL")
	}
}

func TestSyncRejectedReportIsNotAdvanced(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	name := e.stage(nil)
	e.api.resp = protocol.PatchSyncResponse{Reject: map[string]string{"d-1": "stale or illegal transition assigned -> staged"}}
	e.m.cycle(context.Background())
	if got := e.item(name); got.State.Reported != TargetAssigned {
		t.Errorf("Reported = %q after a rejection, want assigned", got.State.Reported)
	}
}

func TestSyncCancelPurgesStagedWork(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	name := e.stage(nil)
	e.api.resp = protocol.PatchSyncResponse{Cancel: []string{"d-1"}}
	e.m.cycle(context.Background())
	if _, err := e.m.store.Load(name); err == nil {
		t.Fatal("a cancelled deployment's staged item survived")
	}
	e.noInstalls()
}

func TestSyncCancelNeverTouchesARunningInstall(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	name := e.stage(nil)
	if _, err := e.m.mutate(name, func(s *StageState) { s.State = TargetInstalling }); err != nil {
		t.Fatal(err)
	}
	e.api.resp = protocol.PatchSyncResponse{Cancel: []string{"d-1"}}
	e.m.Wake()
	e.m.sync(context.Background(), e.clk.Now())
	if _, err := e.m.store.Load(name); err != nil {
		t.Fatalf("an item that is installing was purged: %v", err)
	}
}

func TestSyncNoSuchAssignmentPurges(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	name := e.stage(nil)
	e.api.resp = protocol.PatchSyncResponse{Reject: map[string]string{"d-1": "no such assignment"}}
	e.m.cycle(context.Background())
	if _, err := e.m.store.Load(name); err == nil {
		t.Fatal("an assignment the server does not know was kept")
	}
}

func TestSyncReissuedTicketsReplaceOnlyAfterVerification(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	name := e.stage(nil)

	good := e.signed(func(tk *protocol.PatchTicket) { tk.TicketID = "t-2"; tk.Policy.PolicyRev = 2 })
	otherPub, otherPriv := newTicketKey(t)
	evil := tpTicketFor(otherPub, "d-1", e.payload)
	evil.TicketID = "t-evil"

	e.api.resp = protocol.PatchSyncResponse{Tickets: []protocol.SignedPatchTicket{signTicket(t, otherPriv, evil), good}}
	e.m.cycle(context.Background())

	tk, _, err := e.m.opt.Trust.VerifyTicket(e.item(name).Signed)
	if err != nil {
		t.Fatal(err)
	}
	if tk.TicketID != "t-2" || tk.Policy.PolicyRev != 2 {
		t.Errorf("ticket after refresh = %s rev %d, want t-2 rev 2", tk.TicketID, tk.Policy.PolicyRev)
	}
}

func TestIdleDeviceDoesNotSyncEveryPass(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	ctx := context.Background()
	e.m.cycle(ctx) // first pass: idle interval has not elapsed since the zero lastSync? it has, so one sync
	n := len(e.api.syncLog())
	e.m.cycle(ctx)
	e.m.cycle(ctx)
	if got := len(e.api.syncLog()); got != n {
		t.Errorf("an idle device synced %d extra times", got-n)
	}
	e.clk.Set(e.clk.Now().Add(idleSyncEvery + time.Minute))
	e.m.cycle(ctx)
	if got := len(e.api.syncLog()); got != n+1 {
		t.Errorf("syncs after the idle interval = %d, want %d", got, n+1)
	}
}

func TestManagerKeepsRunningAfterAPanickingPass(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	e.m.opt.API = &tpPanicAPI{}
	e.m.dl = tpDownloader(e.api)
	e.m.Wake()
	// Must not panic out of safeCycle.
	e.m.safeCycle(context.Background())
}

type tpPanicAPI struct{}

func (*tpPanicAPI) PatchSync(context.Context, protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error) {
	panic("control plane client exploded")
}
func (*tpPanicAPI) PatchInstallAllowed(context.Context, string, string) (bool, error) {
	panic("control plane client exploded")
}
func (*tpPanicAPI) PatchDownloadGrant(context.Context, string, string) (protocol.PatchDownloadGrant, error) {
	panic("control plane client exploded")
}
func (*tpPanicAPI) PatchContent(context.Context, string, string, int64) (*http.Response, error) {
	panic("control plane client exploded")
}

func TestFatalAPIErrorStopsTheManager(t *testing.T) {
	errCert := errors.New("certificate rejected")
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Prompter = nil
		o.Fatal = func(err error) bool { return errors.Is(err, errCert) }
	})
	e.m.opt.API = &tpFailAPI{err: errCert}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.m.cancel = cancel
	e.m.Wake()
	e.m.cycle(ctx)
	if ctx.Err() == nil {
		t.Fatal("a rejected certificate did not stop the manager")
	}
}

type tpFailAPI struct{ err error }

func (f *tpFailAPI) PatchSync(context.Context, protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error) {
	return protocol.PatchSyncResponse{}, f.err
}
func (f *tpFailAPI) PatchInstallAllowed(context.Context, string, string) (bool, error) {
	return false, f.err
}
func (f *tpFailAPI) PatchDownloadGrant(context.Context, string, string) (protocol.PatchDownloadGrant, error) {
	return protocol.PatchDownloadGrant{}, f.err
}
func (f *tpFailAPI) PatchContent(context.Context, string, string, int64) (*http.Response, error) {
	return nil, f.err
}
