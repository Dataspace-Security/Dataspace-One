package agent

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Pre-download before approval: a prestage ticket lets the agent download and
// hash-check a payload while the deployment waits for approval. It must never
// install, by any path; the approved install ticket turns the pre-download
// into an ordinary assignment that installs the payload already on disk.

func prestageMut(tk *protocol.PatchTicket) {
	tk.Operation = protocol.PatchOpPrestage
	tk.ApprovalRefs = nil
	tk.NotAfter = tk.IssuedAt.Add(protocol.PatchPrestageTTL)
}

// prestage delivers a prestage ticket on the sync channel, runs the download
// and returns the item's directory name.
func (e *tpEnv) prestage() string {
	e.t.Helper()
	e.m.applyPrestage([]protocol.SignedPatchTicket{e.signed(prestageMut)})
	it, ok := e.m.store.Find("d-1", "pkg-1")
	if !ok {
		e.t.Fatal("the prestage ticket was not recorded")
	}
	e.m.fetchOne(context.Background(), it)
	got := e.item(it.Name())
	if got.State.State != TargetPrestaged {
		e.t.Fatalf("after the pre-download: %+v", got.State)
	}
	return it.Name()
}

func TestVerifyTicketRefusesPrestage(t *testing.T) {
	pub, priv := newTicketKey(t)
	tr := goodTrust(pub)
	tk := tpTicketFor(pub, "d-1", tpPayload(64))
	prestageMut(&tk)
	sig := signTicket(t, priv, tk)

	if _, _, err := tr.VerifyTicket(sig); !errors.Is(err, ErrPrestageOnly) || !errors.Is(err, ErrUnverifiedPatch) {
		t.Fatalf("VerifyTicket(prestage) = %v, want ErrPrestageOnly", err)
	}
	got, _, err := tr.VerifyPrestageTicket(sig)
	if err != nil || got.Operation != protocol.PatchOpPrestage {
		t.Fatalf("VerifyPrestageTicket = %+v, %v", got, err)
	}

	// The prestage verifier takes nothing else.
	install := signTicket(t, priv, tpTicketFor(pub, "d-1", tpPayload(64)))
	if _, _, err := tr.VerifyPrestageTicket(install); !errors.Is(err, ErrNotPrestage) {
		t.Fatalf("VerifyPrestageTicket(install) = %v, want ErrNotPrestage", err)
	}

	// The other checks still apply: another device, a forged signature.
	other := tk
	other.DeviceID = "someone-else"
	if _, _, err := tr.VerifyPrestageTicket(signTicket(t, priv, other)); !errors.Is(err, ErrWrongDevice) {
		t.Fatalf("prestage for another device = %v", err)
	}
	_, evil := newTicketKey(t)
	if _, _, err := tr.VerifyPrestageTicket(signTicket(t, evil, tk)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("prestage under an unpinned key = %v", err)
	}
	expired := tk
	expired.NotAfter = tkNow.Add(-time.Minute)
	if _, _, err := tr.VerifyPrestageTicket(signTicket(t, priv, expired)); !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("expired prestage = %v", err)
	}
}

func TestPrestageDownloadsAndReportsWaitingForApproval(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	it := e.item(name)
	tk, _, err := e.m.opt.Trust.VerifyPrestageTicket(it.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := it.Verify(tk); err != nil {
		t.Fatalf("pre-downloaded payload does not match the signed hash: %v", err)
	}
	e.noInstalls()

	// The decision pass leaves it alone.
	e.m.evaluatePass(context.Background())
	e.noInstalls()

	// The sync says "downloaded" on the pre-download list and never as a
	// target (which the server would reject as no such assignment).
	if e.m.sync(context.Background(), e.clk.Now()) {
		t.Fatal("sync stopped the manager")
	}
	log := e.api.syncLog()
	req := log[len(log)-1]
	if !req.PrestageCapable {
		t.Error("the sync does not say the agent takes prestage tickets")
	}
	if len(req.Targets) != 0 {
		t.Fatalf("a pre-download was reported as a target: %+v", req.Targets)
	}
	if len(req.Prestaged) != 1 || req.Prestaged[0].State != protocol.PatchPrestageDownloaded ||
		req.Prestaged[0].DeploymentID != "d-1" || req.Prestaged[0].BytesDone != int64(len(e.payload)) {
		t.Fatalf("prestage report = %+v", req.Prestaged)
	}
	// Heard once; not repeated.
	e.m.sync(context.Background(), e.clk.Now())
	log = e.api.syncLog()
	if n := len(log[len(log)-1].Prestaged); n != 0 {
		t.Fatalf("an unchanged pre-download was reported again (%d)", n)
	}
}

func TestPrestageTicketCannotInstallByAnyPath(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	ctx := context.Background()
	sig := e.item(name).Signed

	// Administrator trigger (install_staged).
	if _, err := e.engine.InstallStaged(ctx, "d-1", "pkg-1", "trig", true); !errors.Is(err, ErrUnverifiedPatch) {
		t.Fatalf("InstallStaged on a pre-download = %v, want a refusal", err)
	}
	// A remembered admin request on a pre-download does nothing either.
	if _, err := e.m.mutate(name, func(s *StageState) { s.AdminRequested = true }); err != nil {
		t.Fatal(err)
	}
	e.m.evaluatePass(ctx)
	// The end user's "Install now", and the deadline trigger.
	for _, trig := range []Trigger{{Kind: TriggerUser}, {Kind: TriggerDeadline}, {Kind: TriggerAdmin, IgnoreWindow: true}} {
		if _, err := e.m.installNow(ctx, name, trig, ""); !errors.Is(err, ErrPrestageOnly) {
			t.Fatalf("installNow(%s) = %v, want ErrPrestageOnly", trig.Kind, err)
		}
	}
	e.prompt.choice = InstallNow
	tk, pkg, _ := e.m.opt.Trust.VerifyPrestageTicket(sig)
	e.m.promptAndAct(ctx, name, tk, pkg)
	// The command channel: install, uninstall and stage with the ticket.
	if _, err := e.engine.InstallOne(ctx, tpAssignment, sig); !errors.Is(err, ErrPrestageOnly) {
		t.Fatalf("InstallOne(prestage) = %v", err)
	}
	if _, err := e.engine.UninstallOne(ctx, tpAssignment, sig); !errors.Is(err, ErrPrestageOnly) {
		t.Fatalf("UninstallOne(prestage) = %v", err)
	}
	if _, err := e.engine.Stage(ctx, tpAssignment, sig); !errors.Is(err, ErrPrestageOnly) {
		t.Fatalf("Stage(prestage) = %v", err)
	}
	e.noInstalls()
	if st := e.item(name).State.State; st != TargetPrestaged {
		t.Fatalf("a refused install changed the pre-download to %s", st)
	}
}

func TestApprovedTicketInstallsThePredownloadedPayloadWithoutRefetching(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	ctx := context.Background()
	grants, contents := e.api.grants.Load(), e.api.contents.Load()

	// Approval: the install ticket for the same deployment and hash arrives
	// on the command channel.
	rep, err := e.engine.Stage(ctx, tpAssignment, e.signed(nil))
	if err != nil || rep.State != TargetAssigned {
		t.Fatalf("Stage(install) = %+v, %v", rep, err)
	}
	it := e.item(name)
	if it.isPrestage() || it.State.Reported != TargetAssigned {
		t.Fatalf("the pre-download was not converted: %+v", it.State)
	}
	e.m.fetchOne(ctx, it)
	if st := e.item(name).State.State; st != TargetStaged {
		t.Fatalf("after conversion: %s", st)
	}
	if e.api.grants.Load() != grants || e.api.contents.Load() != contents {
		t.Fatal("the payload was downloaded again although it matched the signed hash")
	}
	rep, err = e.engine.InstallStaged(ctx, "d-1", "pkg-1", "trig", true)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("install after approval = %+v, %v", rep, err)
	}
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs = %d, want 1", i)
	}
}

func TestApprovedTicketOnTheSyncChannelConvertsThePredownload(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	e.m.applyTickets([]protocol.SignedPatchTicket{e.signed(nil)})
	it := e.item(name)
	if it.isPrestage() || it.State.State != TargetAssigned {
		t.Fatalf("re-issued install ticket did not convert the pre-download: %+v", it.State)
	}
}

func TestCorruptedPredownloadIsFetchedAgainAfterApproval(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	if err := os.WriteFile(e.item(name).PayloadPath(), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	contents := e.api.contents.Load()
	if _, err := e.engine.Stage(context.Background(), tpAssignment, e.signed(nil)); err != nil {
		t.Fatal(err)
	}
	e.m.fetchOne(context.Background(), e.item(name))
	it := e.item(name)
	if it.State.State != TargetStaged || e.api.contents.Load() == contents {
		t.Fatalf("a payload that no longer matches was not fetched again: %+v", it.State)
	}
	tk, _ := e.verified(name)
	if err := it.Verify(tk); err != nil {
		t.Fatal(err)
	}
}

func TestDiscardPrestageRemovesOnlyPredownloads(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	e.m.applyDiscardPrestage([]string{"d-1"})
	if _, err := e.m.store.Load(name); err == nil {
		t.Fatal("a discarded pre-download is still on disk")
	}

	// An item already converted by approval is not a pre-download any more.
	e2 := newTPEnv(t, nil)
	staged := e2.stage(nil)
	e2.m.applyDiscardPrestage([]string{"d-1"})
	if _, err := e2.m.store.Load(staged); err != nil {
		t.Fatalf("an approved assignment was discarded: %v", err)
	}
}

func TestPrestageExpiresAfterTTL(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.prestage()
	if n, _ := e.m.store.Cleanup(nil, tkNow.Add(protocol.PatchPrestageTTL-time.Hour)); n != 0 {
		t.Fatalf("a fresh pre-download was cleaned up")
	}
	if n, _ := e.m.store.Cleanup(nil, tkNow.Add(protocol.PatchPrestageTTL+time.Hour)); n != 1 {
		t.Fatalf("cleanup removed %d, want the expired pre-download", n)
	}
	if _, err := e.m.store.Load(name); err == nil {
		t.Fatal("expired pre-download still on disk")
	}
}

func TestPrestageDoesNotReplaceAnApprovedAssignment(t *testing.T) {
	e := newTPEnv(t, nil)
	name := e.stage(nil)
	e.m.applyPrestage([]protocol.SignedPatchTicket{e.signed(prestageMut)})
	it := e.item(name)
	if it.isPrestage() || it.State.State != TargetStaged {
		t.Fatalf("a late prestage ticket downgraded an approved assignment: %+v", it.State)
	}
}

func TestPrestageRespectsTheMeteredHold(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Metered = func() bool { return true } })
	old := MeteredHoldBytes
	MeteredHoldBytes = 1
	defer func() { MeteredHoldBytes = old }()
	e.m.applyPrestage([]protocol.SignedPatchTicket{e.signed(func(tk *protocol.PatchTicket) {
		prestageMut(tk)
		tk.Policy.BandwidthKbps = 64
	})})
	it, ok := e.m.store.Find("d-1", "pkg-1")
	if !ok {
		t.Fatal("not recorded")
	}
	e.m.fetchOne(context.Background(), it)
	got := e.item(it.Name())
	if got.State.State != TargetAssigned || got.State.RetryAfter.IsZero() || e.api.contents.Load() != 0 {
		t.Fatalf("a pre-download ran on a metered connection: %+v", got.State)
	}
}
