package patch

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// --- no database ------------------------------------------------------------

func TestBuildPrestageTicket(t *testing.T) {
	now := time.Date(2025, 3, 10, 12, 0, 0, 0, time.UTC)
	on, off := true, false
	pkg := Package{PackageID: "p1", State: "approved", Kind: "msu", SHA256: "ab", Size: 10, FileName: "f.msu"}
	dep := func() Deployment {
		return Deployment{DeploymentID: "d1", State: "pending_approval",
			NewDeployment: NewDeployment{PackageID: "p1", PreDownload: &on, BandwidthKbps: 512}}
	}
	tk, err := buildPrestageTicket(now, uuid.New(), uuid.New(), dep(), pkg, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if tk.Operation != protocol.PatchOpPrestage || len(tk.ApprovalRefs) != 0 || tk.SHA256 != "ab" || tk.Size != 10 ||
		!tk.NotAfter.Equal(now.Add(protocol.PatchPrestageTTL)) || tk.Policy.BandwidthKbps != 512 {
		t.Fatalf("prestage ticket = %+v", tk)
	}

	for name, mut := range map[string]func(*Deployment, *Package){
		"active deployment":   func(d *Deployment, _ *Package) { d.State = "active" },
		"rejected deployment": func(d *Deployment, _ *Package) { d.State = "rejected" },
		"pre-download off":    func(d *Deployment, _ *Package) { d.PreDownload = &off },
		"rollback":            func(d *Deployment, _ *Package) { d.Operation = "rollback" },
		"revoked package":     func(_ *Deployment, p *Package) { p.State = "revoked" },
		"native package":      func(_ *Deployment, p *Package) { p.Kind = "native" },
		"no payload hash":     func(_ *Deployment, p *Package) { p.SHA256 = "" },
		"other package":       func(_ *Deployment, p *Package) { p.PackageID = "p2" },
	} {
		d, p := dep(), pkg
		mut(&d, &p)
		if _, err := buildPrestageTicket(now, uuid.New(), uuid.New(), d, p, "k1"); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: err = %v, want ErrForbidden", name, err)
		}
	}
}

// --- database ---------------------------------------------------------------

// pendingPrestage replaces the fixture's active deployment with one waiting
// for approval, created by ada, with pre-download as asked.
func (f *dlFixture) pendingPrestage(t *testing.T, pre *bool) Deployment {
	t.Helper()
	ctx := context.Background()
	f.withSealer(t)
	f.seedDevice(t)
	if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:ada@acme", f.depID, "cancel", "replaced"); err != nil {
		t.Fatal(err)
	}
	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:ada@acme", NewDeployment{
		PackageID: f.packageI, Name: "with pre-download", AdminOnly: true, PreDownload: pre,
		Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "pending_approval" {
		t.Fatalf("deployment is %s", d.State)
	}
	return d
}

func (f *dlFixture) prestageRow(t *testing.T, depID string) (state, ticketID string) {
	t.Helper()
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select state, ticket_id from patch_prestage where deployment_id = $1 and endpoint_id = $2`,
			depID, f.device.String()).Scan(&state, &ticketID)
	})
	if noRows(err) {
		return "", ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return state, ticketID
}

func (f *dlFixture) prestageSync(t *testing.T, reports ...protocol.PatchPrestageReport) SyncResponse {
	t.Helper()
	resp, err := f.s.Sync(context.Background(), f.tenant, f.device, SyncRequest{PrestageCapable: true, Prestaged: reports})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return resp
}

func TestPrestageIssuedWhileWaitingForApprovalAndNeverInstalls(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	d := f.pendingPrestage(t, nil)
	ctx := context.Background()

	if d.PreDownload == nil || !*d.PreDownload {
		t.Fatalf("pre-download is not on by default: %v", d.PreDownload)
	}
	if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestagePending {
		t.Fatalf("provisional target = %q, want pending", st)
	}

	// An agent that does not take prestage tickets is sent none.
	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{})
	if err != nil || len(resp.Prestage) != 0 {
		t.Fatalf("old agent got prestage tickets: %d, %v", len(resp.Prestage), err)
	}

	resp = f.prestageSync(t)
	if len(resp.Prestage) != 1 {
		t.Fatalf("prestage tickets = %d, want 1 (reject: %v)", len(resp.Prestage), resp.Reject)
	}
	sig := resp.Prestage[0]
	if !ed25519.Verify(ed25519.PublicKey(f.s.SigningPublicKey()), sig.Ticket, sig.Signature) {
		t.Fatal("prestage ticket does not verify under the signing key")
	}
	var tk protocol.PatchTicket
	if err := json.Unmarshal(sig.Ticket, &tk); err != nil {
		t.Fatal(err)
	}
	if tk.Operation != protocol.PatchOpPrestage || len(tk.ApprovalRefs) != 0 || tk.DeploymentID != d.DeploymentID ||
		tk.DeviceID != f.device.String() || tk.SHA256 != f.sha || tk.Size != f.size {
		t.Fatalf("prestage ticket = %+v", tk)
	}
	if _, id := f.prestageRow(t, d.DeploymentID); id != tk.TicketID {
		t.Fatalf("row ticket id %q, sent %q", id, tk.TicketID)
	}
	// Still good: not sent again.
	if resp := f.prestageSync(t); len(resp.Prestage) != 0 {
		t.Fatalf("a held prestage ticket was re-sent")
	}

	// The device may download the payload, and that is all.
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, d.DeploymentID, f.packageI); err != nil {
		t.Fatalf("download for a pre-download refused: %v", err)
	}
	if ok, err := f.s.InstallAllowed(ctx, f.tenant, f.device, d.DeploymentID, f.packageI); err != nil || ok {
		t.Fatalf("install allowed before approval = %v, %v", ok, err)
	}
	if n := f.count(t, `select count(*) from patch_targets where deployment_id = $1`, d.DeploymentID); n != 0 {
		t.Fatalf("%d targets before approval", n)
	}
	// Another device cannot.
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, uuid.New(), d.DeploymentID, f.packageI); !errors.Is(err, ErrNotFound) {
		t.Fatalf("download by a device with no pre-download = %v", err)
	}

	// Progress, then "downloaded, waiting for approval".
	f.prestageSync(t, protocol.PatchPrestageReport{DeploymentID: d.DeploymentID, PackageID: f.packageI,
		State: protocol.PatchPrestageDownloaded, BytesDone: f.size, BytesTotal: f.size})
	if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestageDownloaded {
		t.Fatalf("after the report: %s", st)
	}
	got, _, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if err != nil || got.PrestageDownloaded != 1 || got.PrestageTotal != 1 {
		t.Fatalf("deployment counts = %d of %d, %v", got.PrestageDownloaded, got.PrestageTotal, err)
	}
	rows, err := f.s.DeploymentPrestage(ctx, f.tenant, d.DeploymentID)
	if err != nil || len(rows) != 1 || rows[0].State != PrestageDownloaded || !rows[0].Sent || rows[0].BytesDone != f.size {
		t.Fatalf("deployment prestage = %+v, %v", rows, err)
	}
	dev, err := f.s.DevicePrestage(ctx, f.tenant, f.device.String())
	if err != nil || len(dev) != 1 || dev[0].DeploymentID != d.DeploymentID {
		t.Fatalf("device prestage = %+v, %v", dev, err)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.prestage_downloaded'`); n != 1 {
		t.Errorf("prestage_downloaded audit rows = %d", n)
	}
}

func TestApprovalConvertsPrestageToTheInstallTarget(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	d := f.pendingPrestage(t, nil)
	ctx := context.Background()
	f.prestageSync(t)
	f.prestageSync(t, protocol.PatchPrestageReport{DeploymentID: d.DeploymentID, PackageID: f.packageI,
		State: protocol.PatchPrestageDownloaded})

	if _, err := f.s.ApproveDeployment(ctx, f.tenant, "user:bob@acme", d.DeploymentID, "ok"); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestageConverted {
		t.Fatalf("after approval the pre-download is %s, want converted", st)
	}
	if n := f.count(t, `select count(*) from patch_targets where deployment_id = $1 and endpoint_id = $2`,
		d.DeploymentID, f.device.String()); n != 1 {
		t.Fatalf("targets = %d, want the device's install target", n)
	}
	// The install ticket now comes from the ordinary path, signed for install
	// with the approval as evidence.
	err := f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		dd, err := getDeployment(ctx, tx, d.DeploymentID)
		if err != nil {
			return err
		}
		st, err := f.s.ticketFor(ctx, tx, f.tenant, f.device, dd, f.packageI, "")
		if err != nil {
			return err
		}
		var tk protocol.PatchTicket
		if err := json.Unmarshal(st.Ticket, &tk); err != nil {
			return err
		}
		if tk.Operation != protocol.PatchOpInstall || len(tk.ApprovalRefs) == 0 || tk.SHA256 != f.sha {
			t.Errorf("install ticket after approval = %+v", tk)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The device keeps the payload: no discard, and a late prestage report is
	// ignored rather than turned into one.
	resp := f.prestageSync(t, protocol.PatchPrestageReport{DeploymentID: d.DeploymentID, PackageID: f.packageI,
		State: protocol.PatchPrestageDownloaded})
	if len(resp.DiscardPrestage) != 0 || len(resp.Prestage) != 0 {
		t.Fatalf("after approval: discard %v, prestage %d", resp.DiscardPrestage, len(resp.Prestage))
	}
	if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestageConverted {
		t.Fatalf("a late report moved the row to %s", st)
	}
}

func TestOutOfApprovedScopeDiscardsThePrestage(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	d := f.pendingPrestage(t, nil)
	ctx := context.Background()
	f.prestageSync(t)
	if _, err := f.s.ApproveDeployment(ctx, f.tenant, "user:bob@acme", d.DeploymentID, "ok"); err != nil {
		t.Fatal(err)
	}
	// A device the approved scope does not include (it left the ring's
	// groups before approval) still holding its pre-download.
	f.exec(t, `update patch_deployment_scope set in_scope = false where deployment_id = $1`, d.DeploymentID)
	f.exec(t, `update patch_prestage set state = 'downloaded' where deployment_id = $1`, d.DeploymentID)
	resp := f.prestageSync(t)
	if len(resp.DiscardPrestage) != 1 || resp.DiscardPrestage[0] != d.DeploymentID {
		t.Fatalf("discard = %v, want the deployment", resp.DiscardPrestage)
	}
	if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestageDiscarded {
		t.Fatalf("row = %s, want discarded", st)
	}
	rows, err := f.s.DeploymentPrestage(ctx, f.tenant, d.DeploymentID)
	if err != nil || len(rows) != 1 || rows[0].Detail != "device is outside the approved scope" {
		t.Fatalf("prestage rows = %+v, %v", rows, err)
	}
}

func TestRejectAndCancelDiscardThePrestage(t *testing.T) {
	for _, how := range []string{"reject", "cancel"} {
		t.Run(how, func(t *testing.T) {
			f := newDLFixture(t, newFS(t), "")
			d := f.pendingPrestage(t, nil)
			ctx := context.Background()
			f.prestageSync(t)

			var err error
			if how == "reject" {
				_, err = f.s.RejectDeployment(ctx, f.tenant, "user:bob@acme", d.DeploymentID, "not now")
			} else {
				_, err = f.s.DeploymentAction(ctx, f.tenant, "user:ada@acme", d.DeploymentID, "cancel", "not now")
			}
			if err != nil {
				t.Fatal(err)
			}
			resp := f.prestageSync(t)
			if len(resp.DiscardPrestage) != 1 || resp.DiscardPrestage[0] != d.DeploymentID || len(resp.Prestage) != 0 {
				t.Fatalf("discard = %v, prestage %d", resp.DiscardPrestage, len(resp.Prestage))
			}
			if st, _ := f.prestageRow(t, d.DeploymentID); st != PrestageDiscarded {
				t.Fatalf("row = %s", st)
			}
			// Told once ...
			if resp := f.prestageSync(t); len(resp.DiscardPrestage) != 0 {
				t.Fatalf("discard repeated: %v", resp.DiscardPrestage)
			}
			// ... and again if the device still reports holding it.
			resp = f.prestageSync(t, protocol.PatchPrestageReport{DeploymentID: d.DeploymentID, PackageID: f.packageI,
				State: protocol.PatchPrestageDownloaded})
			if len(resp.DiscardPrestage) != 1 {
				t.Fatalf("a device still holding a discarded pre-download was not told: %v", resp.DiscardPrestage)
			}
			if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, d.DeploymentID, f.packageI); !errors.Is(err, ErrNotFound) {
				t.Fatalf("download after %s = %v", how, err)
			}
			if n := f.count(t, `select count(*) from audit_log where action = 'target.prestage_discard_sent'`); n != 1 {
				t.Errorf("discard audit rows = %d", n)
			}
		})
	}
}

func TestPrestageOffPerDeploymentAndPerTenant(t *testing.T) {
	off := false
	f := newDLFixture(t, newFS(t), "")
	d := f.pendingPrestage(t, &off)
	if st, _ := f.prestageRow(t, d.DeploymentID); st != "" {
		t.Fatalf("pre-download off, but a provisional target exists: %s", st)
	}
	if resp := f.prestageSync(t); len(resp.Prestage) != 0 {
		t.Fatalf("pre-download off, but %d tickets were sent", len(resp.Prestage))
	}

	f2 := newDLFixture(t, newFS(t), "")
	ctx := context.Background()
	if _, err := f2.s.SetPatchSettings(ctx, f2.tenant, "user:ada@acme", PatchSettings{UnverifiedAfterHrs: 6, PreDownload: &off}); err != nil {
		t.Fatal(err)
	}
	ps, err := f2.s.PatchSettings(ctx, f2.tenant)
	if err != nil || ps.PreDownload == nil || *ps.PreDownload {
		t.Fatalf("tenant setting = %+v, %v", ps, err)
	}
	d2 := f2.pendingPrestage(t, nil)
	if d2.PreDownload == nil || *d2.PreDownload {
		t.Fatal("the tenant default was not applied")
	}
	if resp := f2.prestageSync(t); len(resp.Prestage) != 0 {
		t.Fatal("tenant default off, but tickets were sent")
	}
	// An explicit choice wins over the tenant default.
	if _, err := f2.s.DeploymentAction(ctx, f2.tenant, "user:ada@acme", d2.DeploymentID, "cancel", "again"); err != nil {
		t.Fatal(err)
	}
	on := true
	d3, err := f2.s.CreateDeployment(ctx, f2.tenant, "user:ada@acme", NewDeployment{
		PackageID: f2.packageI, Name: "explicit", AdminOnly: true, PreDownload: &on,
		Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp := f2.prestageSync(t); len(resp.Prestage) != 1 {
		t.Fatalf("explicit pre-download: %d tickets (%v)", len(resp.Prestage), resp.Reject)
	}
	_ = d3
}
