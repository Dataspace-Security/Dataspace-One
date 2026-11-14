package patch

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

func ticketFixtures() (Deployment, Package, []Approval) {
	p := Package{
		PackageID: "pkg-1", Title: "Cumulative update", Kind: "msu", KB: "KB5031234",
		State: "approved", FileName: "update.msu", Size: 1234,
		SHA256:        "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11",
		Applicability: manifest.Applicability{OS: "windows"},
	}
	var d Deployment
	d.DeploymentID = "d-1"
	d.PackageID = "pkg-1"
	d.State = "active"
	d.Operation = "install"
	d.WindowStart, d.WindowEnd = "01:00", "04:00"
	d.RebootPolicy = "in_window"
	return d, p, []Approval{{By: "alice@acme", At: "2025-01-01T00:00:00Z"}}
}

func TestBuildTicketHappyPath(t *testing.T) {
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	d, p, ap := ticketFixtures()
	tenant, device := uuid.New(), uuid.New()

	tk, err := buildTicket(now, tenant, device, d, p, ap, "ed25519:abcd")
	if err != nil {
		t.Fatal(err)
	}
	if tk.TenantID != tenant.String() || tk.DeviceID != device.String() {
		t.Errorf("ticket not bound to tenant/device: %+v", tk)
	}
	if tk.SHA256 != p.SHA256 || tk.Size != p.Size || tk.Operation != "install" || tk.KeyID != "ed25519:abcd" {
		t.Errorf("ticket fields wrong: %+v", tk)
	}
	if len(tk.ApprovalRefs) != 1 || tk.ApprovalRefs[0].By != "alice@acme" {
		t.Errorf("approvals not carried: %+v", tk.ApprovalRefs)
	}
	var mp manifest.Package
	if err := json.Unmarshal(tk.Package, &mp); err != nil {
		t.Fatalf("embedded package does not decode: %v", err)
	}
	if mp.PackageID != "pkg-1" || mp.File.SHA256 != p.SHA256 || mp.File.Size != p.Size || mp.Applicability.OS != "windows" {
		t.Errorf("embedded package wrong: %+v", mp)
	}
	if tk.Policy.WindowStart != "01:00" || tk.Policy.RebootPolicy != "in_window" {
		t.Errorf("delivery policy wrong: %+v", tk.Policy)
	}
}

func TestBuildTicketRefusals(t *testing.T) {
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		mut  func(d *Deployment, p *Package, a *[]Approval)
		want error
	}{
		{"package quarantined", func(d *Deployment, p *Package, a *[]Approval) { p.State = "quarantined" }, ErrForbidden},
		{"package revoked install", func(d *Deployment, p *Package, a *[]Approval) { p.State = "revoked" }, ErrForbidden},
		{"deployment paused", func(d *Deployment, p *Package, a *[]Approval) { d.State = "paused" }, ErrForbidden},
		{"deployment pending approval", func(d *Deployment, p *Package, a *[]Approval) { d.State = "pending_approval" }, ErrForbidden},
		{"no approvals", func(d *Deployment, p *Package, a *[]Approval) { *a = nil }, ErrForbidden},
		{"wrong package", func(d *Deployment, p *Package, a *[]Approval) { d.PackageID = "other" }, ErrInvalid},
		{"bad operation", func(d *Deployment, p *Package, a *[]Approval) { d.Operation = "wipe" }, ErrInvalid},
		{"no hash", func(d *Deployment, p *Package, a *[]Approval) { p.SHA256 = "" }, ErrInvalid},
		{"bad deadline", func(d *Deployment, p *Package, a *[]Approval) { d.Deadline = "tomorrow" }, ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, p, ap := ticketFixtures()
			c.mut(&d, &p, &ap)
			_, err := buildTicket(now, uuid.New(), uuid.New(), d, p, ap, "k")
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestBuildTicketRollbackOfRevokedPackage(t *testing.T) {
	d, p, ap := ticketFixtures()
	d.Operation = "rollback"
	p.State = "revoked"
	tk, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, ap, "k")
	if err != nil {
		t.Fatal(err)
	}
	if tk.Operation != protocol.PatchOpRollback {
		t.Errorf("operation = %q", tk.Operation)
	}
}

func TestTicketNotAfter(t *testing.T) {
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }

	cases := []struct {
		name     string
		deadline *time.Time
		want     time.Duration // from now
	}{
		{"no deadline", nil, 14 * 24 * time.Hour},
		{"past deadline uses now", at(-48 * time.Hour), 14 * 24 * time.Hour},
		{"future deadline adds grace", at(10 * 24 * time.Hour), 24 * 24 * time.Hour},
		{"far deadline is capped", at(200 * 24 * time.Hour), 45 * 24 * time.Hour},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ticketNotAfter(now, c.deadline); !got.Equal(now.Add(c.want)) {
				t.Errorf("NotAfter = %s, want %s", got, now.Add(c.want))
			}
		})
	}
}
