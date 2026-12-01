package patch

import (
	"bytes"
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

	tk, err := buildTicket(now, tenant, device, d, p, ap, "ed25519:abcd", true)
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
			_, err := buildTicket(now, uuid.New(), uuid.New(), d, p, ap, "k", true)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestBuildTicketRepairOfApprovedPackage(t *testing.T) {
	d, p, ap := ticketFixtures()
	d.Operation = "repair"
	tk, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, ap, "k", true)
	if err != nil {
		t.Fatal(err)
	}
	if tk.Operation != protocol.PatchOpRepair {
		t.Fatalf("operation %q", tk.Operation)
	}
	d.Operation = "repair"
	p.State = "revoked"
	if _, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, ap, "k", true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked package repair: %v", err)
	}
}

func TestBuildTicketRollbackOfRevokedPackage(t *testing.T) {
	d, p, ap := ticketFixtures()
	d.Operation = "rollback"
	p.State = "revoked"
	tk, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, ap, "k", true)
	if err != nil {
		t.Fatal(err)
	}
	if tk.Operation != protocol.PatchOpRollback {
		t.Errorf("operation = %q", tk.Operation)
	}
}

// mainTicket is the ticket an agent built from main can decode. One field it
// does not know makes that agent refuse the ticket.
type mainTicket struct {
	V            int             `json:"v"`
	TicketID     string          `json:"ticket_id"`
	TenantID     string          `json:"tenant_id"`
	DeviceID     string          `json:"device_id"`
	DeploymentID string          `json:"deployment_id"`
	PackageID    string          `json:"package_id"`
	Operation    string          `json:"operation"`
	SHA256       string          `json:"sha256"`
	Size         int64           `json:"size"`
	FileName     string          `json:"file_name"`
	Package      json.RawMessage `json:"package"`
	ApprovalRefs []struct {
		By string `json:"by"`
		At string `json:"at"`
	} `json:"approval_refs"`
	Policy struct {
		DeadlineAt       *time.Time `json:"deadline_at,omitempty"`
		WindowStart      string     `json:"window_start,omitempty"`
		WindowEnd        string     `json:"window_end,omitempty"`
		BandwidthKbps    int        `json:"bandwidth_kbps,omitempty"`
		RebootPolicy     string     `json:"reboot_policy,omitempty"`
		AdminOnly        bool       `json:"admin_only,omitempty"`
		IgnoreWindows    bool       `json:"ignore_windows,omitempty"`
		DeferStepMinutes int        `json:"defer_step_minutes,omitempty"`
		PolicyRev        int        `json:"policy_rev,omitempty"`
	} `json:"policy"`
	IssuedAt time.Time `json:"issued_at"`
	NotAfter time.Time `json:"not_after"`
	KeyID    string    `json:"key_id"`
}

func TestOldAgentTicketHasNoNewFields(t *testing.T) {
	d, p, ap := ticketFixtures()
	d.WindowDays = []string{"mon"}
	d.WindowTZ = "Asia/Kolkata"
	d.KeepAppsOpen = true
	d.HealthChecks = []HealthCheck{{Type: "tcp_listening", Name: "443"}}
	d.PolicyRev = 2
	tk, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, ap, "k", true)
	if err != nil {
		t.Fatal(err)
	}
	old, err := shapeTicketForAgent(tk, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var got mainTicket
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("an agent from main would reject this ticket: %v\n%s", err, raw)
	}
	if got.Policy.WindowStart != "01:00" || got.Policy.PolicyRev != 2 {
		t.Fatalf("old fields were dropped: %+v", got.Policy)
	}
	full, err := shapeTicketForAgent(tk, true)
	if err != nil {
		t.Fatal(err)
	}
	if full.Kind != "msu" || !full.KeepAppsOpen || len(full.HealthChecks) != 1 || full.Policy.WindowTimezone != "Asia/Kolkata" {
		t.Fatalf("a lenient agent lost fields: %+v", full)
	}
	tk.Operation = protocol.PatchOpRepair
	if _, err := shapeTicketForAgent(tk, false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("repair for an old agent: %v", err)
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
