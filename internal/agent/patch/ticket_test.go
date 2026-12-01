package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	tkTenant = "11111111-1111-1111-1111-111111111111"
	tkDevice = "22222222-2222-2222-2222-222222222222"
	tkSHA    = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
)

// gate is a FeatureGate over a fixed set of "product/feature" strings.
type gate map[string]bool

func (g gate) FeatureOn(product, feature string) bool { return g[product+"/"+feature] }

var tkNow = time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)

func newTicketKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func baseTicket(pub ed25519.PublicKey) protocol.PatchTicket {
	pkg, _ := json.Marshal(manifest.Package{
		PackageID: "pkg-1", Kind: "msu", KB: "KB5031234",
		Applicability: manifest.Applicability{OS: "windows"},
		File:          manifest.FileRef{Name: "u.msu", Size: 100, SHA256: tkSHA},
	})
	tk := protocol.PatchTicket{}
	tk.V = protocol.PatchTicketVersion
	tk.TicketID = "t-1"
	tk.TenantID = tkTenant
	tk.DeviceID = tkDevice
	tk.DeploymentID = "d-1"
	tk.PackageID = "pkg-1"
	tk.Operation = protocol.PatchOpInstall
	tk.SHA256 = tkSHA
	tk.Size = 100
	tk.FileName = "u.msu"
	tk.Package = pkg
	tk.ApprovalRefs = []protocol.ApprovalRef{{By: "alice", At: "2025-01-01T00:00:00Z"}}
	tk.IssuedAt = tkNow.Add(-time.Hour)
	tk.NotAfter = tkNow.Add(24 * time.Hour)
	tk.KeyID = manifest.KeyID(pub)
	return tk
}

func signTicket(t *testing.T, priv ed25519.PrivateKey, tk protocol.PatchTicket) protocol.SignedPatchTicket {
	t.Helper()
	raw, err := json.Marshal(tk)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedPatchTicket{Ticket: raw, Signature: ed25519.Sign(priv, raw), KeyID: tk.KeyID}
}

func goodTrust(pub ed25519.PublicKey) Trust {
	return Trust{
		Keys:     []ed25519.PublicKey{pub},
		Features: gate{"patcher/windows": true},
		TenantID: tkTenant,
		DeviceID: tkDevice,
		Now:      func() time.Time { return tkNow },
	}
}

func TestVerifyTicketHappyPath(t *testing.T) {
	pub, priv := newTicketKey(t)
	tk, pkg, err := goodTrust(pub).VerifyTicket(signTicket(t, priv, baseTicket(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if tk.PackageID != "pkg-1" || pkg.PackageID != "pkg-1" || pkg.File.SHA256 != tkSHA {
		t.Errorf("unexpected result: %+v %+v", tk, pkg)
	}
}

func TestVerifyTicketFailures(t *testing.T) {
	otherPub, otherPriv := newTicketKey(t)

	cases := []struct {
		name  string
		build func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket)
		want  error
	}{
		{"no pinned key", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tr := goodTrust(pub)
			tr.Keys = nil
			return tr, signTicket(t, priv, baseTicket(pub))
		}, ErrNoPinnedKey},
		{"only a malformed pinned key", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tr := goodTrust(pub)
			tr.Keys = []ed25519.PublicKey{{1, 2, 3}}
			return tr, signTicket(t, priv, baseTicket(pub))
		}, ErrBadSignature},
		{"signed by an unpinned key", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			return goodTrust(pub), signTicket(t, otherPriv, baseTicket(otherPub))
		}, ErrBadSignature},
		{"tampered bytes", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			s := signTicket(t, priv, baseTicket(pub))
			s.Ticket = append([]byte(nil), s.Ticket...)
			s.Ticket[len(s.Ticket)/2] ^= 0x01
			return goodTrust(pub), s
		}, ErrBadSignature},
		{"short signature", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			s := signTicket(t, priv, baseTicket(pub))
			s.Signature = s.Signature[:10]
			return goodTrust(pub), s
		}, ErrBadSignature},
		{"two json values", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			raw, _ := json.Marshal(baseTicket(pub))
			raw = append(raw, []byte(`{}`)...)
			return goodTrust(pub), protocol.SignedPatchTicket{Ticket: raw, Signature: ed25519.Sign(priv, raw), KeyID: manifest.KeyID(pub)}
		}, ErrMalformed},
		{"wrong device", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.DeviceID = "33333333-3333-3333-3333-333333333333"
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrWrongDevice},
		{"wrong tenant", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.TenantID = "33333333-3333-3333-3333-333333333333"
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrWrongDevice},
		{"device has no known tenant", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tr := goodTrust(pub)
			tr.TenantID = ""
			return tr, signTicket(t, priv, baseTicket(pub))
		}, ErrWrongDevice},
		{"expired", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.NotAfter = tkNow.Add(-time.Minute)
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrTicketExpired},
		{"issued in the future", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.IssuedAt = tkNow.Add(time.Hour)
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrTicketExpired},
		{"hash mismatch", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.SHA256 = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrHashBinding},
		{"size mismatch", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.Size = 999
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrHashBinding},
		{"package id mismatch", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.PackageID = "pkg-2"
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrHashBinding},
		{"embedded package is not json", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.Package = json.RawMessage(`"nope"`)
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrHashBinding},
		{"no approvals", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			tk.ApprovalRefs = nil
			return goodTrust(pub), signTicket(t, priv, tk)
		}, ErrNotApproved},
		{"not entitled", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tr := goodTrust(pub)
			tr.Features = gate{}
			return tr, signTicket(t, priv, baseTicket(pub))
		}, ErrNotEntitled},
		{"no entitlement gate", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tr := goodTrust(pub)
			tr.Features = nil
			return tr, signTicket(t, priv, baseTicket(pub))
		}, ErrNotEntitled},
		{"non-windows needs multi_os", func(pub ed25519.PublicKey, priv ed25519.PrivateKey) (Trust, protocol.SignedPatchTicket) {
			tk := baseTicket(pub)
			pkg, _ := json.Marshal(manifest.Package{
				PackageID: "pkg-1", Applicability: manifest.Applicability{OS: "linux"},
				File: manifest.FileRef{Size: 100, SHA256: tkSHA},
			})
			tk.Package = pkg
			return goodTrust(pub), signTicket(t, priv, tk) // gate has windows only
		}, ErrNotEntitled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pub, priv := newTicketKey(t)
			tr, s := c.build(pub, priv)
			tk, pkg, err := tr.VerifyTicket(s)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !errors.Is(err, ErrUnverifiedPatch) {
				t.Errorf("err does not wrap ErrUnverifiedPatch: %v", err)
			}
			if tk.TicketID != "" || pkg.PackageID != "" {
				t.Errorf("a failed verification returned data: %+v %+v", tk, pkg)
			}
		})
	}
}

func TestVerifyTicketIgnoresAnUnknownField(t *testing.T) {
	pub, priv := newTicketKey(t)
	raw, err := json.Marshal(baseTicket(pub))
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw[:len(raw)-1], []byte(`,"extra":1}`)...)
	s := protocol.SignedPatchTicket{Ticket: raw, Signature: ed25519.Sign(priv, raw), KeyID: manifest.KeyID(pub)}
	tk, _, err := goodTrust(pub).VerifyTicket(s)
	if err != nil {
		t.Fatal(err)
	}
	if tk.TicketID != "t-1" || tk.PackageID != "pkg-1" {
		t.Fatalf("ticket = %+v", tk)
	}
}

func TestVerifyTicketAcceptsRetiredPinnedKey(t *testing.T) {
	oldPub, oldPriv := newTicketKey(t)
	newPub, _ := newTicketKey(t)
	tr := goodTrust(newPub)
	tr.Keys = []ed25519.PublicKey{newPub, oldPub}
	if _, _, err := tr.VerifyTicket(signTicket(t, oldPriv, baseTicket(oldPub))); err != nil {
		t.Fatalf("ticket signed by a retired-but-pinned key: %v", err)
	}
}

func TestMultiOSEntitlement(t *testing.T) {
	pub, priv := newTicketKey(t)
	tk := baseTicket(pub)
	tk.Package, _ = json.Marshal(manifest.Package{
		PackageID: "pkg-1", Applicability: manifest.Applicability{OS: "linux"},
		File: manifest.FileRef{Size: 100, SHA256: tkSHA},
	})
	tr := goodTrust(pub)
	tr.Features = gate{"patcher/multi_os": true}
	if _, _, err := tr.VerifyTicket(signTicket(t, priv, tk)); err != nil {
		t.Fatalf("linux package with multi_os on: %v", err)
	}
}

// The engine installs nothing on any verification failure, and even a good
// ticket stops at ErrNotStaged until the staged flow exists.
func TestEngineRefusesWithoutAGoodTicket(t *testing.T) {
	pub, priv := newTicketKey(t)
	asg := patchtypes.Assignment{PackageID: "pkg-1"}

	e := NewCommandEngine(nil, nil, goodTrust(pub))

	rep, err := e.InstallOne(context.Background(), asg, protocol.SignedPatchTicket{})
	if !errors.Is(err, ErrUnverifiedPatch) || rep.State != "failed" || rep.Detail == "" {
		t.Fatalf("empty ticket: rep=%+v err=%v", rep, err)
	}

	// Verified, but never installs from this entry point.
	_, err = e.InstallOne(context.Background(), asg, signTicket(t, priv, baseTicket(pub)))
	if !errors.Is(err, ErrNotStaged) || errors.Is(err, ErrUnverifiedPatch) {
		t.Fatalf("good ticket: err = %v, want ErrNotStaged", err)
	}

	// A valid install ticket does not authorise an uninstall, or another package.
	_, err = e.UninstallOne(context.Background(), asg, signTicket(t, priv, baseTicket(pub)))
	if !errors.Is(err, ErrTicketMismatch) {
		t.Fatalf("install ticket used for uninstall: err = %v", err)
	}
	_, err = e.InstallOne(context.Background(), patchtypes.Assignment{PackageID: "pkg-9"}, signTicket(t, priv, baseTicket(pub)))
	if !errors.Is(err, ErrTicketMismatch) {
		t.Fatalf("ticket used for another package: err = %v", err)
	}

	// A device with no pinned key refuses everything.
	none := NewCommandEngine(nil, nil, Trust{})
	if _, err := none.InstallOne(context.Background(), asg, signTicket(t, priv, baseTicket(pub))); !errors.Is(err, ErrNoPinnedKey) {
		t.Fatalf("no pinned key: err = %v", err)
	}
}
