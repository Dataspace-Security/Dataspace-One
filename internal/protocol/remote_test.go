package protocol_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func testGrant(now time.Time) protocol.RemoteGrant {
	sum := sha256.Sum256([]byte("token"))
	return protocol.RemoteGrant{
		SessionID: "s-1", TenantID: "t-1", DeviceID: "D-1",
		Technician: protocol.RemoteTechnician{Name: "Asha Rao", Email: "asha@bank.example", Organisation: "Bank", Initials: "AR"},
		Reason:     "Outlook will not start", Capabilities: []string{protocol.RemoteCapView, protocol.RemoteCapControl},
		TokenSHA256: sum[:], IssuedAt: now, PromptBy: now.Add(30 * time.Second), ExpiresAt: now.Add(time.Hour),
	}
}

func TestRemoteGrantOpensOnlyForItsDeviceUnderThePinnedKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	sign := func(b []byte) []byte { return ed25519.Sign(priv, b) }

	signed, err := protocol.SignRemoteGrant(testGrant(now), sign)
	if err != nil {
		t.Fatal(err)
	}
	g, err := signed.Open(pub, "d-1", now)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if g.Technician.Name != "Asha Rao" || !g.Has(protocol.RemoteCapControl) || g.Has(protocol.RemoteCapShell) {
		t.Errorf("grant = %+v", g)
	}
	if _, err := signed.Open(otherPub, "D-1", now); err == nil {
		t.Error("a grant opened under another tenant's key")
	}
	if _, err := signed.Open(pub, "D-2", now); err == nil {
		t.Error("a grant for one device opened on another")
	}
	if _, err := signed.Open(pub, "D-1", now.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired grant opened: %v", err)
	}
	tampered := signed
	tampered.Payload = []byte(strings.Replace(string(signed.Payload), "Outlook", "Outl00k", 1))
	if _, err := tampered.Open(pub, "D-1", now); err == nil {
		t.Error("a tampered grant opened")
	}
	// The same key signs exceptions documents; one of those can never be
	// presented as a grant.
	exc := protocol.SignedRemoteGrant{Payload: signed.Payload,
		Signature: ed25519.Sign(priv, protocol.ExceptionsSigningBytes(signed.Payload))}
	if _, err := exc.Open(pub, "D-1", now); err == nil {
		t.Error("an exceptions-context signature opened as a grant")
	}
}

func TestRemoteGrantMustCarryViewAReasonAndATokenHash(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	sign := func(b []byte) []byte { return ed25519.Sign(priv, b) }
	for name, mutate := range map[string]func(*protocol.RemoteGrant){
		"no view":   func(g *protocol.RemoteGrant) { g.Capabilities = []string{protocol.RemoteCapControl} },
		"no reason": func(g *protocol.RemoteGrant) { g.Reason, g.Ticket = "", "" },
		"no token":  func(g *protocol.RemoteGrant) { g.TokenSHA256 = nil },
	} {
		g := testGrant(now)
		mutate(&g)
		signed, err := protocol.SignRemoteGrant(g, sign)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signed.Open(pub, "D-1", now); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}
