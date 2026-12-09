package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestRemediationGrantShapes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(b []byte) []byte { return ed25519.Sign(priv, b) }
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	base := RemediationGrant{DeviceID: "dev-1", ActionID: "a1", Path: "/home/p/x.csv", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}

	bad := map[string]RemediationGrant{}
	g := base
	g.Action = RemediateMove
	g.DestDir = "relative/dir"
	bad["move to a relative folder"] = g
	g = base
	g.Action = RemediateRestoreMove
	g.RestoreTo = "/home/p/x.csv"
	bad["restore without the secure folder"] = g
	g = base
	g.Action = RemediateDelete
	bad["delete without approval"] = g
	g = base
	g.Action = "shred"
	bad["unknown action"] = g
	g = base
	g.Action = RemediateEncrypt
	g.ExpiresAt = g.IssuedAt
	bad["no lifetime"] = g
	for name, g := range bad {
		if _, err := SignRemediationGrant(g, sign); err == nil {
			t.Errorf("%s: signed", name)
		}
	}

	g = base
	g.Action = RemediateMove
	g.DestDir = `C:\ProgramData\DSS One\Secure`
	s, err := SignRemediationGrant(g, sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(pub, "DEV-1", now); err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := s.Open(pub, "dev-1", now.Add(2*time.Hour)); !errors.Is(err, ErrRemediationExpired) {
		t.Fatalf("expired = %v", err)
	}
	// A quarantine grant's signature does not open as a remediation grant.
	q, _ := SignQuarantineGrant(QuarantineGrant{DeviceID: "dev-1", QuarantineID: "x", Action: QuarantineDelete}, sign)
	if _, err := (SignedRemediationGrant{Payload: q.Payload, Signature: q.Signature}).Open(pub, "dev-1", now); err == nil {
		t.Fatal("a quarantine grant opened as a remediation grant")
	}
}
