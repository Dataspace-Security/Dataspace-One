package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestOpsDocumentSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(b []byte) []byte { return ed25519.Sign(priv, b) }
	doc := OpsSettings{DeviceID: "ABC-1", IssuedAt: time.Now().UTC(),
		Isolation: &IsolationOrder{ID: "iso", ExpiresAt: time.Now().Add(time.Hour)}}
	s, err := SignOpsSettings(doc, sign)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Open(pub, "abc-1")
	if err != nil || got.Isolation == nil || got.Isolation.ID != "iso" {
		t.Fatalf("open: %+v %v", got, err)
	}
	if _, err := s.Open(pub, "other"); err == nil {
		t.Error("another device's document opened")
	}
	// A settings or exceptions signature over the same bytes is not an ops one.
	cross := SignedOpsSettings{Payload: s.Payload, Signature: ed25519.Sign(priv, SettingsSigningBytes(s.Payload))}
	if _, err := cross.Open(pub, "abc-1"); err != ErrOpsSignature {
		t.Errorf("a settings signature was accepted: %v", err)
	}
	if IsolationReleasePolicy("ISO-1") != "isolation-release:iso-1" {
		t.Error("release policy not normalised")
	}
}
