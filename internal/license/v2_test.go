package license_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
)

func validV2() license.LicenseV2 {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return license.LicenseV2{
		ID:       "DS-20260101-ALPHA",
		Customer: "Alpha Bank Ltd",
		IssuedAt: start,
		Grants: []license.Grant{
			{
				Product:      license.ProductDLP,
				PaidFeatures: []string{"ai_prompt", "edm", "siem", "ticketing", "sso"},
				Seats:        500,
				NotBefore:    start,
				ExpiresAt:    start.AddDate(1, 0, 0),
			},
		},
	}
}

func TestV2RoundTripPreservesGrants(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.SignV2(priv, validV2())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got, err := license.ParseV2(pub, token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Customer != "Alpha Bank Ltd" || len(got.Grants) != 1 {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	g := got.Grants[0]
	if g.Product != license.ProductDLP || g.Seats != 500 {
		t.Fatalf("round trip lost grant fields: %+v", g)
	}
	if strings.Join(g.PaidFeatures, ",") != "ai_prompt,edm,siem,ticketing,sso" {
		t.Fatalf("round trip lost paid features: %v", g.PaidFeatures)
	}
	if !g.ExpiresAt.Equal(validV2().Grants[0].ExpiresAt) {
		t.Fatalf("expiry %s, want %s", g.ExpiresAt, validV2().Grants[0].ExpiresAt)
	}
}

// The whole point of the signature: a seat count edited in a text editor must
// not verify, same discipline as the v1 licence.
func TestV2EditingASeatCountBreaksTheSignature(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.SignV2(priv, validV2())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	grants := doc["grants"].([]any)
	grants[0].(map[string]any)["seats"] = 50000
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(edited) + "." + parts[2]

	if _, err := license.ParseV2(pub, forged); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("edited licence parsed with %v, want ErrBadSignature", err)
	}
}

// Domain separation: a signature produced without the v2 context -- for
// instance by reusing the key with the v1 context, or over the bare payload --
// must not verify as a v2 licence.
func TestV2ASignatureWithoutTheV2ContextIsRefused(t *testing.T) {
	pub, priv := keypair(t)
	payload, err := json.Marshal(validV2())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Signed over the bare payload (no v2 context), which is what a caller
	// reusing the key for something else would produce.
	sig := ed25519.Sign(priv, payload)
	token := license.PrefixV2 + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig)

	if _, err := license.ParseV2(pub, token); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("context-free signature parsed with %v, want ErrBadSignature", err)
	}

	// And the v1 context specifically must not satisfy v2 verification.
	v1sig := ed25519.Sign(priv, append([]byte("dataspace-dlp:license:v1:"), payload...))
	v1token := license.PrefixV2 + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(v1sig)
	if _, err := license.ParseV2(pub, v1token); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("v1-context signature parsed as v2 with %v, want ErrBadSignature", err)
	}
}

// An old binary's v1 Parse must refuse a dslic2 token by name -- ErrWrongVersion
// naming dslic2 -- rather than read it as a corrupt v1 licence.
func TestV1ParseRejectsAV2TokenByName(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.SignV2(priv, validV2())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	_, err = license.Parse(pub, token)
	if !errors.Is(err, license.ErrWrongVersion) {
		t.Fatalf("v1 Parse of a v2 token gave %v, want ErrWrongVersion", err)
	}
	if !strings.Contains(err.Error(), "dslic2") {
		t.Fatalf("error does not name the format it saw: %v", err)
	}
}

// ToDLPGrant turns a v1 licence into a DLP grant carrying the five historical
// paid features and the licence's seat count, so no on-prem customer loses a
// feature in the move to v2-shaped entitlements.
func TestToDLPGrant(t *testing.T) {
	l := valid()
	g := l.ToDLPGrant()
	if g.Product != license.ProductDLP {
		t.Fatalf("product %q, want %q", g.Product, license.ProductDLP)
	}
	if g.Seats != l.MaxDevices {
		t.Fatalf("seats %d, want MaxDevices %d", g.Seats, l.MaxDevices)
	}
	if strings.Join(g.PaidFeatures, ",") != "ai_prompt,edm,siem,ticketing,sso" {
		t.Fatalf("paid features %v, want the five historical paid features", g.PaidFeatures)
	}
	if !g.NotBefore.Equal(l.NotBefore) || !g.ExpiresAt.Equal(l.ExpiresAt) {
		t.Fatalf("grant term %s..%s, want %s..%s", g.NotBefore, g.ExpiresAt, l.NotBefore, l.ExpiresAt)
	}
}

// AllowedFeatures returns the grant's paid features as held, and an empty grant
// yields an empty (non-panicking) result rather than tripping on a nil slice.
func TestGrantAllowedFeatures(t *testing.T) {
	g := validV2().Grants[0]
	if strings.Join(g.AllowedFeatures(), ",") != "ai_prompt,edm,siem,ticketing,sso" {
		t.Fatalf("AllowedFeatures %v, want the grant's paid features", g.AllowedFeatures())
	}

	// A zero grant has a nil PaidFeatures; AllowedFeatures must hand that back
	// without panicking, and len must read as zero.
	var empty license.Grant
	if got := empty.AllowedFeatures(); len(got) != 0 {
		t.Fatalf("empty grant AllowedFeatures = %v, want empty", got)
	}
}
