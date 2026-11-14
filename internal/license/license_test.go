package license_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
)

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return pub, priv
}

func valid() license.License {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return license.License{
		ID:         "DS-20260101-ALPHA",
		Customer:   "Alpha Bank Ltd",
		Edition:    "private",
		IssuedAt:   start,
		NotBefore:  start,
		ExpiresAt:  start.AddDate(1, 0, 0),
		MaxDevices: 500,
	}
}

func TestARoundTrip(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.Sign(priv, valid())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got, err := license.Parse(pub, token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Customer != "Alpha Bank Ltd" || got.MaxDevices != 500 {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	if !got.ExpiresAt.Equal(valid().ExpiresAt) {
		t.Fatalf("expiry %s, want %s", got.ExpiresAt, valid().ExpiresAt)
	}
}

// The whole point of the signature. A licence whose seat count has been edited
// in a text editor must not verify -- that is the only thing standing between
// the agreement and a number the customer preferred.
func TestEditingTheSeatCountBreaksTheSignature(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.Sign(priv, valid())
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
	doc["max_devices"] = 50000
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(edited) + "." + parts[2]

	if _, err := license.Parse(pub, forged); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("edited licence parsed with %v, want ErrBadSignature", err)
	}
}

// A different vendor key is not this vendor's key. Obvious, and the test exists
// because "verify against whatever key is around" is a plausible refactor.
func TestAnotherKeysSignatureIsRefused(t *testing.T) {
	pub, _ := keypair(t)
	_, otherPriv := keypair(t)
	token, err := license.Sign(otherPriv, valid())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := license.Parse(pub, token); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("foreign signature parsed with %v, want ErrBadSignature", err)
	}
}

// The signing context. Without domain separation, any Ed25519 signature this
// product produces over attacker-influenced bytes could be presented as a
// licence.
func TestASignatureWithoutTheContextIsRefused(t *testing.T) {
	pub, priv := keypair(t)
	payload, err := json.Marshal(valid())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Signed over the bare payload, which is what a caller reusing the key for
	// something else would produce.
	sig := ed25519.Sign(priv, payload)
	token := license.Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig)

	if _, err := license.Parse(pub, token); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("context-free signature parsed with %v, want ErrBadSignature", err)
	}
}

// A licence arrives by email and comes back line-wrapped and indented. None of
// that is part of what was signed, and an operator should not have to know it.
func TestWhitespaceFromAnEmailDoesNotBreakIt(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.Sign(priv, valid())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	var wrapped strings.Builder
	for i, r := range token {
		if i > 0 && i%64 == 0 {
			wrapped.WriteString("\r\n  ")
		}
		wrapped.WriteRune(r)
	}
	if _, err := license.Parse(pub, "\n"+wrapped.String()+"\n\n"); err != nil {
		t.Fatalf("wrapped licence: %v", err)
	}
}

// A newer token format must be refused by name, not read as junk. The two send
// an operator to completely different places: one upgrades the server, the other
// emails support about a corrupt file.
func TestANewerFormatIsNamedRatherThanCalledCorrupt(t *testing.T) {
	pub, priv := keypair(t)
	token, err := license.Sign(priv, valid())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	future := "dslic9" + strings.TrimPrefix(token, license.Prefix)

	_, err = license.Parse(pub, future)
	if !errors.Is(err, license.ErrWrongVersion) {
		t.Fatalf("future format gave %v, want ErrWrongVersion", err)
	}
	if !strings.Contains(err.Error(), "dslic9") {
		t.Fatalf("error does not name the format it saw: %v", err)
	}
}

// Our own issuing tool can be wrong. A signed document saying -1 seats must not
// become an interesting arithmetic result at the seat check.
func TestASignedButNonsensicalLicenceIsRefused(t *testing.T) {
	pub, priv := keypair(t)
	for _, tc := range []struct {
		name   string
		break_ func(*license.License)
	}{
		{"no seats", func(l *license.License) { l.MaxDevices = 0 }},
		{"negative seats", func(l *license.License) { l.MaxDevices = -1 }},
		{"expires before it starts", func(l *license.License) {
			l.ExpiresAt = l.NotBefore.Add(-time.Hour)
		}},
		{"no customer", func(l *license.License) { l.Customer = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Signed directly, bypassing Sign's own Validate, because the case
			// under test is a document that is genuinely signed and genuinely
			// nonsense -- which is what a bug in the issuing tool produces.
			l := valid()
			tc.break_(&l)
			payload, err := json.Marshal(l)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			token := license.Prefix + "." +
				base64.RawURLEncoding.EncodeToString(payload) + "." +
				base64.RawURLEncoding.EncodeToString(signWithContext(priv, payload))

			if _, err := license.Parse(pub, token); err == nil {
				t.Fatalf("nonsensical licence parsed as valid")
			}
		})
	}
}

// Issuing one is the other half: an unusable licence should fail on the vendor's
// machine, not on the customer's.
func TestIssuingANonsensicalLicenceFails(t *testing.T) {
	_, priv := keypair(t)
	l := valid()
	l.MaxDevices = 0
	if _, err := license.Sign(priv, l); err == nil {
		t.Fatal("signed a licence for zero devices")
	}
}

func TestStatusMovesWithTheClock(t *testing.T) {
	l := valid()
	for _, tc := range []struct {
		name string
		at   time.Time
		want license.Status
	}{
		{"before the term", l.NotBefore.Add(-time.Hour), license.StatusNotYetValid},
		{"first moment", l.NotBefore, license.StatusValid},
		{"mid term", l.NotBefore.AddDate(0, 6, 0), license.StatusValid},
		{"last moment", l.ExpiresAt, license.StatusValid},
		{"after the term", l.ExpiresAt.Add(time.Second), license.StatusExpired},
	} {
		if got := l.StatusAt(tc.at); got != tc.want {
			t.Errorf("%s: status %s, want %s", tc.name, got, tc.want)
		}
	}
}

// A development build has no vendor key, and that must read as "cannot verify"
// rather than as a licence that verifies against nothing.
func TestNoPublicKeyIsAnError(t *testing.T) {
	_, priv := keypair(t)
	token, err := license.Sign(priv, valid())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := license.Parse(nil, token); !errors.Is(err, license.ErrNoPublicKey) {
		t.Fatalf("parse with no key gave %v, want ErrNoPublicKey", err)
	}
}

func TestAnAbsurdlyLongTokenIsRefusedBeforeAnyWork(t *testing.T) {
	pub, _ := keypair(t)
	huge := license.Prefix + "." + strings.Repeat("A", license.MaxTokenSize) + ".AAAA"
	if _, err := license.Parse(pub, huge); !errors.Is(err, license.ErrMalformed) {
		t.Fatalf("oversized token gave %v, want ErrMalformed", err)
	}
}

func TestMalformedTokens(t *testing.T) {
	pub, _ := keypair(t)
	for _, tc := range []string{
		"", "nonsense", "dslic1", "dslic1.", "dslic1.a.b.c",
		"dslic1.!!!.AAAA", "dslic1.AAAA.!!!",
	} {
		if _, err := license.Parse(pub, tc); err == nil {
			t.Errorf("%q parsed as a licence", tc)
		}
	}
}

func TestPublicKeysArriveInEitherBase64Alphabet(t *testing.T) {
	pub, _ := keypair(t)
	for name, enc := range map[string]*base64.Encoding{
		"std":    base64.StdEncoding,
		"rawstd": base64.RawStdEncoding,
		"url":    base64.URLEncoding,
		"rawurl": base64.RawURLEncoding,
	} {
		got, err := license.ParsePublicKey(enc.EncodeToString(pub))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !got.Equal(pub) {
			t.Errorf("%s: decoded to a different key", name)
		}
	}
	if _, err := license.ParsePublicKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("accepted a key of the wrong length")
	}
}

func TestFingerprintsDistinguishKeys(t *testing.T) {
	a, _ := keypair(t)
	b, _ := keypair(t)
	if license.KeyFingerprint(a) == license.KeyFingerprint(b) {
		t.Fatal("two keys share a fingerprint")
	}
	if license.KeyFingerprint(a) != license.KeyFingerprint(a) {
		t.Fatal("fingerprint is not stable")
	}
	if license.KeyFingerprint(nil) != "none" {
		t.Fatal("no key should fingerprint as none")
	}
}

func signWithContext(priv ed25519.PrivateKey, payload []byte) []byte {
	return ed25519.Sign(priv, append([]byte("dataspace-dlp:license:v1:"), payload...))
}
