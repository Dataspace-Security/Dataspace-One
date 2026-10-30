package content_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
)

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func pack() content.Pack {
	return content.Pack{
		Version:   7,
		Released:  time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
		Notes:     "New UPI handles; Acme token pattern.",
		MinEngine: 1,
		Extension: detection.Extension{
			Tables: map[string][]string{detection.TableUPIHandles: {"newpsp", "fam"}},
			Terms:  map[string][]string{"ifsc": {"beneficiary"}},
		},
	}
}

func TestAPackRoundTrips(t *testing.T) {
	pub, priv := keypair(t)
	token, err := content.Sign(priv, pack())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got, err := content.Parse(pub, token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Version != 7 || got.Notes == "" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	if len(got.Tables[detection.TableUPIHandles]) != 2 {
		t.Fatalf("round trip lost table entries: %+v", got.Tables)
	}
}

// The signature is the whole point. Detection content decides what a fleet
// looks for; an unsigned or edited one is an instruction to stop looking.
func TestEditingAPackBreaksTheSignature(t *testing.T) {
	pub, priv := keypair(t)
	token, err := content.Sign(priv, pack())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	doc["terms"] = map[string][]string{"aadhaar": {"nothing"}}
	edited, _ := json.Marshal(doc)
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(edited) + "." + parts[2]

	if _, err := content.Parse(pub, forged); !errors.Is(err, content.ErrBadSignature) {
		t.Fatalf("an edited pack parsed with %v, want ErrBadSignature", err)
	}
}

// A licence and a content pack are signed with the same key, and the domain
// separation in the signing context is what keeps one from being presented as
// the other.
//
// Testing that needs care. Re-badging an ordinary licence as a pack is refused
// whatever the signing context is, because a licence payload has no pack version
// or release date and fails validation -- so a test written that way passes with
// the domain separation removed, which is what mutation testing found.
//
// This payload is deliberately valid as *both* documents: the two field sets are
// disjoint, so one JSON object can satisfy each. Signed under the licence
// context and offered as a pack, only the context can reject it.
func TestALicencePayloadCannotBeReplayedAsContent(t *testing.T) {
	pub, priv := keypair(t)

	both := map[string]any{
		// Licence fields.
		"id": "DS-1", "customer": "Alpha Bank", "edition": "private",
		"issued_at":   time.Now().UTC(),
		"not_before":  time.Now().UTC().Add(-time.Hour),
		"expires_at":  time.Now().UTC().Add(24 * time.Hour),
		"max_devices": 10,
		// Pack fields.
		"version": 9, "released": time.Now().UTC(), "min_engine": 1,
		"tables": map[string][]string{detection.TableUPIHandles: {"newpsp"}},
	}
	payload, err := json.Marshal(both)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: it really does satisfy both documents when the context is right.
	asLicence := license.Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(
			ed25519.Sign(priv, append([]byte("dataspace-dlp:license:v1:"), payload...)))
	if _, err := license.Parse(pub, asLicence); err != nil {
		t.Fatalf("precondition: the payload is not a valid licence (%v)", err)
	}
	asPack := content.Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(
			ed25519.Sign(priv, append([]byte("dataspace-dlp:content:v1:"), payload...)))
	if _, err := content.Parse(pub, asPack); err != nil {
		t.Fatalf("precondition: the payload is not a valid pack (%v)", err)
	}

	// The actual test: the licence-signed one, re-badged as content.
	replayed := content.Prefix + strings.TrimPrefix(asLicence, license.Prefix)
	if _, err := content.Parse(pub, replayed); !errors.Is(err, content.ErrBadSignature) {
		t.Fatalf("a licence signature was accepted over a content pack: %v", err)
	}
	// And the reverse.
	reverse := license.Prefix + strings.TrimPrefix(asPack, content.Prefix)
	if _, err := license.Parse(pub, reverse); !errors.Is(err, license.ErrBadSignature) {
		t.Fatalf("a content signature was accepted over a licence: %v", err)
	}
}

func TestAnotherKeysSignatureIsRefused(t *testing.T) {
	pub, _ := keypair(t)
	_, other := keypair(t)
	token, err := content.Sign(other, pack())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := content.Parse(pub, token); !errors.Is(err, content.ErrBadSignature) {
		t.Fatalf("a foreign signature parsed with %v", err)
	}
}

// A pack needing a newer engine must be refused whole. Applying the half it
// understands would leave a deployment believing it has content it does not --
// which is the failure the entire mechanism exists to prevent.
func TestAPackNeedingANewerEngineIsRefusedWhole(t *testing.T) {
	_, priv := keypair(t)
	p := pack()
	p.MinEngine = content.Engine + 1

	// It cannot even be signed, so a mistake fails at the vendor.
	if _, err := content.Sign(priv, p); err == nil {
		t.Fatal("a pack for a future engine was signed by a build that cannot apply it")
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Fatalf("the error does not tell an operator what to do: %v", err)
	}
}

func TestANewerPackFormatIsNamedRatherThanCalledCorrupt(t *testing.T) {
	pub, priv := keypair(t)
	token, err := content.Sign(priv, pack())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	future := "dscon9" + strings.TrimPrefix(token, content.Prefix)

	_, err = content.Parse(pub, future)
	if !errors.Is(err, content.ErrWrongVersion) {
		t.Fatalf("a future format gave %v, want ErrWrongVersion", err)
	}
	if !strings.Contains(err.Error(), "dscon9") {
		t.Fatalf("the error does not name the format it saw: %v", err)
	}
}

// A signed pack is still only as good as the tool that made it. A pattern that
// matches everything must fail at parse, not on a fleet.
func TestASignedButDangerousPackIsRefused(t *testing.T) {
	pub, priv := keypair(t)

	p := pack()
	p.Patterns = []detection.PatternSpec{{
		ID: "everything", Regex: `.*`, Redact: detection.RedactAll,
	}}
	// Signed directly, bypassing Sign's own validation, because the case under
	// test is a genuinely signed and genuinely broken document.
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	token := content.Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(
			ed25519.Sign(priv, append([]byte("dataspace-dlp:content:v1:"), payload...)))

	if _, err := content.Parse(pub, token); err == nil {
		t.Fatal("a pack with a match-everything pattern was accepted")
	}
}

func TestAnEmptyPackIsRefused(t *testing.T) {
	_, priv := keypair(t)
	p := pack()
	p.Extension = detection.Extension{}
	if _, err := content.Sign(priv, p); err == nil {
		t.Fatal("a pack that changes nothing was signed")
	}
}

func TestAPackWithoutAVersionOrDateIsRefused(t *testing.T) {
	_, priv := keypair(t)
	for name, mutate := range map[string]func(*content.Pack){
		"no version": func(p *content.Pack) { p.Version = 0 },
		"no date":    func(p *content.Pack) { p.Released = time.Time{} },
		"no engine":  func(p *content.Pack) { p.MinEngine = 0 },
	} {
		p := pack()
		mutate(&p)
		if _, err := content.Sign(priv, p); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestMalformedTokens(t *testing.T) {
	pub, _ := keypair(t)
	for _, tc := range []string{
		"", "nonsense", "dscon1", "dscon1.", "dscon1.a.b.c", "dscon1.!!!.AAAA",
	} {
		if _, err := content.Parse(pub, tc); err == nil {
			t.Errorf("%q parsed as a pack", tc)
		}
	}
	if _, err := content.Parse(nil, "dscon1.AAAA.AAAA"); !errors.Is(err, content.ErrNoPublicKey) {
		t.Error("parsing with no key did not report the missing key")
	}
}

func TestWhitespaceFromAnEmailDoesNotBreakIt(t *testing.T) {
	pub, priv := keypair(t)
	token, err := content.Sign(priv, pack())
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
	if _, err := content.Parse(pub, "\n"+wrapped.String()+"\n"); err != nil {
		t.Fatalf("a wrapped pack: %v", err)
	}
}

// End to end: a pack becomes a working detector set.
func TestAPackBuildsAWorkingRegistry(t *testing.T) {
	pub, priv := keypair(t)
	token, err := content.Sign(priv, pack())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	p, err := content.Parse(pub, token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r, err := p.Registry()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	opt := detection.DefaultOptions()
	opt.MinConfidence = 0
	if got := r.Scan("pay to ramesh@fam", opt).Count("upi_vpa"); got != 1 {
		t.Fatalf("the pack's new handle is not recognised (%d matches)", got)
	}
}
