package exceptions

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	device = "7b0c4f5e-2a1d-4b8e-9c3f-0a1b2c3d4e5f"
	other  = "11111111-2222-4333-8444-555555555555"
	polA   = "aaaaaaaa-0000-4000-8000-000000000001"
	polB   = "aaaaaaaa-0000-4000-8000-000000000002"
)

var tenantKey = bytes.Repeat([]byte{9}, exceptioncode.KeySize)

type fixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	now  time.Time
	dir  string
}

func newFixture(t *testing.T) *fixture {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{pub: pub, priv: priv, now: time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC), dir: t.TempDir()}
}

func (f *fixture) open() *Store {
	return Open(Options{Dir: f.dir, DeviceID: device, Pinned: f.pub, Now: func() time.Time { return f.now }})
}

func (f *fixture) doc(t *testing.T, g protocol.ExceptionGrants) protocol.SignedExceptionGrants {
	t.Helper()
	if g.DeviceID == "" {
		g.DeviceID = device
	}
	if g.CodeKey == nil {
		g.CodeKey = exceptioncode.DeviceKey(tenantKey, g.DeviceID)
	}
	signed, err := protocol.SignExceptionGrants(g, func(b []byte) []byte { return ed25519.Sign(f.priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (f *fixture) code(seq int64, policy string, d time.Duration) string {
	return exceptioncode.Mint(exceptioncode.DeviceKey(tenantKey, device), device, policy, seq,
		exceptioncode.ExpiryFor(f.now, d))
}

var policies = []Policy{{ID: polA, Name: "No customer data to webmail"}, {ID: polB, Name: "Other"}}

func TestAnApprovedGrantAppliesUntilItsExpiry(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	exp := f.now.Add(time.Hour)
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 2, Grants: []protocol.ExceptionGrant{{
		ID: "exception:g1", PolicyID: polA, Users: []string{"asha@bank.example"}, Expires: exp,
	}}})); err != nil {
		t.Fatal(err)
	}
	g := s.Grants(f.now)
	if len(g) != 1 || g[0].PolicyID != polA || len(g[0].Devices) != 1 || g[0].Devices[0] != device {
		t.Fatalf("grants = %+v", g)
	}
	if len(s.Grants(exp)) != 0 {
		t.Error("a grant was still in force at its expiry")
	}
}

func TestADocumentForAnotherDeviceOrUnsignedIsRefused(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{DeviceID: other, Seq: 2})); err == nil {
		t.Error("accepted another device's document")
	}
	signed := f.doc(t, protocol.ExceptionGrants{Seq: 2})
	signed.Payload = bytes.Replace(signed.Payload, []byte(`"seq":2`), []byte(`"seq":3`), 1)
	if err := s.Apply(signed); !errors.Is(err, protocol.ErrExceptionsSignature) {
		t.Errorf("accepted an altered document: %v", err)
	}
}

func TestAnOlderDocumentCannotBeReplayed(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	old := f.doc(t, protocol.ExceptionGrants{Seq: 2, Grants: []protocol.ExceptionGrant{{
		ID: "exception:g1", PolicyID: polA, Expires: f.now.Add(time.Hour),
	}}})
	if err := s.Apply(old); err != nil {
		t.Fatal(err)
	}
	// Revoked: the next document no longer lists it.
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 3})); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(old); !errors.Is(err, ErrStale) {
		t.Errorf("replaying the older document: %v, want ErrStale", err)
	}
	if len(s.Grants(f.now)) != 0 {
		t.Error("the revoked grant came back")
	}
}

func TestDecisionsAreToldOnce(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	exp := f.now.Add(24 * time.Hour)
	doc := protocol.ExceptionGrants{Seq: 2, Decisions: []protocol.ExceptionDecision{
		{ApprovalID: "r1", Status: protocol.ApprovalStatusApproved, PolicyName: "P", Expires: &exp, DecidedAt: f.now},
		{ApprovalID: "r2", Status: protocol.ApprovalStatusDenied, PolicyName: "Q", Note: "use the share", DecidedAt: f.now},
	}}
	if err := s.Apply(f.doc(t, doc)); err != nil {
		t.Fatal(err)
	}
	n := s.TakeNotices()
	if len(n) != 2 || n[0].Until == nil || n[1].Note != "use the share" {
		t.Fatalf("notices = %+v", n)
	}
	doc.Seq = 3
	if err := s.Apply(f.doc(t, doc)); err != nil {
		t.Fatal(err)
	}
	// Told already, and remembered across a restart.
	if n := f.open().TakeNotices(); len(n) != 0 {
		t.Errorf("notices after restart = %+v", n)
	}
	if n := s.TakeNotices(); len(n) != 0 {
		t.Errorf("notices again = %+v", n)
	}
}

func TestAnOfflineCodeAppliesUntilItsExpiryAndOnlyOnce(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	code := f.code(1, polA, time.Hour)
	got, err := s.Redeem(strings.ToLower(code), policies)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if got.PolicyID != polA || got.PolicyName != "No customer data to webmail" {
		t.Errorf("redeemed %+v", got)
	}
	if g := s.Grants(f.now); len(g) != 1 || g[0].PolicyID != polA {
		t.Fatalf("grants = %+v", g)
	}
	if _, err := s.Redeem(code, policies); !errors.Is(err, ErrUsed) {
		t.Errorf("second use: %v, want ErrUsed", err)
	}

	// It survives a restart -- offline, the device keeps enforcing what it
	// was given -- and is still single-use there.
	f.now = f.now.Add(30 * time.Minute)
	again := f.open()
	if g := again.Grants(f.now); len(g) != 1 {
		t.Fatalf("after restart grants = %+v", g)
	}
	if _, err := again.Redeem(code, policies); !errors.Is(err, ErrUsed) {
		t.Errorf("reuse after restart: %v", err)
	}

	// And lapses on the device clock.
	f.now = f.now.Add(time.Hour)
	if g := again.Grants(f.now); len(g) != 0 {
		t.Errorf("after expiry grants = %+v", g)
	}
	if _, err := again.Redeem(code, policies); !errors.Is(err, exceptioncode.ErrExpired) {
		t.Errorf("after expiry: %v, want ErrExpired", err)
	}
}

func TestACodeForAnotherDeviceOrTamperedIsRefused(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	forOther := exceptioncode.Mint(exceptioncode.DeviceKey(tenantKey, other), other, polA, 1,
		exceptioncode.ExpiryFor(f.now, time.Hour))
	if _, err := s.Redeem(forOther, policies); !errors.Is(err, exceptioncode.ErrInvalid) {
		t.Errorf("another device's code: %v", err)
	}
	code := f.code(2, polA, time.Hour)
	tampered := code[:len(code)-1] + map[bool]string{true: "0", false: "1"}[code[len(code)-1] != '0']
	if _, err := s.Redeem(tampered, policies); !errors.Is(err, exceptioncode.ErrInvalid) {
		t.Errorf("tampered: %v", err)
	}
	if len(s.Grants(f.now)) != 0 {
		t.Error("a refused code granted something")
	}
}

func TestACodeForAPolicyNotHeldIsRefused(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(f.code(1, "aaaaaaaa-0000-4000-8000-00000000000f", time.Hour), policies); !errors.Is(err, exceptioncode.ErrInvalid) {
		t.Errorf("unknown policy: %v", err)
	}
}

func TestWrongCodesAreRateLimited(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxFailures; i++ {
		if _, err := s.Redeem("ABCD-EFGH-JKMN", policies); !errors.Is(err, exceptioncode.ErrInvalid) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	good := f.code(1, polA, time.Hour)
	if _, err := s.Redeem(good, policies); !errors.Is(err, ErrTooManyTries) {
		t.Fatalf("after %d failures: %v, want ErrTooManyTries", MaxFailures, err)
	}
	// A restart does not reset the count.
	if _, err := f.open().Redeem(good, policies); !errors.Is(err, ErrTooManyTries) {
		t.Errorf("after restart: %v", err)
	}
	f.now = f.now.Add(FailureWindow + time.Second)
	if _, err := s.Redeem(good, policies); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

func TestARevokedCodeIsWithdrawn(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	code := f.code(7, polA, 24*time.Hour)
	if _, err := s.Redeem(code, policies); err != nil {
		t.Fatal(err)
	}
	exp := exceptioncode.ExpiryFor(f.now, 24*time.Hour)
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 2,
		RevokedCodes: []protocol.RevokedCode{{Seq: 7, Expires: exp}, {Seq: 8, Expires: exp}}})); err != nil {
		t.Fatal(err)
	}
	if g := s.Grants(f.now); len(g) != 0 {
		t.Errorf("revoked code still in force: %+v", g)
	}
	// One revoked before anyone typed it is refused when they do.
	if _, err := s.Redeem(f.code(8, polA, 24*time.Hour), policies); !errors.Is(err, ErrRevoked) {
		t.Errorf("a revoked code typed in: %v, want ErrRevoked", err)
	}
}

func TestNoCodeKeyNoCodes(t *testing.T) {
	f := newFixture(t)
	if _, err := f.open().Redeem(f.code(1, polA, time.Hour), policies); !errors.Is(err, ErrNoKey) {
		t.Errorf("without a document: %v, want ErrNoKey", err)
	}
}

func TestAStateFileEditedOnDiskCannotAddAnException(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1})); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, stateFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A code entry nobody minted, planted beside the genuine document.
	forged := strings.Replace(string(raw), `"signed"`,
		`"codes":[{"code":"ABCDEFGHJKMN","policy_id":"`+polA+`","seq":1,"expires":"2099-01-01T00:00:00Z"}],"signed"`, 1)
	if err := os.WriteFile(path, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := f.open().Grants(f.now); len(g) != 0 {
		t.Errorf("a planted code was honoured: %+v", g)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		t.Errorf("state file mode %v is readable by others", info.Mode())
	}
}

// "Approve once": a single-use grant waives the first operation and is then
// gone -- also after a restart -- while a time-boxed grant beside it stays.
func TestASingleUseGrantIsSpentOnFirstUseAndStaysSpent(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	exp := f.now.Add(24 * time.Hour)
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 2, Grants: []protocol.ExceptionGrant{
		{ID: "exception:once", PolicyID: polA, Expires: exp, Once: true},
		{ID: "exception:box", PolicyID: polB, Expires: exp},
	}})); err != nil {
		t.Fatal(err)
	}
	if g := s.Grants(f.now); len(g) != 2 || !g[0].Once {
		t.Fatalf("before use = %+v", g)
	}
	if s.ConsumeOnce("exception:box") {
		t.Error("a time-boxed grant was spent")
	}
	if !s.ConsumeOnce("exception:once") {
		t.Fatal("the single-use grant was not spent")
	}
	if s.ConsumeOnce("exception:once") {
		t.Error("spent twice")
	}
	if g := s.Grants(f.now); len(g) != 1 || g[0].ID != "exception:box" {
		t.Fatalf("after use = %+v", g)
	}
	// A restart reads the spent record back.
	if g := f.open().Grants(f.now); len(g) != 1 || g[0].ID != "exception:box" {
		t.Fatalf("after restart = %+v", g)
	}
}
