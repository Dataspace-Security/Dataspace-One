package enrollment_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type harness struct {
	env    *storetest.Env
	svc    *enrollment.Service
	sealer pki.Sealer
	now    time.Time
	tenant store.Tenant
}

// newHarness builds a service on a frozen clock, so expiry and renewal windows
// are exercised by moving the clock rather than by sleeping.
func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate kek: %v", err)
	}
	sealer, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatalf("new sealer: %v", err)
	}

	h := &harness{env: env, sealer: sealer, now: time.Now().UTC()}
	h.svc = enrollment.New(env.DB, sealer, func() time.Time { return h.now })
	h.tenant = env.NewTenant(t, "alpha-bank")
	return h
}

// token creates an enrollment token and returns the plaintext.
func (h *harness) token(t *testing.T, maxUses int, validFor time.Duration) string {
	t.Helper()
	plaintext, _, err := h.svc.CreateToken(context.Background(), store.EnrollmentToken{
		TenantID:  h.tenant.ID,
		Label:     "test",
		MaxUses:   maxUses,
		ExpiresAt: h.now.Add(validFor),
	})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	return plaintext
}

func newKeyAndCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	return key, der
}

func (h *harness) enroll(t *testing.T, token, machineID string) (*enrollment.Result, *ecdsa.PrivateKey) {
	t.Helper()
	key, csr := newKeyAndCSR(t)
	result, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: token, MachineID: machineID, Hostname: machineID + ".bank.example",
		OS: "windows", OSVersion: "11", AgentVersion: "1.0.0", CSR: csr,
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return result, key
}

// connState fabricates the TLS state a verified handshake would produce, so
// authentication logic can be tested without a socket. The end-to-end
// handshake is covered in the agentapi tests.
func connState(t *testing.T, leafDER, caDER []byte) *tls.ConnectionState {
	t.Helper()
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	return &tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{leaf, ca}},
		PeerCertificates: []*x509.Certificate{leaf},
	}
}

// --- Enrollment -----------------------------------------------------------

func TestEnrollIssuesAWorkingCertificate(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	if result.DeviceID == uuid.Nil {
		t.Fatal("no device id returned")
	}
	if result.TenantID != h.tenant.ID {
		t.Errorf("tenant = %v, want %v", result.TenantID, h.tenant.ID)
	}

	leaf, err := x509.ParseCertificate(result.CertificateDER)
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	ca, err := x509.ParseCertificate(result.CACertDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: h.now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("issued certificate does not verify against the returned CA: %v", err)
	}
	if leaf.Subject.CommonName != result.DeviceID.String() {
		t.Errorf("certificate names %q, want the device id %q", leaf.Subject.CommonName, result.DeviceID)
	}
}

func TestEnrollRegistersTheDevice(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 || devices[0].ID != result.DeviceID {
		t.Fatalf("got %d devices, want the one that just enrolled", len(devices))
	}
	if devices[0].Mode != "monitor" {
		t.Errorf("device mode = %q, want monitor — enforcement is never the default", devices[0].Mode)
	}
}

// --- Token handling -------------------------------------------------------

func TestSingleUseTokenCannotBeReused(t *testing.T) {
	h := newHarness(t)
	token := h.token(t, 1, time.Hour)

	h.enroll(t, token, "MACHINE-1")

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: token, MachineID: "MACHINE-2", Hostname: "h", OS: "windows", CSR: csr,
	})
	if !errors.Is(err, enrollment.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected on the second use of a single-use token", err)
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	h := newHarness(t)
	token := h.token(t, 0, time.Hour)

	h.now = h.now.Add(2 * time.Hour)

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: token, MachineID: "MACHINE-1", Hostname: "h", OS: "windows", CSR: csr,
	})
	if !errors.Is(err, enrollment.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for an expired token", err)
	}
}

func TestRevokedTokenIsRejected(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	plaintext, saved, err := h.svc.CreateToken(ctx, store.EnrollmentToken{
		TenantID: h.tenant.ID, MaxUses: 0, ExpiresAt: h.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if err := h.env.DB.RevokeEnrollmentToken(ctx, h.tenant.ID, saved.ID, h.now); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	_, csr := newKeyAndCSR(t)
	_, err = h.svc.Enroll(ctx, enrollment.Request{
		Token: plaintext, MachineID: "MACHINE-1", Hostname: "h", OS: "windows", CSR: csr,
	})
	if !errors.Is(err, enrollment.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for a revoked token", err)
	}
}

func TestUnknownTokenIsRejected(t *testing.T) {
	h := newHarness(t)

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: "dsdlp_ent_NOTAREALTOKEN", MachineID: "M", Hostname: "h", OS: "windows", CSR: csr,
	})
	if !errors.Is(err, enrollment.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected", err)
	}
}

// TestConcurrentRedemptionRespectsTheUseCap is why redemption is a single
// UPDATE. Read-then-check-then-increment would let simultaneous installers all
// pass the check and take a fleet past its licensed seat count.
func TestConcurrentRedemptionRespectsTheUseCap(t *testing.T) {
	h := newHarness(t)
	const cap, attempts = 3, 12
	token := h.token(t, cap, time.Hour)

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		succeeded int
	)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, csr := newKeyAndCSR(t)
			_, err := h.svc.Enroll(context.Background(), enrollment.Request{
				Token: token, MachineID: uuid.NewString(), Hostname: "h", OS: "windows", CSR: csr,
			})
			if err == nil {
				mu.Lock()
				succeeded++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()

	if succeeded != cap {
		t.Errorf("%d of %d concurrent enrolments succeeded, want exactly %d", succeeded, attempts, cap)
	}
}

func TestUnlimitedTokenAllowsManyEnrolments(t *testing.T) {
	h := newHarness(t)
	token := h.token(t, 0, time.Hour)

	for i := 0; i < 3; i++ {
		h.enroll(t, token, uuid.NewString())
	}
}

// --- Re-enrollment --------------------------------------------------------

// TestReenrollmentRebindsTheSameDevice: a reinstalled agent presents the same
// hardware-derived machine id and must land on its existing row, or every
// reimage burns another licence seat and splits the machine's history.
func TestReenrollmentRebindsTheSameDevice(t *testing.T) {
	h := newHarness(t)
	token := h.token(t, 0, time.Hour)

	first, _ := h.enroll(t, token, "MACHINE-1")
	second, _ := h.enroll(t, token, "MACHINE-1")

	if first.DeviceID != second.DeviceID {
		t.Errorf("re-enrollment produced a new device id (%v then %v)", first.DeviceID, second.DeviceID)
	}

	devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 {
		t.Errorf("got %d devices after re-enrollment, want 1", len(devices))
	}
}

// TestReenrollmentSupersedesTheOldCertificate: the certificate a stolen laptop
// still holds must stop working once the machine is re-enrolled.
func TestReenrollmentSupersedesTheOldCertificate(t *testing.T) {
	h := newHarness(t)
	token := h.token(t, 0, time.Hour)

	first, _ := h.enroll(t, token, "MACHINE-1")
	second, _ := h.enroll(t, token, "MACHINE-1")

	if _, err := h.svc.Authenticate(context.Background(),
		connState(t, first.CertificateDER, first.CACertDER)); !errors.Is(err, enrollment.ErrCertRevoked) {
		t.Errorf("old certificate err = %v, want ErrCertRevoked", err)
	}
	if _, err := h.svc.Authenticate(context.Background(),
		connState(t, second.CertificateDER, second.CACertDER)); err != nil {
		t.Errorf("new certificate does not authenticate: %v", err)
	}
}

// --- Authentication -------------------------------------------------------

func TestAuthenticateResolvesTenantAndDevice(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	device, err := h.svc.Authenticate(context.Background(),
		connState(t, result.CertificateDER, result.CACertDER))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if device.TenantID != h.tenant.ID || device.DeviceID != result.DeviceID {
		t.Errorf("authenticated as tenant %v device %v, want %v / %v",
			device.TenantID, device.DeviceID, h.tenant.ID, result.DeviceID)
	}
}

func TestAuthenticateRejectsMissingClientCertificate(t *testing.T) {
	h := newHarness(t)

	if _, err := h.svc.Authenticate(context.Background(), nil); !errors.Is(err, enrollment.ErrNoClientCert) {
		t.Errorf("err = %v, want ErrNoClientCert for a nil connection state", err)
	}
	if _, err := h.svc.Authenticate(context.Background(), &tls.ConnectionState{}); !errors.Is(err, enrollment.ErrNoClientCert) {
		t.Errorf("err = %v, want ErrNoClientCert when no chain was verified", err)
	}
}

// TestAuthenticateRejectsAnUnknownCA covers an attacker who runs their own CA
// and signs themselves a certificate naming a real device.
func TestAuthenticateRejectsAnUnknownCA(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	rogue, err := pki.NewCA("rogue-ca", h.now)
	if err != nil {
		t.Fatalf("new rogue ca: %v", err)
	}
	_, csr := newKeyAndCSR(t)
	parsed, err := pki.ParseCSR(csr)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	forged, err := rogue.IssueDeviceCert(parsed, pki.DeviceIdentity{
		TenantID: h.tenant.ID, DeviceID: result.DeviceID,
	}, h.now)
	if err != nil {
		t.Fatalf("issue forged certificate: %v", err)
	}

	_, err = h.svc.Authenticate(context.Background(), connState(t, forged.DER, rogue.Cert.Raw))
	if !errors.Is(err, enrollment.ErrUnknownCA) {
		t.Errorf("err = %v, want ErrUnknownCA — a self-signed chain must not authenticate", err)
	}
}

// TestAuthenticateRejectsAnUnrecordedCertificate: even a certificate genuinely
// signed by the tenant's own CA does not work unless it was recorded. That is
// what makes revocation effective and what makes a crash between signing and
// recording fail closed.
func TestAuthenticateRejectsAnUnrecordedCertificate(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	record, err := h.env.DB.ActiveCA(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	ca, err := pki.LoadCA(record.Certificate, record.PrivateKey, h.sealer)
	if err != nil {
		t.Fatalf("load ca: %v", err)
	}

	_, csrDER := newKeyAndCSR(t)
	csr, err := pki.ParseCSR(csrDER)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	// Signed by the real CA, never written to device_certificates.
	unrecorded, err := ca.IssueDeviceCert(csr, pki.DeviceIdentity{
		TenantID: h.tenant.ID, DeviceID: result.DeviceID,
	}, h.now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	_, err = h.svc.Authenticate(ctx, connState(t, unrecorded.DER, record.Certificate))
	if !errors.Is(err, enrollment.ErrCertNotRecorded) {
		t.Errorf("err = %v, want ErrCertNotRecorded", err)
	}
}

// TestCertificateFromOneTenantCannotAuthenticateAsAnother is the property
// ADR-0006 exists for. Tenant B's CA is registered and trusted, but a device of
// tenant A presenting its own certificate resolves to tenant A and nothing else.
func TestCertificateFromOneTenantCannotAuthenticateAsAnother(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	tenantB := h.env.NewTenant(t, "beta-nbfc")
	if _, err := h.svc.EnsureCA(ctx, tenantB.ID); err != nil {
		t.Fatalf("ensure tenant B ca: %v", err)
	}

	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	device, err := h.svc.Authenticate(ctx, connState(t, result.CertificateDER, result.CACertDER))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if device.TenantID == tenantB.ID {
		t.Fatal("a tenant A certificate authenticated as tenant B")
	}
	if device.TenantID != h.tenant.ID {
		t.Errorf("tenant = %v, want %v", device.TenantID, h.tenant.ID)
	}

	// And presenting tenant A's leaf against tenant B's CA as the anchor -- the
	// shape of a confused-deputy attempt -- resolves to tenant B, where the
	// certificate is not recorded, so it authenticates as nobody.
	caB, err := h.env.DB.ActiveCA(ctx, tenantB.ID)
	if err != nil {
		t.Fatalf("read tenant B ca: %v", err)
	}
	if _, err := h.svc.Authenticate(ctx,
		connState(t, result.CertificateDER, caB.Certificate)); !errors.Is(err, enrollment.ErrCertNotRecorded) {
		t.Errorf("err = %v, want ErrCertNotRecorded", err)
	}
}

func TestRevokedCertificateStopsAuthenticating(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	n, err := h.env.DB.RevokeDeviceCertificates(ctx, h.tenant.ID, result.DeviceID, "device lost")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n != 1 {
		t.Fatalf("revoked %d certificates, want 1", n)
	}

	if _, err := h.svc.Authenticate(ctx,
		connState(t, result.CertificateDER, result.CACertDER)); !errors.Is(err, enrollment.ErrCertRevoked) {
		t.Errorf("err = %v, want ErrCertRevoked", err)
	}
}

func TestExpiredCertificateStopsAuthenticating(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	h.now = h.now.Add(pki.DeviceCertValidity + 24*time.Hour)

	if _, err := h.svc.Authenticate(context.Background(),
		connState(t, result.CertificateDER, result.CACertDER)); err == nil {
		t.Error("an expired certificate authenticated")
	}
}

// --- Renewal --------------------------------------------------------------

func TestRenewIssuesANewCertificateWithoutAToken(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	first, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	device, err := h.svc.Authenticate(ctx, connState(t, first.CertificateDER, first.CACertDER))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	h.now = h.now.Add(pki.DeviceCertValidity * 3 / 4)

	_, csr := newKeyAndCSR(t)
	renewed, err := h.svc.Renew(ctx, device, csr)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.DeviceID != first.DeviceID {
		t.Errorf("renewal changed the device id")
	}
	if !renewed.NotAfter.After(first.NotAfter) {
		t.Errorf("renewed certificate expires %v, not after the original's %v",
			renewed.NotAfter, first.NotAfter)
	}

	// The renewed certificate works and the old one no longer does.
	if _, err := h.svc.Authenticate(ctx, connState(t, renewed.CertificateDER, renewed.CACertDER)); err != nil {
		t.Errorf("renewed certificate does not authenticate: %v", err)
	}
	if _, err := h.svc.Authenticate(ctx,
		connState(t, first.CertificateDER, first.CACertDER)); !errors.Is(err, enrollment.ErrCertRevoked) {
		t.Errorf("old certificate err = %v, want ErrCertRevoked", err)
	}
}

// --- CA management --------------------------------------------------------

func TestEnsureCAIsIdempotent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	first, err := h.svc.EnsureCA(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("ensure ca: %v", err)
	}
	second, err := h.svc.EnsureCA(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("ensure ca again: %v", err)
	}
	if first.ID != second.ID {
		t.Errorf("a second call minted a new CA (%v then %v)", first.ID, second.ID)
	}
}

func TestEachTenantGetsItsOwnCA(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	other := h.env.NewTenant(t, "beta-nbfc")

	a, err := h.svc.EnsureCA(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("ensure ca a: %v", err)
	}
	b, err := h.svc.EnsureCA(ctx, other.ID)
	if err != nil {
		t.Fatalf("ensure ca b: %v", err)
	}

	if string(a.Fingerprint) == string(b.Fingerprint) {
		t.Fatal("two tenants share an issuing CA")
	}
}

// TestCAPrivateKeyIsNotReadableByTheRequestRole: the console role has no SELECT
// on tenant_cas at all, so a compromised request handler cannot exfiltrate a
// signing key even for its own tenant.
func TestCAPrivateKeyIsNotReadableByTheRequestRole(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	if _, err := h.svc.EnsureCA(ctx, h.tenant.ID); err != nil {
		t.Fatalf("ensure ca: %v", err)
	}

	err := h.env.DB.InTenant(ctx, h.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		var key []byte
		return tx.QueryRow(ctx, `select private_key from tenant_cas`).Scan(&key)
	})
	if err == nil {
		t.Fatal("the request role read a tenant CA private key")
	}
}

func TestCAPrivateKeyIsEncryptedAtRest(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	record, err := h.svc.EnsureCA(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("ensure ca: %v", err)
	}

	// The stored bytes must not parse as a key without the KEK.
	if _, err := x509.ParsePKCS8PrivateKey(record.PrivateKey); err == nil {
		t.Fatal("the stored CA private key is not encrypted")
	}

	otherKey := make([]byte, 32)
	otherKey[0] = 1
	wrongSealer, err := pki.NewAESSealer(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.LoadCA(record.Certificate, record.PrivateKey, wrongSealer); err == nil {
		t.Fatal("the CA key opened under the wrong key encryption key")
	}
}

func TestTrustPoolCoversEveryTenant(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	other := h.env.NewTenant(t, "beta-nbfc")

	if _, err := h.svc.EnsureCA(ctx, h.tenant.ID); err != nil {
		t.Fatalf("ensure ca a: %v", err)
	}
	caB, err := h.svc.EnsureCA(ctx, other.ID)
	if err != nil {
		t.Fatalf("ensure ca b: %v", err)
	}

	pool, err := h.svc.TrustedCAPool(ctx)
	if err != nil {
		t.Fatalf("trust pool: %v", err)
	}

	certB, err := x509.ParseCertificate(caB.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certB.Verify(x509.VerifyOptions{
		Roots: pool, CurrentTime: h.now,
	}); err != nil {
		t.Errorf("tenant B's CA is missing from the trust pool: %v", err)
	}
}

// --- Audit ----------------------------------------------------------------

func TestEnrollmentIsAudited(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	// One row for the token creation, one for the enrollment.
	checked, err := h.env.DB.VerifyAuditChain(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if checked < 2 {
		t.Errorf("audit chain has %d rows, want at least 2 (token creation and enrollment)", checked)
	}
}

func TestCreateTokenDoesNotStoreThePlaintext(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	plaintext, saved, err := h.svc.CreateToken(ctx, store.EnrollmentToken{
		TenantID: h.tenant.ID, ExpiresAt: h.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	conn := h.env.AdminConn(t)
	var stored []byte
	if err := conn.QueryRow(ctx,
		`select token_hash from enrollment_tokens where id = $1`, saved.ID).Scan(&stored); err != nil {
		t.Fatalf("read token row: %v", err)
	}
	if string(stored) == plaintext {
		t.Fatal("the enrollment token is stored in plaintext")
	}
	if string(stored) != string(pki.HashEnrollmentToken(plaintext)) {
		t.Error("the stored hash does not match the token that was issued")
	}
}
