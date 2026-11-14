package kms_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/kms"
	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// A stand-in for Vault's Transit engine. Small enough to read: what matters is
// the shape of the requests we send and how the client reacts to the answers.
type fakeVault struct {
	server *httptest.Server

	token  string
	calls  atomic.Int64
	status atomic.Int64 // when non-zero, answer with this instead of working
	// mu guards paths and bodies. The client under test retries on its own,
	// and TestThePerAttemptTimeoutApplies specifically exercises a client
	// that gives up on one attempt while this handler is still running it --
	// so handle can run concurrently with itself, and a plain slice append
	// is not safe against that.
	mu     sync.Mutex
	paths  []string
	bodies []string
	// failFirst makes the first N attempts fail with a 503.
	failFirst atomic.Int64
	// delay before answering, for the timeout test.
	delay atomic.Int64
	// oversized answers with a body far larger than any real one.
	oversized atomic.Bool
}

// seenPaths and seenBodies return a snapshot for a test to inspect once its
// request(s) have completed.
func (f *fakeVault) seenPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

func (f *fakeVault) seenBodies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	f := &fakeVault{token: "s-root-token"}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeVault) handle(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)

	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))

	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.bodies = append(f.bodies, string(raw))
	f.mu.Unlock()

	if d := f.delay.Load(); d > 0 {
		time.Sleep(time.Duration(d) * time.Millisecond)
	}
	if f.oversized.Load() {
		// Valid JSON that would work if read to the end: the padding comes
		// first, the real answer last. A client that stops reading at a bound
		// never sees the answer, which is the behaviour under test.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"padding":"`))
		_, _ = w.Write(bytes.Repeat([]byte("A"), 4<<20))
		_, _ = w.Write([]byte(`","data":{"ciphertext":"vault:v1:AAAA"}}`))
		return
	}
	if n := f.failFirst.Load(); n > 0 {
		f.failFirst.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"errors":["local node not active"]}`))
		return
	}
	if s := f.status.Load(); s != 0 {
		w.WriteHeader(int(s))
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		return
	}
	if r.Header.Get("X-Vault-Token") != f.token {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		return
	}

	var body map[string]string
	if err := json.Unmarshal(raw, &body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.Contains(r.URL.Path, "/encrypt/"):
		// Vault's actual shape, including the version marker.
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{
			"ciphertext": "vault:v1:" + body["plaintext"],
		}})
	case strings.Contains(r.URL.Path, "/decrypt/"):
		ct := strings.TrimPrefix(body["ciphertext"], "vault:v1:")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{
			"plaintext": ct,
		}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeVault) transit(t *testing.T, mutate ...func(*kms.Config)) *kms.Transit {
	t.Helper()
	cfg := kms.Config{
		Addr:    f.server.URL,
		Key:     "dlp-master",
		Token:   f.token,
		Timeout: 2 * time.Second,
		Metrics: metrics.New(),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	c, err := kms.NewTransit(cfg)
	if err != nil {
		t.Fatalf("new transit: %v", err)
	}
	return c
}

func TestADataKeyRoundTrips(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t)

	dek := bytes.Repeat([]byte{7}, 32)
	wrapped, err := c.Wrap(ctx, dek)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if !bytes.HasPrefix(wrapped, []byte("vault:v1:")) {
		t.Fatalf("wrapped key lost Vault's version marker: %q", wrapped)
	}
	back, err := c.Unwrap(ctx, wrapped)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if !bytes.Equal(back, dek) {
		t.Fatal("the data key did not round trip")
	}
}

// The version marker is how Vault decrypts a value wrapped under an earlier
// version of the key after the customer has rotated it. Dropping it would mean
// their routine key rotation silently broke every stored secret.
func TestTheVaultVersionMarkerIsStoredVerbatim(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t)

	wrapped, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if _, err := c.Unwrap(ctx, wrapped); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	// The decrypt request carries back exactly what encrypt returned.
	bodies := f.seenBodies()
	last := bodies[len(bodies)-1]
	if !strings.Contains(last, string(wrapped)) {
		t.Fatalf("decrypt sent %s, which does not contain the stored ciphertext", last)
	}
}

func TestItCallsTheRightTransitPaths(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t, func(cfg *kms.Config) { cfg.Mount = "bank-transit" })

	wrapped, _ := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	_, _ = c.Unwrap(ctx, wrapped)

	want := []string{"/v1/bank-transit/encrypt/dlp-master", "/v1/bank-transit/decrypt/dlp-master"}
	paths := f.seenPaths()
	if len(paths) != 2 || paths[0] != want[0] || paths[1] != want[1] {
		t.Fatalf("paths %v, want %v", paths, want)
	}
}

// The data key goes over the wire base64-encoded, which is what Transit expects.
// Getting this wrong produces a wrapped key that unwraps to something else.
func TestTheDataKeyIsSentAsBase64(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t)

	dek := bytes.Repeat([]byte{0xAB}, 32)
	if _, err := c.Wrap(ctx, dek); err != nil {
		t.Fatalf("wrap: %v", err)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(f.seenBodies()[0]), &body); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	got, err := base64.StdEncoding.DecodeString(body["plaintext"])
	if err != nil {
		t.Fatalf("request was not base64: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("the key on the wire is not the key we passed")
	}
}

// A refusal and an outage are different things. Retrying a refusal makes it
// worse -- a deployment with a bad token would double its request rate against a
// Vault that is already rejecting it, which is how you get rate-limited.
func TestARefusalIsNotRetried(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	f.status.Store(http.StatusForbidden)
	c := f.transit(t)

	_, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if !errors.Is(err, kms.ErrDenied) {
		t.Fatalf("a 403 gave %v, want ErrDenied", err)
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("a refusal was attempted %d times", n)
	}
	// The operator needs to know which key and what Vault said.
	if !strings.Contains(err.Error(), "dlp-master") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("error does not identify the problem: %v", err)
	}
}

// An outage is retried once, because both operations are idempotent and a key
// manager behind a load balancer drops a connection occasionally. That must not
// become a failed enrollment.
func TestATransientFailureIsRetriedOnce(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	f.failFirst.Store(1)
	c := f.transit(t)

	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("a single 503 was not survived: %v", err)
	}
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("%d attempts, want 2", n)
	}
}

func TestAPersistentOutageGivesUpAfterTwoAttempts(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	f.status.Store(http.StatusInternalServerError)
	c := f.transit(t)

	_, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("a 500 gave %v, want ErrUnavailable", err)
	}
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("%d attempts, want 2", n)
	}
}

func TestAnUnreachableAddressIsUnavailableRatherThanDenied(t *testing.T) {
	ctx := context.Background()
	c, err := kms.NewTransit(kms.Config{
		// Reserved for documentation, and nothing listens on it.
		Addr: "http://192.0.2.1:8200", Key: "k", Token: "t",
		Timeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new transit: %v", err)
	}
	_, err = c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("an unreachable key manager gave %v, want ErrUnavailable", err)
	}
	if errors.Is(err, kms.ErrDenied) {
		t.Fatal("an unreachable key manager was reported as a refusal")
	}
}

// The caller's cancellation is not the key manager being unavailable, and must
// not be retried as though it were -- that would double the work done on behalf
// of a client that has already gone away.
func TestACancelledCallerIsNotRetried(t *testing.T) {
	f := newFakeVault(t)
	f.delay.Store(500)
	c := f.transit(t)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if err == nil {
		t.Fatal("a cancelled call succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancellation gave %v", err)
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("a cancelled call was attempted %d times", n)
	}
}

// The per-attempt timeout has to bite even when the caller passed no deadline,
// or one hung key manager holds an enrollment open indefinitely.
func TestThePerAttemptTimeoutApplies(t *testing.T) {
	f := newFakeVault(t)
	f.delay.Store(400)
	c := f.transit(t, func(cfg *kms.Config) { cfg.Timeout = 60 * time.Millisecond })

	start := time.Now()
	_, err := c.Wrap(context.Background(), bytes.Repeat([]byte{1}, 32))
	if err == nil {
		t.Fatal("a hanging key manager did not time out")
	}
	// Two attempts of 60ms plus backoff, comfortably under the 800ms the fake
	// would otherwise take.
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Fatalf("took %s; the timeout did not apply", took)
	}
}

// A token file is what a Vault Agent sidecar writes, and it rewrites it as the
// token renews. Reading it once at startup works until the first renewal and
// then fails everywhere at once, hours later.
func TestTheTokenFileIsRereadOnEveryCall(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("wrong-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := f.transit(t, func(cfg *kms.Config) {
		cfg.Token = ""
		cfg.TokenFile = path
	})

	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, kms.ErrDenied) {
		t.Fatalf("a stale token gave %v, want ErrDenied", err)
	}

	// The sidecar renews it. No restart.
	if err := os.WriteFile(path, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("a renewed token was not picked up: %v", err)
	}
}

func TestAnEmptyTokenFileIsReportedClearly(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := f.transit(t, func(cfg *kms.Config) {
		cfg.Token = ""
		cfg.TokenFile = path
	})
	_, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty token file gave %v", err)
	}
	if f.calls.Load() != 0 {
		t.Fatal("an empty token file still produced a request")
	}
}

// Check is what startup and the preflight call. "The address parses" is not the
// question an operator is asking after a restore.
func TestCheckProvesTheKeyEndToEnd(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t)

	if err := c.Check(ctx); err != nil {
		t.Fatalf("check on a working key manager: %v", err)
	}
	f.status.Store(http.StatusForbidden)
	if err := c.Check(ctx); err == nil {
		t.Fatal("check passed against a key manager that refuses us")
	}
}

// A misdirected address could point at anything, and a response body must not be
// able to fill memory.
//
// Written carefully, because the obvious version of this test does not test
// anything: a few megabytes of junk fails to parse as JSON whether it was
// truncated or not, so it passes with the bound removed. Mutation testing caught
// exactly that.
//
// This body is *valid JSON that would work* if read to the end -- a huge padding
// field followed by a real ciphertext. Read whole, the call succeeds. Read to a
// bound, it is truncated mid-document and fails. Only one of those is acceptable.
func TestAnOversizedResponseIsNotReadToTheEnd(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	f.oversized.Store(true)
	c := f.transit(t)

	_, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	if err == nil {
		t.Fatal("a multi-megabyte response was read to the end and accepted")
	}
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("an oversized response gave %v, want ErrUnavailable", err)
	}
	// And the body must not be echoed into what becomes a log line.
	if len(err.Error()) > 1000 {
		t.Fatalf("the error echoes the body: %d characters", len(err.Error()))
	}
}

func TestAnUnparseableResponseIsUnavailableNotDenied(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>welcome to nginx</html>"))
	}))
	defer srv.Close()

	c, err := kms.NewTransit(kms.Config{Addr: srv.URL, Key: "k", Token: "t"})
	if err != nil {
		t.Fatalf("new transit: %v", err)
	}
	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("an HTML response gave %v, want ErrUnavailable", err)
	}
}

// There is no option to skip TLS verification, and there should never be one:
// an unverified connection to the thing holding the customer's master key is an
// active attacker away from handing over every data key we ask to have unwrapped.
func TestThereIsNoWayToDisableCertificateVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:AAAA"}}`))
	}))
	defer srv.Close()

	c, err := kms.NewTransit(kms.Config{Addr: srv.URL, Key: "k", Token: "t",
		Timeout: time.Second})
	if err != nil {
		t.Fatalf("new transit: %v", err)
	}
	_, err = c.Wrap(context.Background(), bytes.Repeat([]byte{1}, 32))
	if err == nil {
		t.Fatal("connected to a server with an untrusted certificate")
	}
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("a certificate failure gave %v", err)
	}
}

// The bank's Vault is issued under their own private CA, which is the normal
// case and has to work without turning verification off.
func TestAPrivateCertificateAuthorityIsTrustedWhenSupplied(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:AAAA"}}`))
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pem := certPEM(srv.Certificate().Raw)
	if err := os.WriteFile(caPath, pem, 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := kms.NewTransit(kms.Config{
		Addr: srv.URL, Key: "k", Token: "t",
		CACertFile: caPath, Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("new transit: %v", err)
	}
	if _, err := c.Wrap(context.Background(), bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("a supplied CA was not trusted: %v", err)
	}
}

func TestConfigurationIsValidatedUpFront(t *testing.T) {
	for name, cfg := range map[string]kms.Config{
		"no address":  {Key: "k", Token: "t"},
		"no key":      {Addr: "https://v:8200", Token: "t"},
		"no token":    {Addr: "https://v:8200", Key: "k"},
		"no scheme":   {Addr: "vault.internal:8200", Key: "k", Token: "t"},
		"bad ca path": {Addr: "https://v:8200", Key: "k", Token: "t", CACertFile: "/nope"},
	} {
		if _, err := kms.NewTransit(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Building a client must not touch the network: "is it configured" and "is it
// reachable" are separate questions, and a constructor that dials makes the
// first one impossible to answer during startup ordering.
func TestConstructionDoesNotReachTheNetwork(t *testing.T) {
	f := newFakeVault(t)
	_ = f.transit(t)
	if n := f.calls.Load(); n != 0 {
		t.Fatalf("construction made %d requests", n)
	}
}

func TestTheNameIsUsefulAndCarriesNoSecret(t *testing.T) {
	f := newFakeVault(t)
	c := f.transit(t, func(cfg *kms.Config) { cfg.Mount = "bank-transit" })
	name := c.Name()
	if name != "vault-transit:bank-transit/dlp-master" {
		t.Fatalf("name %q", name)
	}
	if strings.Contains(name, f.token) {
		t.Fatal("the name contains the token")
	}
}

func TestMetricsRecordTheOutcome(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	reg := metrics.New()
	c := f.transit(t, func(cfg *kms.Config) { cfg.Metrics = reg })

	_, _ = c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))
	f.status.Store(http.StatusForbidden)
	_, _ = c.Wrap(ctx, bytes.Repeat([]byte{1}, 32))

	out := reg.Render()
	for _, want := range []string{
		`dssone_kms_requests_total{operation="encrypt",outcome="ok"} 1`,
		`dssone_kms_requests_total{operation="encrypt",outcome="denied"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q in:\n%s", want, out)
		}
	}
	// Never the key name: a scrape is an infrastructure surface.
	if strings.Contains(out, "dlp-master") {
		t.Error("the key name reached a metric label")
	}
}

// A nil registry is the one-shot commands -- -verify and -rekey -- which have no
// scrape endpoint. Instrumentation must not be what makes them crash.
func TestANilMetricsRegistryIsSafe(t *testing.T) {
	ctx := context.Background()
	f := newFakeVault(t)
	c := f.transit(t, func(cfg *kms.Config) { cfg.Metrics = nil })
	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("wrap with no registry: %v", err)
	}
}

func certPEM(der []byte) []byte {
	var b bytes.Buffer
	b.WriteString("-----BEGIN CERTIFICATE-----\n")
	encoded := base64.StdEncoding.EncodeToString(der)
	for len(encoded) > 64 {
		fmt.Fprintf(&b, "%s\n", encoded[:64])
		encoded = encoded[64:]
	}
	fmt.Fprintf(&b, "%s\n", encoded)
	b.WriteString("-----END CERTIFICATE-----\n")
	return b.Bytes()
}
