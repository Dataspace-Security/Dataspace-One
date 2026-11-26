package isolation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

const testDevice = "7d4f2a3e-1111-4c4c-8888-0123456789ab"

// fakeBackend records what would have been written; it writes nothing.
type fakeBackend struct {
	mu       sync.Mutex
	applies  []Plan
	removes  int
	applyErr error
	scope    string
}

func (b *fakeBackend) Name() string { return "fake" }
func (b *fakeBackend) Scope() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.scope == "" {
		return protocol.IsolationScopeAgent
	}
	return b.scope
}
func (b *fakeBackend) Apply(_ context.Context, p Plan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.applyErr != nil {
		return b.applyErr
	}
	b.applies = append(b.applies, p)
	return nil
}
func (b *fakeBackend) Remove(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removes++
	return nil
}

type rig struct {
	t       *testing.T
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	dir     string
	now     time.Time
	backend *fakeBackend
	reports []protocol.IsolationReport
	notices []string
	mu      sync.Mutex
	codeKey []byte
}

func newRig(t *testing.T) *rig {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tenantKey := make([]byte, 32)
	_, _ = rand.Read(tenantKey)
	return &rig{
		t: t, pub: pub, priv: priv, dir: t.TempDir(),
		now:     time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC),
		backend: &fakeBackend{},
		codeKey: exceptioncode.DeviceKey(tenantKey, testDevice),
	}
}

func (r *rig) open() *Manager {
	return Open(Options{
		Dir: r.dir, DeviceID: testDevice, Pinned: r.pub,
		ServerURL: "https://agents.example.com", Backend: r.backend,
		Self: func() Self { return Self{UID: 0, Cgroup: "system.slice/DataspaceDLPAgent.service"} },
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "agents.example.com" {
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
			}
			return nil, errors.New("nxdomain")
		},
		Resolvers: func() []netip.Addr { return nil },
		Report: func(_ context.Context, rep protocol.IsolationReport) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.reports = append(r.reports, rep)
			return nil
		},
		Notify: func(title, msg string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.notices = append(r.notices, title+": "+msg)
		},
		Now: func() time.Time { return r.now },
		Log: quiet,
	})
}

func (r *rig) doc(issued time.Time, iso *protocol.IsolationOrder) protocol.SignedOpsSettings {
	s, err := protocol.SignOpsSettings(protocol.OpsSettings{
		TenantID: "t", DeviceID: testDevice, IssuedAt: issued, OrgName: "Acme Health",
		Capabilities: protocol.OpsCapabilities{DeviceIsolation: true, FileRetrieval: true},
		Isolation:    iso, CodeKey: r.codeKey,
	}, func(b []byte) []byte { return ed25519.Sign(r.priv, b) })
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) states() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, rep := range r.reports {
		s := rep.State
		if rep.Method != "" {
			s += "/" + rep.Method
		}
		out = append(out, s)
	}
	return out
}

func order(id string, issued, expires time.Time) *protocol.IsolationOrder {
	return &protocol.IsolationOrder{ID: id, IssuedAt: issued, ExpiresAt: expires,
		Allow: []protocol.IsolationAllow{{Host: "198.51.100.0/24", Note: "IdP"}}}
}

func TestIsolateThenReleaseFromTheConsole(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()

	res, err := m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(4*time.Hour))))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Isolated || res.IsolationID != "iso-1" || !res.Until.Equal(r.now.Add(4*time.Hour)) || res.Backend != "fake" {
		t.Fatalf("result %+v", res)
	}
	if len(r.backend.applies) != 1 {
		t.Fatalf("applies %d", len(r.backend.applies))
	}
	got := r.backend.applies[0].Allow
	if len(got) != 2 || got[0].String() != "198.51.100.0/24" || got[1].String() != "203.0.113.10/32:443" {
		t.Errorf("plan %v", got)
	}
	if s := r.states(); strings.Join(s, ",") != "applied" {
		t.Errorf("reports %v", s)
	}
	status, _ := os.ReadFile(filepath.Join(r.dir, StatusFile))
	if !strings.HasPrefix(string(status), "Isolated by Acme Health until") {
		t.Errorf("status file %q", status)
	}

	// A captured older document cannot undo it.
	if _, err := m.Apply(ctx, r.doc(r.now.Add(-time.Minute), nil)); !errors.Is(err, ErrStale) {
		t.Fatalf("stale document: %v", err)
	}
	if _, _, ok := m.Isolated(); !ok {
		t.Fatal("a stale document released the device")
	}
	// A document for another device does not verify here.
	other, _ := protocol.SignOpsSettings(protocol.OpsSettings{DeviceID: "someone-else", IssuedAt: r.now.Add(time.Hour)},
		func(b []byte) []byte { return ed25519.Sign(r.priv, b) })
	if _, err := m.Apply(ctx, other); err == nil {
		t.Fatal("another device's document was accepted")
	}

	r.now = r.now.Add(10 * time.Minute)
	res, err = m.Apply(ctx, r.doc(r.now, nil))
	if err != nil || res.Isolated {
		t.Fatalf("release: %+v %v", res, err)
	}
	if r.backend.removes != 1 {
		t.Errorf("removes %d", r.backend.removes)
	}
	if s := r.states(); strings.Join(s, ",") != "applied,released/console" {
		t.Errorf("reports %v", s)
	}
	time.Sleep(20 * time.Millisecond) // notices run on their own goroutine
	r.mu.Lock()
	n := strings.Join(r.notices, "\n")
	r.mu.Unlock()
	if !strings.Contains(n, "Isolated by Acme Health until") || !strings.Contains(n, "release code") ||
		!strings.Contains(n, "Network access restored") {
		t.Errorf("notices %q", n)
	}
}

func TestIsolationExpiresOnTheDeviceClock(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(time.Hour))))

	r.now = r.now.Add(59 * time.Minute)
	_ = m.Reconcile(ctx)
	if _, _, ok := m.Isolated(); !ok {
		t.Fatal("released early")
	}
	r.now = r.now.Add(time.Minute)
	_ = m.Reconcile(ctx)
	if _, _, ok := m.Isolated(); ok {
		t.Fatal("still isolated at the expiry")
	}
	if s := r.states(); strings.Join(s, ",") != "applied,expired/expiry" {
		t.Errorf("reports %v", s)
	}
	// The same document, polled again, does not isolate again.
	before := len(r.backend.applies)
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now.Add(-time.Hour), r.now)))
	if len(r.backend.applies) != before {
		t.Errorf("re-applied an expired order")
	}
}

func TestIsolationNeverOutlivesMaxIsolation(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()
	// A clock or a server that says "a year": the device holds a week.
	res, _ := m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.AddDate(1, 0, 0))))
	if !res.Until.Equal(r.now.Add(protocol.MaxIsolation)) {
		t.Fatalf("until %v", res.Until)
	}
	// Restarting the agent does not restart that clock.
	received := r.now
	r.now = r.now.Add(6 * 24 * time.Hour)
	m2 := r.open()
	_ = m2.Reconcile(ctx)
	_, until, ok := m2.Isolated()
	if !ok || !until.Equal(received.Add(protocol.MaxIsolation)) {
		t.Fatalf("after restart: %v %v", until, ok)
	}
	r.now = received.Add(protocol.MaxIsolation)
	_ = m2.Reconcile(ctx)
	if _, _, ok := m2.Isolated(); ok {
		t.Fatal("held beyond MaxIsolation")
	}
}

func TestAnExpiredOrderIsNeverApplied(t *testing.T) {
	r := newRig(t)
	m := r.open()
	_, _ = m.Apply(context.Background(), r.doc(r.now, order("iso-old", r.now.Add(-2*time.Hour), r.now.Add(-time.Hour))))
	if len(r.backend.applies) != 0 {
		t.Fatal("applied an order whose time had passed")
	}
	if s := r.states(); strings.Join(s, ",") != "expired/expiry" {
		t.Errorf("reports %v", s)
	}
}

func TestCapabilityOffMeansNoIsolation(t *testing.T) {
	r := newRig(t)
	m := r.open()
	s, _ := protocol.SignOpsSettings(protocol.OpsSettings{
		DeviceID: testDevice, IssuedAt: r.now, Isolation: order("iso-1", r.now, r.now.Add(time.Hour)),
	}, func(b []byte) []byte { return ed25519.Sign(r.priv, b) })
	if _, err := m.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(r.backend.applies) != 0 {
		t.Fatal("isolated with the capability switched off")
	}
	if m.Capabilities().FileRetrieval {
		t.Error("capabilities read wrong")
	}
}

func TestRestartPutsTheRulesBack(t *testing.T) {
	r := newRig(t)
	m := r.open()
	_, _ = m.Apply(context.Background(), r.doc(r.now, order("iso-1", r.now, r.now.Add(time.Hour))))

	r.backend.applies = nil
	r.now = r.now.Add(5 * time.Minute)
	m2 := r.open()
	if err := m2.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.backend.applies) != 1 {
		t.Fatalf("a restart did not write the rules again (a reboot drops them): %d", len(r.backend.applies))
	}
	if id, _, ok := m2.Isolated(); !ok || id != "iso-1" {
		t.Fatal("isolation lost across a restart")
	}

	// A state file whose document no longer verifies takes the rules out.
	raw, _ := os.ReadFile(filepath.Join(r.dir, StateFile))
	var p map[string]json.RawMessage
	_ = json.Unmarshal(raw, &p)
	var signed protocol.SignedOpsSettings
	_ = json.Unmarshal(p["signed"], &signed)
	signed.Signature[0] ^= 0xff
	p["signed"], _ = json.Marshal(signed)
	raw, _ = json.Marshal(p)
	_ = os.WriteFile(filepath.Join(r.dir, StateFile), raw, 0o600)
	removes := r.backend.removes
	m3 := r.open()
	_ = m3.Reconcile(context.Background())
	if _, _, ok := m3.Isolated(); ok || r.backend.removes != removes+1 {
		t.Fatalf("an unverifiable document left the device isolated (removes %d)", r.backend.removes)
	}
}

func TestFailedApplyIsReportedAndNotRetried(t *testing.T) {
	r := newRig(t)
	r.backend.applyErr = errors.New("nft: permission denied")
	m := r.open()
	_, err := m.Apply(context.Background(), r.doc(r.now, order("iso-1", r.now, r.now.Add(time.Hour))))
	if err == nil {
		t.Fatal("no error")
	}
	if _, _, ok := m.Isolated(); ok {
		t.Fatal("claims isolated after a failed apply")
	}
	r.mu.Lock()
	rep := r.reports
	r.mu.Unlock()
	if len(rep) != 1 || rep[0].State != protocol.IsolationStateFailed || !strings.Contains(rep[0].Error, "permission denied") {
		t.Fatalf("reports %+v", rep)
	}
	r.now = r.now.Add(time.Minute)
	_ = m.Reconcile(context.Background())
	if len(r.states()) != 1 {
		t.Errorf("a failed order was retried: %v", r.states())
	}
}

func TestOfflineReleaseCode(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(8*time.Hour))))

	mint := func(id string, seq int64) string {
		return exceptioncode.Mint(r.codeKey, testDevice, protocol.IsolationReleasePolicy(id), seq,
			exceptioncode.ExpiryFor(r.now, 2*time.Hour))
	}
	// A code for another isolation of the same device does not release this one.
	if err := m.ReleaseWithCode(ctx, mint("iso-other", 1)); !errors.Is(err, exceptioncode.ErrInvalid) {
		t.Fatalf("other isolation's code: %v", err)
	}
	// An exception code (a policy id) is not a release code.
	exc := exceptioncode.Mint(r.codeKey, testDevice, "policy-1", 1, exceptioncode.ExpiryFor(r.now, time.Hour))
	if err := m.ReleaseWithCode(ctx, exc); !errors.Is(err, exceptioncode.ErrInvalid) {
		t.Fatalf("exception code: %v", err)
	}
	if err := m.ReleaseWithCode(ctx, "not a code"); !errors.Is(err, exceptioncode.ErrMalformed) {
		t.Fatalf("malformed: %v", err)
	}
	if err := m.ReleaseWithCode(ctx, strings.ToLower(mint("iso-1", 1))); err != nil {
		t.Fatalf("genuine code: %v", err)
	}
	if _, _, ok := m.Isolated(); ok {
		t.Fatal("still isolated")
	}
	if s := r.states(); strings.Join(s, ",") != "applied,released/offline_code" {
		t.Errorf("reports %v", s)
	}
	// The server has not heard yet and polls the same order: not re-applied.
	r.now = r.now.Add(time.Minute)
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(8*time.Hour))))
	if len(r.backend.applies) != 1 {
		t.Fatal("a stale document re-isolated a device released by code")
	}
	if err := m.ReleaseWithCode(ctx, mint("iso-1", 1)); !errors.Is(err, ErrNotIsolated) {
		t.Fatalf("second use: %v", err)
	}
}

func TestReleaseCodeThrottle(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(8*time.Hour))))
	for i := 0; i < MaxFailures; i++ {
		if err := m.ReleaseWithCode(ctx, "ABCD-EFGH-JKMN"); !errors.Is(err, exceptioncode.ErrInvalid) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	good := exceptioncode.Mint(r.codeKey, testDevice, protocol.IsolationReleasePolicy("iso-1"), 1,
		exceptioncode.ExpiryFor(r.now, time.Hour))
	if err := m.ReleaseWithCode(ctx, good); !errors.Is(err, ErrTooManyTries) {
		t.Fatalf("got %v, want ErrTooManyTries", err)
	}
	r.now = r.now.Add(FailureWindow)
	if err := m.ReleaseWithCode(ctx, good); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestReleaseRequestFile(t *testing.T) {
	r := newRig(t)
	m := r.open()
	ctx := context.Background()
	_, _ = m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(8*time.Hour))))

	// Nobody running: the command line hears nothing back and cleans up.
	if _, answered, err := RequestRelease(r.dir, "ABCD", 300*time.Millisecond); err != nil || answered {
		t.Fatalf("answered %v err %v", answered, err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, ReleaseRequestFile)); !os.IsNotExist(err) {
		t.Fatal("an unanswered request was left behind")
	}

	code := exceptioncode.Mint(r.codeKey, testDevice, protocol.IsolationReleasePolicy("iso-1"), 1,
		exceptioncode.ExpiryFor(r.now, time.Hour))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			m.serveReleaseRequest(ctx)
			if _, _, ok := m.Isolated(); !ok {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	res, answered, err := RequestRelease(r.dir, code, 3*time.Second)
	<-done
	if err != nil || !answered || !res.OK {
		t.Fatalf("res %+v answered %v err %v", res, answered, err)
	}
	st, err := ReadStatus(r.dir, r.pub, testDevice)
	if err != nil || st.Isolated || !st.Verified || st.OrgName != "Acme Health" {
		t.Fatalf("status %+v %v", st, err)
	}
}

func TestReportsQueueUntilTheyGoThrough(t *testing.T) {
	r := newRig(t)
	down := true
	m := Open(Options{
		Dir: r.dir, DeviceID: testDevice, Pinned: r.pub, ServerURL: "https://203.0.113.10", Backend: r.backend,
		Resolvers: func() []netip.Addr { return nil },
		Report: func(_ context.Context, rep protocol.IsolationReport) error {
			if down {
				return errors.New("offline")
			}
			r.reports = append(r.reports, rep)
			return nil
		},
		Now: func() time.Time { return r.now },
		Log: quiet,
	})
	_, _ = m.Apply(context.Background(), r.doc(r.now, order("iso-1", r.now, r.now.Add(time.Hour))))
	if len(r.reports) != 0 {
		t.Fatal("sent while down")
	}
	// Queued on disk, so a restart does not lose it.
	st, _ := ReadStatus(r.dir, r.pub, testDevice)
	if st.Pending != 1 {
		t.Fatalf("pending %d", st.Pending)
	}
	down = false
	m.Flush(context.Background())
	if len(r.reports) != 1 || r.reports[0].State != protocol.IsolationStateApplied {
		t.Fatalf("reports %+v", r.reports)
	}
	st, _ = ReadStatus(r.dir, r.pub, testDevice)
	if st.Pending != 0 {
		t.Fatalf("pending %d after flush", st.Pending)
	}
}
