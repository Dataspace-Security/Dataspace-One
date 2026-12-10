package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestRetrieveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payroll.xlsx")
	content := []byte("salaries, quarter three")
	_ = os.WriteFile(path, content, 0o600)
	want := sha256.Sum256(content)

	var got []byte
	var gotSum string
	upload := func(_ context.Context, body io.Reader, size int64, sum string) error {
		got, _ = io.ReadAll(body)
		gotSum = sum
		if int64(len(got)) != size {
			t.Errorf("size %d but %d bytes", size, len(got))
		}
		return nil
	}
	allow := []string{path}
	res, err := retrieveFile(context.Background(), protocol.RetrieveFilePayload{RetrievalID: "r1", Path: path, MaxBytes: 1 << 20}, allow, upload)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) || gotSum != hex.EncodeToString(want[:]) || res.SHA256 != gotSum || res.Size != int64(len(content)) {
		t.Fatalf("res %+v sum %s", res, gotSum)
	}

	refused := func(p protocol.RetrieveFilePayload, grant []string, why string) {
		t.Helper()
		called := false
		_, err := retrieveFile(context.Background(), p, grant, func(context.Context, io.Reader, int64, string) error {
			called = true
			return nil
		})
		if err == nil || called || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: err %v, uploaded %v", p.Path, err, called)
		}
	}
	// A path the grant does not name is refused before it is read.
	refused(protocol.RetrieveFilePayload{RetrievalID: "r", Path: path}, nil, "not in this retrieval's grant")
	// Bigger than the cap: refused, never truncated.
	refused(protocol.RetrieveFilePayload{RetrievalID: "r", Path: path, MaxBytes: 5}, allow, "over the 5-byte limit")
	gone := filepath.Join(dir, "gone")
	refused(protocol.RetrieveFilePayload{RetrievalID: "r", Path: gone}, []string{gone}, "no longer on this device")
	refused(protocol.RetrieveFilePayload{RetrievalID: "r", Path: dir}, []string{dir}, "not a regular file")
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/etc/shadow", link); err == nil {
		refused(protocol.RetrieveFilePayload{RetrievalID: "r", Path: link}, []string{link}, "symbolic link")
	}
	refused(protocol.RetrieveFilePayload{Path: path}, allow, "required")

	_, err = retrieveFile(context.Background(), protocol.RetrieveFilePayload{RetrievalID: "r", Path: path}, allow,
		func(context.Context, io.Reader, int64, string) error { return errors.New("server said 410") })
	if err == nil || !strings.Contains(err.Error(), "410") {
		t.Errorf("upload failure not reported: %v", err)
	}
}

type nopBackend struct{ applied, removed int }

func (b *nopBackend) Name() string                                { return "fake" }
func (b *nopBackend) Apply(context.Context, isolation.Plan) error { b.applied++; return nil }
func (b *nopBackend) Remove(context.Context) error                { b.removed++; return nil }
func (b *nopBackend) Scope() string                               { return "agent" }

const opsDevice = "0b6c1d2e-3f40-4a5b-8c7d-9e0f1a2b3c4d"

func opsAgent(t *testing.T) (*Agent, ed25519.PrivateKey, *nopBackend) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := &nopBackend{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := &Agent{log: log}
	// The identity the agent pins at enrolment: the public key every signed
	// document (including a retrieval grant) must verify under, and the
	// data directory the retrieval deny-list refuses to reach.
	a.id = config.Identity{DeviceID: opsDevice, BundleSigningKey: pub}
	a.cfg = config.Config{DataDir: t.TempDir(), ServerURL: "https://203.0.113.10"}
	a.ops = isolation.Open(isolation.Options{
		DeviceID: opsDevice, Pinned: pub, ServerURL: "https://203.0.113.10", Backend: b,
		Resolvers: func() []netip.Addr { return nil }, Log: log,
	})
	return a, priv, b
}

func signOps(t *testing.T, priv ed25519.PrivateKey, o protocol.OpsSettings) json.RawMessage {
	o.DeviceID = opsDevice
	s, err := protocol.SignOpsSettings(o, func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	return raw
}

func TestIsolateAndReleaseCommands(t *testing.T) {
	a, priv, b := opsAgent(t)
	ctx := context.Background()
	now := time.Now().UTC()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	devKey := exceptioncode.DeviceKey(key, opsDevice)
	caps := protocol.OpsCapabilities{DeviceIsolation: true}
	iso := &protocol.IsolationOrder{ID: "iso-9", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}

	res := a.answerIsolation(ctx, signOps(t, priv, protocol.OpsSettings{IssuedAt: now, Capabilities: caps, Isolation: iso, CodeKey: devKey}))
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var got protocol.IsolationCommandResult
	_ = json.Unmarshal(res.Result, &got)
	if !got.Isolated || got.IsolationID != "iso-9" || b.applied != 1 {
		t.Fatalf("isolate: %+v applied %d", got, b.applied)
	}

	// A command whose document is forged changes nothing.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if res := a.answerIsolation(ctx, signOps(t, other, protocol.OpsSettings{IssuedAt: now.Add(time.Minute), Capabilities: caps})); res.Error == "" {
		t.Fatal("a document signed by another key was obeyed")
	}
	if res := a.answerIsolation(ctx, json.RawMessage(`"nope"`)); res.Error == "" {
		t.Fatal("malformed payload accepted")
	}
	if _, _, ok := a.ops.Isolated(); !ok {
		t.Fatal("released by a bad command")
	}

	// The browser code box takes the helpdesk's release code while isolated.
	desk := exceptionDesk{a}
	code := exceptioncode.Mint(devKey, opsDevice, protocol.IsolationReleasePolicy("iso-9"), 1,
		exceptioncode.ExpiryFor(now, time.Hour))
	msg, ok := desk.RedeemCode(code)
	if !ok || !strings.Contains(msg, "restored") || b.removed != 1 {
		t.Fatalf("release code: %q %v removed %d", msg, ok, b.removed)
	}
}

func TestRetrieveRefusedWhileSwitchedOff(t *testing.T) {
	a, priv, _ := opsAgent(t)
	payload, _ := json.Marshal(protocol.RetrieveFilePayload{RetrievalID: "r", Path: "/etc/hostname"})
	if res := a.answerRetrieveFile(context.Background(), payload); !strings.Contains(res.Error, "switched off") {
		t.Fatalf("no document held: %+v", res)
	}
	_ = a.answerIsolation(context.Background(), signOps(t, priv, protocol.OpsSettings{IssuedAt: time.Now()}))
	if res := a.answerRetrieveFile(context.Background(), payload); !strings.Contains(res.Error, "switched off") {
		t.Fatalf("switch off in the document: %+v", res)
	}
}

// The retrieval gate: a grant the agent pinned the key for verifies, and
// everything else -- no grant, a signature from another key, a grant for
// another device or another retrieval -- is refused before anything is read.
// This is the round-trip of the server's attach: the server signs under the
// tenant's active bundle signing key, the agent verifies under the one it
// pinned at enrolment.
// Notified is true only when the OS took the notice for the console session;
// every other outcome reports false with its reason. Each case stands in for
// the notifier through the showNotice seam.
func TestNoticeOutcomeAndReason(t *testing.T) {
	defer func(prev func(context.Context, string, string) patchengine.NoticeReason) { showNotice = prev }(showNotice)
	cases := []struct {
		reason patchengine.NoticeReason
		want   bool
	}{
		{patchengine.NoticeShown, true},
		{patchengine.NoticeNoSession, false},
		{patchengine.NoticeLocked, false},
		{patchengine.NoticeFailed, false},
		{patchengine.NoticeTimedOut, false},
		{patchengine.NoticeNoNotifier, false},
	}
	for _, c := range cases {
		t.Run(string(c.reason), func(t *testing.T) {
			showNotice = func(context.Context, string, string) patchengine.NoticeReason { return c.reason }
			a, _, _ := opsAgent(t)
			var res protocol.RetrieveFileResult
			recordNotice(&res, a.notifyUser("t", "m"))
			if res.Notified != c.want || res.NotifyReason != string(c.reason) {
				t.Errorf("Notified %v reason %q, want %v %q", res.Notified, res.NotifyReason, c.want, c.reason)
			}
		})
	}
}

// Off Windows a notice goes through the person's desktop session (macOS
// osascript, Linux notify-send; patch/prompt_session.go). Where there is no
// session or no notifier program the notifier says so rather than claiming
// it was shown. Tested on a SessionPrompter with no real desktop behind it:
// the outcome of the real one depends on the machine the test runs on (a
// developer's Linux desktop has a session and notify-send).
func TestNoNotifierOffWindows(t *testing.T) {
	ran := false
	run := func(context.Context, patchengine.SessionUser, ...string) (string, int, error) {
		ran = true
		return "", 0, nil
	}
	none := patchengine.SessionPrompter{GOOS: "linux", Run: run,
		Sessions: func() []patchengine.SessionUser { return []patchengine.SessionUser{{User: "asha", UID: 1000}} },
		Has:      func(string) bool { return false }}
	if r := none.Notice(context.Background(), "t", "m"); r != patchengine.NoticeNoNotifier || ran {
		t.Errorf("no notifier program: reason = %q (ran %v), want no_notifier", r, ran)
	}
	if r := (patchengine.SessionPrompter{GOOS: "linux"}).Notice(context.Background(), "t", "m"); r != patchengine.NoticeNoNotifier {
		t.Errorf("no session source: reason = %q, want no_notifier", r)
	}
	empty := none
	empty.Sessions = func() []patchengine.SessionUser { return nil }
	if r := empty.Notice(context.Background(), "t", "m"); r != patchengine.NoticeNoSession {
		t.Errorf("nobody signed in: reason = %q, want no_session", r)
	}
}

// A notifier that never answers is cut off, reported as a timeout.
func TestNoticeTimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if r := patchengine.ShowNoticeWith(ctx, func(string, string) patchengine.NoticeReason {
		time.Sleep(time.Second)
		return patchengine.NoticeShown
	}); r != patchengine.NoticeTimedOut {
		t.Errorf("reason = %q, want timeout", r)
	}
}

func TestRetrieveFileGrantVerifies(t *testing.T) {
	a, priv, _ := opsAgent(t)
	// The evidence file is incident material on the device, not agent state:
	// it must sit outside the data directory the deny-list protects.
	evidence := t.TempDir()
	path := filepath.Join(evidence, "customers.csv")
	_ = os.WriteFile(path, []byte("name,pan\n"), 0o600)
	devID := a.id.DeviceID

	granted := func(retrieval string, key ed25519.PrivateKey) *protocol.SignedRetrievalGrant {
		g, err := protocol.SignRetrievalGrant(protocol.RetrievalGrant{
			Retrieval: retrieval, DeviceID: devID,
			Allowed: []string{path}, IssuedAt: time.Now(),
		}, func(b []byte) []byte { return ed25519.Sign(key, b) })
		if err != nil {
			t.Fatal(err)
		}
		return &g
	}

	// No grant at all: refused, nothing read.
	if allow, why, err := a.authorizeRetrieval(protocol.RetrieveFilePayload{
		RetrievalID: "r1", Path: path,
	}); err == nil || allow != nil {
		t.Fatalf("a command without a grant was allowed: %v %v", allow, err)
	} else if !strings.Contains(why, "no sealed grant") {
		t.Errorf("refusal = %q", why)
	}

	// A grant signed by another key: refused under the pinned key.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	if allow, why, err := a.authorizeRetrieval(protocol.RetrieveFilePayload{
		RetrievalID: "r1", Path: path, Grant: granted("r1", otherKey),
	}); err == nil || allow != nil {
		t.Fatalf("a forged grant was allowed: %v %v", allow, err)
	} else if !strings.Contains(why, "does not verify") {
		t.Errorf("refusal = %q", why)
	}

	// A grant for another device, or another retrieval: refused.
	if _, _, err := a.authorizeRetrieval(protocol.RetrieveFilePayload{
		RetrievalID: "r2", Path: path, Grant: granted("r1", priv),
	}); err == nil {
		t.Error("a grant for retrieval r1 was honoured on r2")
	}
	otherDev := "99999999-0000-0000-0000-000000000000"
	if _, _, err := a.authorizeRetrieval(protocol.RetrieveFilePayload{
		RetrievalID: "r1", Path: path, Grant: func() *protocol.SignedRetrievalGrant {
			g, err := protocol.SignRetrievalGrant(protocol.RetrievalGrant{
				Retrieval: "r1", DeviceID: otherDev,
				Allowed: []string{path}, IssuedAt: time.Now(),
			}, func(b []byte) []byte { return ed25519.Sign(priv, b) })
			if err != nil {
				t.Fatal(err)
			}
			return &g
		}(),
	}); err == nil {
		t.Error("a grant naming another device was honoured")
	}

	// The real thing: the right key, the right device, the right retrieval.
	allow, why, err := a.authorizeRetrieval(protocol.RetrieveFilePayload{
		RetrievalID: "r1", Path: path, Grant: granted("r1", priv),
	})
	if err != nil || why != "" {
		t.Fatalf("a valid grant was refused: %v %q", err, why)
	}
	if len(allow) != 1 || allow[0] != path {
		t.Errorf("allow-set = %v", allow)
	}
}

// The agent's own key material is never retrievable, even named by a valid
// grant: the device key, the offline-code key and the spool key.
func TestRetrievalRefusesKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"identity.json", "exceptions.json", "spool.key", "config.json"} {
		p := filepath.Join(dir, key)
		_ = os.WriteFile(p, []byte("secret"), 0o600)
		if why := isRetrievalDenied(dir, []string{p}); why == "" {
			t.Errorf("%s was not refused: it is the agent's own key material", key)
		}
	}
	// A grant pointing anywhere under the data directory is refused whole.
	if why := isRetrievalDenied(dir, []string{dir}); why == "" {
		t.Error("the data directory itself was not refused")
	}
	// A path outside the tree is not key material.
	if why := isRetrievalDenied(dir, []string{"/var/tmp/incident-evidence.xlsx"}); why != "" {
		t.Errorf("an ordinary evidence path was refused: %q", why)
	}
}
