package agentapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Signalling with a fake agent: a real mTLS agent listener, a device that
// enrolled through it, and the test playing the agent -- reading the signed
// grant off its command poll, reporting the person's answer, exchanging the
// descriptions, fetching TURN credentials -- while the remote service plays
// the technician's side.

const (
	fakeOfferSDP  = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\na=ice-pwd:OFFER-ICE-PASSWORD-123\r\n"
	fakeAnswerSDP = "v=0\r\no=- 3 4 IN IP4 127.0.0.1\r\na=ice-pwd:ANSWER-ICE-PASSWORD-456\r\n"
	turnSecret    = "coturn-static-auth-secret"
)

type remoteRig struct {
	*fixture
	svc     *remote.Service
	logs    *bytes.Buffer
	cert    tls.Certificate
	device  protocol.EnrollResponse
	tech    store.User
	owner   store.User
	deviceU uuid.UUID
}

func newRemoteRig(t *testing.T) *remoteRig {
	t.Helper()
	f := newFixture(t)
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := remote.New(f.env.DB, remote.Options{
		Sealer: f.sealer, Keys: f.bundles, Wake: f.commands.Pending().Notify, Log: log,
		ICE: remote.ICEConfig{TURNURLs: []string{"turn:turn.example:3478?transport=udp"}, TURNSecret: []byte(turnSecret)},
	})
	f.server.SetRemote(svc)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-R")
	ctx := context.Background()
	owner, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenant.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	tech, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenant.ID, Email: "asha.rao@alpha.example",
		DisplayName: "Asha Rao", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetSettings(ctx, f.tenant.ID, store.RemoteSettings{Enabled: true},
		remote.Actor{UserID: owner.ID, Email: owner.Email}); err != nil {
		t.Fatal(err)
	}
	r := &remoteRig{fixture: f, svc: svc, logs: logs, cert: cert, device: enrolled, tech: tech, owner: owner,
		deviceU: uuid.MustParse(enrolled.DeviceID)}
	r.capability(t, true)
	return r
}

// capability sets the workspace's remote connect switch under Security
// controls -- the one in every device's ops document -- straight in the
// store, as the owner.
func (r *remoteRig) capability(t *testing.T, on bool) {
	t.Helper()
	if _, err := r.env.DB.SetTenantCapability(context.Background(), r.tenant.ID, protocol.CapabilityRemoteConnect,
		on, nil, r.owner.ID); err != nil {
		t.Fatal(err)
	}
}

func (r *remoteRig) agentDo(t *testing.T, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, r.httpsrv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := r.client(r.cert).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func (r *remoteRig) report(t *testing.T, id string, rep protocol.RemoteStateReport) (int, string) {
	t.Helper()
	resp, body := r.agentDo(t, http.MethodPost, protocol.RemotePath(protocol.RemoteStatePath, id), rep)
	var ans protocol.RemoteStateAnswer
	_ = json.Unmarshal(body, &ans)
	return resp.StatusCode, ans.State
}

// grantFromCommandPoll reads the remote_session command as the agent does
// and opens the grant under the key the device pinned.
func (r *remoteRig) grantFromCommandPoll(t *testing.T) protocol.RemoteGrant {
	t.Helper()
	resp, body := r.agentDo(t, http.MethodGet, "/api/agent/v1/commands", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("commands = %d %s", resp.StatusCode, body)
	}
	var batch protocol.CommandBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		t.Fatal(err)
	}
	for _, c := range batch.Commands {
		if c.Kind != protocol.CommandKindRemoteSession {
			continue
		}
		var signed protocol.SignedRemoteGrant
		if err := json.Unmarshal(c.Payload, &signed); err != nil {
			t.Fatal(err)
		}
		g, err := signed.Open(ed25519.PublicKey(r.device.SigningPublicKey), r.device.DeviceID, time.Now())
		if err != nil {
			t.Fatalf("open grant: %v", err)
		}
		return g
	}
	t.Fatalf("no remote_session command in %s", body)
	return protocol.RemoteGrant{}
}

func (r *remoteRig) request(t *testing.T, caps ...string) (store.RemoteSession, string) {
	t.Helper()
	sess, token, err := r.svc.Request(context.Background(), r.tenant.ID, remote.RequestInput{
		DeviceID: r.deviceU, Reason: "Teams will not share the screen", Ticket: "INC-2041", Capabilities: caps,
	}, remote.Actor{UserID: r.tech.ID, Email: r.tech.Email})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if token == "" {
		t.Fatal("no grant token")
	}
	return sess, token
}

func TestRemoteSessionSignallingWithAFakeAgent(t *testing.T) {
	r := newRemoteRig(t)
	ctx := context.Background()
	sess, token := r.request(t, protocol.RemoteCapControl)
	id := sess.ID.String()

	g := r.grantFromCommandPoll(t)
	sum := sha256.Sum256([]byte(token))
	if g.SessionID != id || g.Technician.Name != "Asha Rao" || g.Technician.Organisation == "" ||
		g.Technician.Initials != "AR" || g.Ticket != "INC-2041" || !g.Has(protocol.RemoteCapControl) ||
		!bytes.Equal(g.TokenSHA256, sum[:]) {
		t.Fatalf("grant = %+v", g)
	}

	// Nothing is exchanged before the person says yes.
	if code, _ := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateActive}); code != http.StatusConflict {
		t.Errorf("active before consent = %d", code)
	}
	if resp, _ := r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteICEPath, id), nil); resp.StatusCode != http.StatusConflict {
		t.Errorf("ICE before consent = %d", resp.StatusCode)
	}
	if code, st := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStatePrompted, LocalUser: "priya"}); code != 200 || st != protocol.RemoteStatePrompted {
		t.Fatalf("prompted = %d %s", code, st)
	}
	if code, st := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateAccepted}); code != 200 || st != protocol.RemoteStateAccepted {
		t.Fatalf("accepted = %d %s", code, st)
	}

	// The technician's offer reaches the device's poll; the device's answer
	// reaches the technician's.
	if err := r.svc.PostSignal(ctx, mustGet(t, r, sess.ID), remote.SideTechnician, protocol.RemoteSignalOffer, fakeOfferSDP); err != nil {
		t.Fatal(err)
	}
	resp, body := r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteSignalPath, id)+"?after=0", nil)
	var batch protocol.RemoteSignalBatch
	_ = json.Unmarshal(body, &batch)
	if resp.StatusCode != 200 || len(batch.Signals) != 1 || batch.Signals[0].Body != fakeOfferSDP || batch.State != protocol.RemoteStateAccepted {
		t.Fatalf("device poll = %d %s", resp.StatusCode, body)
	}
	// A device may not send an offer, and the technician may not send an answer.
	if resp, _ := r.agentDo(t, http.MethodPost, protocol.RemotePath(protocol.RemoteSignalPath, id),
		protocol.RemoteSignal{Kind: protocol.RemoteSignalOffer, Body: "x"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("device offer = %d", resp.StatusCode)
	}
	if resp, _ := r.agentDo(t, http.MethodPost, protocol.RemotePath(protocol.RemoteSignalPath, id),
		protocol.RemoteSignal{Kind: protocol.RemoteSignalAnswer, Body: fakeAnswerSDP}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("device answer = %d", resp.StatusCode)
	}
	tb, err := r.svc.PollSignals(ctx, r.tenant.ID, sess.ID, remote.SideTechnician, 0, time.Second)
	if err != nil || len(tb.Signals) != 1 || tb.Signals[0].Body != fakeAnswerSDP {
		t.Fatalf("technician poll = %+v %v", tb, err)
	}
	// Read and acknowledged by the technician's next poll: the answer is gone
	// from the mailbox.
	if _, err := r.svc.PollSignals(ctx, r.tenant.ID, sess.ID, remote.SideTechnician, tb.Signals[0].Seq, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	var waiting int
	if err := r.env.AdminConn(t).QueryRow(ctx, `select count(*) from remote_session_signals where session_id = $1 and sender = 'device'`, sess.ID).Scan(&waiting); err != nil || waiting != 0 {
		t.Errorf("an acknowledged answer is still stored: %d %v", waiting, err)
	}

	// TURN credentials, minted for this side.
	resp, body = r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteICEPath, id), nil)
	var ice protocol.RemoteICEConfig
	_ = json.Unmarshal(body, &ice)
	if resp.StatusCode != 200 || len(ice.Servers) != 1 || !strings.HasSuffix(ice.Servers[0].Username, ":"+id+"-device") ||
		ice.Servers[0].Credential == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("ice = %d %s", resp.StatusCode, body)
	}
	turnCredential := ice.Servers[0].Credential

	// Connected; the person grants control and it is used.
	if code, _ := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateActive, Used: []string{"view"}}); code != 200 {
		t.Fatalf("active = %d", code)
	}
	if code, _ := r.report(t, id, protocol.RemoteStateReport{Granted: protocol.RemoteCapShell}); code != http.StatusBadRequest {
		t.Errorf("granting a capability the grant lacks = %d", code)
	}
	if code, _ := r.report(t, id, protocol.RemoteStateReport{Granted: protocol.RemoteCapControl}); code != 200 {
		t.Fatalf("grant control = %d", code)
	}
	if code, _ := r.report(t, id, protocol.RemoteStateReport{Used: []string{protocol.RemoteCapControl}}); code != 200 {
		t.Fatalf("used = %d", code)
	}

	// Another device of the tenant cannot touch this session.
	other, _ := r.enroll(t, r.newToken(t, 1), "MACHINE-OTHER")
	req, _ := http.NewRequest(http.MethodGet, r.httpsrv.URL+protocol.RemotePath(protocol.RemoteSignalPath, id), nil)
	if resp, err := r.client(other).Do(req); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("another device's poll = %v %v", resp.StatusCode, err)
	}

	// The technician ends it; the device's poll says so at once.
	time.Sleep(1100 * time.Millisecond)
	if _, err := r.svc.End(ctx, r.tenant.ID, sess.ID, remote.Actor{UserID: r.tech.ID, Email: r.tech.Email}); err != nil {
		t.Fatal(err)
	}
	_, body = r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteSignalPath, id), nil)
	_ = json.Unmarshal(body, &batch)
	if batch.State != protocol.RemoteStateEnded {
		t.Errorf("device poll after the end = %s", body)
	}

	final := mustGet(t, r, sess.ID)
	if final.Consent != "accepted" || final.LocalUser != "priya" || final.EndedBy != "technician" ||
		final.TokenHash != nil || final.StartedAt == nil || final.EndedAt == nil ||
		strings.Join(final.CapabilitiesUsed, ",") != "view,control" {
		t.Errorf("final = %+v", final)
	}
	if err := remote.CheckToken(final, token); err == nil {
		t.Error("the grant token still matches an ended session")
	}
	var left int
	if err := r.env.AdminConn(t).QueryRow(ctx, `select count(*) from remote_session_signals where session_id = $1`, sess.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("signals left behind: %d %v", left, err)
	}

	// The audit log: one closing record with who, why, how long and what was
	// used -- and no secret anywhere in the log or the audit trail.
	audit := r.auditText(t)
	if !strings.Contains(audit, `"remote.session.closed"`) {
		t.Fatalf("no closing audit row: %s", audit)
	}
	closed := r.auditDetail(t, "remote.session.closed")
	for _, want := range []string{"asha.rao@alpha.example", r.device.DeviceID, "Teams will not share", "INC-2041",
		`"consent":"accepted"`, `"capabilities_used":["view","control"]`, "duration_seconds", "started_at", "ended_at", "priya"} {
		if !strings.Contains(closed, want) {
			t.Errorf("closing audit lacks %s: %s", want, closed)
		}
	}
	for _, secret := range []string{token, "OFFER-ICE-PASSWORD", "ANSWER-ICE-PASSWORD", turnCredential, turnSecret} {
		if strings.Contains(audit, secret) {
			t.Errorf("the audit log carries a secret (%.12s...)", secret)
		}
		if strings.Contains(r.logs.String(), secret) {
			t.Errorf("the log carries a secret (%.12s...)", secret)
		}
	}
}

// No answer within the minute is a refusal, recorded as one.
func TestRemoteConsentTimeoutIsADenial(t *testing.T) {
	r := newRemoteRig(t)
	ctx := context.Background()
	clock := time.Now()
	r.svc.SetClock(func() time.Time { return clock })
	sess, _ := r.request(t)
	id := sess.ID.String()
	r.grantFromCommandPoll(t)
	if code, _ := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStatePrompted}); code != 200 {
		t.Fatalf("prompted = %d", code)
	}
	clock = clock.Add(protocol.RemoteConsentTimeout + remote.ConsentGrace + time.Second)

	got, err := r.svc.Get(ctx, r.tenant.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != protocol.RemoteStateTimedOut || got.Consent != "timed_out" || got.TokenHash != nil {
		t.Fatalf("after the minute = %+v", got)
	}
	// A yes that arrives after is refused.
	if code, st := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateAccepted}); code != http.StatusConflict || st != protocol.RemoteStateTimedOut {
		t.Errorf("late accept = %d %s", code, st)
	}
	if d := r.auditDetail(t, "remote.session.closed"); !strings.Contains(d, `"consent":"timed_out"`) || !strings.Contains(d, `"end_reason":"no_answer"`) {
		t.Errorf("closing audit = %s", d)
	}

	// A device that never even puts the question is timed out too, by the
	// sweep.
	sess2, _ := r.request(t)
	clock = clock.Add(remote.DeliveryWindow + time.Second)
	if n, err := r.svc.Sweep(ctx); err != nil || n < 1 {
		t.Fatalf("sweep = %d %v", n, err)
	}
	got, _ = r.svc.Get(ctx, r.tenant.ID, sess2.ID)
	if got.State != protocol.RemoteStateTimedOut || got.EndReason != "device_unreachable" {
		t.Errorf("unreachable device = %+v", got)
	}
}

func TestRemoteRefusedWhileSwitchedOffAndEndedWhenSwitchedOff(t *testing.T) {
	r := newRemoteRig(t)
	ctx := context.Background()
	sess, _ := r.request(t)
	if _, err := r.svc.SetSettings(ctx, r.tenant.ID, store.RemoteSettings{Enabled: false},
		remote.Actor{UserID: r.owner.ID, Email: r.owner.Email}); err != nil {
		t.Fatal(err)
	}
	got, _ := r.svc.Get(ctx, r.tenant.ID, sess.ID)
	if got.State != protocol.RemoteStateEnded || got.EndReason != "remote_connect_disabled" || got.Consent != "cancelled" {
		t.Errorf("after switching off = %+v", got)
	}
	if _, _, err := r.svc.Request(ctx, r.tenant.ID, remote.RequestInput{DeviceID: r.deviceU, Ticket: "INC-1"},
		remote.Actor{UserID: r.tech.ID, Email: r.tech.Email}); err != remote.ErrDisabled {
		t.Errorf("request while off = %v", err)
	}
}

func mustGet(t *testing.T, r *remoteRig, id uuid.UUID) store.RemoteSession {
	t.Helper()
	s, err := r.svc.Get(context.Background(), r.tenant.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *remoteRig) auditText(t *testing.T) string {
	t.Helper()
	rows, err := r.env.AdminConn(t).Query(context.Background(),
		`select action, detail::text from audit_log where tenant_id = $1 order by seq`, r.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var a, d string
		if err := rows.Scan(&a, &d); err != nil {
			t.Fatal(err)
		}
		b.WriteString(`"` + a + `" ` + d + "\n")
	}
	return b.String()
}

func (r *remoteRig) auditDetail(t *testing.T, action string) string {
	t.Helper()
	var d string
	if err := r.env.AdminConn(t).QueryRow(context.Background(),
		`select detail::text from audit_log where tenant_id = $1 and action = $2 order by seq desc limit 1`,
		r.tenant.ID, action).Scan(&d); err != nil {
		t.Fatalf("audit %s: %v", action, err)
	}
	return d
}

// The server hands a device nothing for a session while the workspace's
// remote connect capability is off: not the grant on its command poll, not a
// state change, not a signal, not a TURN credential. Each such session is
// ended (remote_connect_disabled), and a new one cannot be requested.
func TestRemoteConnectOffHandsNothingToTheDevice(t *testing.T) {
	r := newRemoteRig(t)
	ctx := context.Background()

	// A session dispatched while on, switched off before the device polls:
	// the grant is withheld and the session ended.
	queued, _ := r.request(t)
	r.capability(t, false)
	resp, body := r.agentDo(t, http.MethodGet, "/api/agent/v1/commands", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("commands = %d %s", resp.StatusCode, body)
	}
	var batch protocol.CommandBatch
	_ = json.Unmarshal(body, &batch)
	for _, c := range batch.Commands {
		if c.Kind == protocol.CommandKindRemoteSession {
			t.Fatalf("a remote session grant was handed over while remote connect was off: %s", body)
		}
	}
	if got := mustGet(t, r, queued.ID); got.State != protocol.RemoteStateEnded || got.EndReason != "remote_connect_disabled" {
		t.Errorf("withheld session = %s %s", got.State, got.EndReason)
	}
	var cmdErr string
	if err := r.env.AdminConn(t).QueryRow(ctx, `select coalesce(error, '') from device_commands where id = $1`,
		*queued.CommandID).Scan(&cmdErr); err != nil || !strings.Contains(cmdErr, "switched off") {
		t.Errorf("withheld command = %q %v", cmdErr, err)
	}

	// No new session while off.
	if _, _, err := r.svc.Request(ctx, r.tenant.ID, remote.RequestInput{
		DeviceID: r.deviceU, Reason: "Teams will not share the screen",
	}, remote.Actor{UserID: r.tech.ID, Email: r.tech.Email}); !errors.Is(err, remote.ErrDisabled) {
		t.Fatalf("request while off = %v", err)
	}

	// A session under way when it is switched off (in the store, so nothing
	// but the device paths can notice): every device path refuses.
	r.capability(t, true)
	sess, _ := r.request(t)
	id := sess.ID.String()
	r.grantFromCommandPoll(t)
	if code, _ := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStatePrompted}); code != 200 {
		t.Fatalf("prompted = %d", code)
	}
	if code, _ := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateAccepted}); code != 200 {
		t.Fatalf("accepted = %d", code)
	}
	if err := r.svc.PostSignal(ctx, mustGet(t, r, sess.ID), remote.SideTechnician, protocol.RemoteSignalOffer, fakeOfferSDP); err != nil {
		t.Fatal(err)
	}
	r.capability(t, false)

	resp, body = r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteSignalPath, id)+"?after=0", nil)
	if resp.StatusCode != http.StatusConflict || strings.Contains(string(body), "OFFER-ICE-PASSWORD") {
		t.Errorf("signal poll while off = %d %s", resp.StatusCode, body)
	}
	if resp, body := r.agentDo(t, http.MethodGet, protocol.RemotePath(protocol.RemoteICEPath, id), nil); resp.StatusCode != http.StatusConflict ||
		strings.Contains(string(body), "turn:") {
		t.Errorf("ICE while off = %d %s", resp.StatusCode, body)
	}
	if resp, _ := r.agentDo(t, http.MethodPost, protocol.RemotePath(protocol.RemoteSignalPath, id),
		protocol.RemoteSignal{Kind: protocol.RemoteSignalAnswer, Body: fakeAnswerSDP}); resp.StatusCode != http.StatusConflict {
		t.Errorf("answer while off = %d", resp.StatusCode)
	}
	if code, st := r.report(t, id, protocol.RemoteStateReport{State: protocol.RemoteStateActive}); code != http.StatusConflict || st != protocol.RemoteStateEnded {
		t.Errorf("active while off = %d %s", code, st)
	}
	if got := mustGet(t, r, sess.ID); got.State != protocol.RemoteStateEnded || got.EndReason != "remote_connect_disabled" ||
		got.TokenHash != nil {
		t.Errorf("session after the switch = %s %s", got.State, got.EndReason)
	}
	var left int
	if err := r.env.AdminConn(t).QueryRow(ctx, `select count(*) from remote_session_signals where session_id = $1`, sess.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("signals left behind: %d %v", left, err)
	}
}
