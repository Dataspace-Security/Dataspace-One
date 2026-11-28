package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	agentremote "github.com/dataspace-security/dssone/internal/agent/remote"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// remoteAPI records what the agent reports about a session.
type remoteAPI struct {
	mu      sync.Mutex
	reports []protocol.RemoteStateReport
}

func (f *remoteAPI) RemoteState(_ context.Context, _ string, rep protocol.RemoteStateReport) (protocol.RemoteStateAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, rep)
	return protocol.RemoteStateAnswer{State: rep.State}, nil
}
func (f *remoteAPI) RemoteSignals(context.Context, string, int64) (protocol.RemoteSignalBatch, error) {
	return protocol.RemoteSignalBatch{State: protocol.RemoteStateEnded}, nil
}
func (f *remoteAPI) PostRemoteSignal(context.Context, string, protocol.RemoteSignal) error {
	return nil
}
func (f *remoteAPI) RemoteICE(context.Context, string) (protocol.RemoteICEConfig, error) {
	return protocol.RemoteICEConfig{}, nil
}

func (f *remoteAPI) reasons() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.reports {
		out = append(out, r.Reason)
	}
	return out
}

func (f *remoteAPI) waitReason(t *testing.T, reason string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range f.reasons() {
			if r == reason {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("never reported %q; reported %v", reason, f.reasons())
}

func signGrant(t *testing.T, priv ed25519.PrivateKey, id string) json.RawMessage {
	t.Helper()
	now := time.Now()
	sum := sha256.Sum256([]byte("tok"))
	signed, err := protocol.SignRemoteGrant(protocol.RemoteGrant{
		SessionID: id, TenantID: "t", DeviceID: opsDevice, Reason: "Excel crashes on open",
		Capabilities: []string{protocol.RemoteCapView}, TokenSHA256: sum[:],
		IssuedAt: now, PromptBy: now.Add(30 * time.Second), ExpiresAt: now.Add(time.Hour),
	}, func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	return raw
}

// The agent refuses a remote session while remote connect is off in the
// signed ops document it holds -- with no document at all, and with one that
// says off -- whatever the grant says, and takes one once the document says
// on.
func TestRemoteSessionRefusedWhileSwitchedOff(t *testing.T) {
	a, priv, _ := opsAgent(t)
	api := &remoteAPI{}
	a.remote = agentremote.New(agentremote.Options{
		DeviceID: opsDevice, Pinned: a.id.BundleSigningKey,
		API: func() agentremote.API { return api }, Log: a.log,
		RemoteConnectOn: a.remoteConnectOn,
	})
	ctx := context.Background()

	if res := a.answerRemoteSession(ctx, signGrant(t, priv, "s-1")); !strings.Contains(res.Error, "switched off") {
		t.Fatalf("no document held: %+v", res)
	}
	api.waitReason(t, "remote_connect_disabled")

	_ = a.answerIsolation(ctx, signOps(t, priv, protocol.OpsSettings{IssuedAt: time.Now(),
		Capabilities: protocol.OpsCapabilities{FileRetrieval: true}}))
	if res := a.answerRemoteSession(ctx, signGrant(t, priv, "s-2")); !strings.Contains(res.Error, "switched off") {
		t.Fatalf("switched off in the document: %+v", res)
	}

	// A forged document saying on changes nothing.
	_, other, _ := ed25519.GenerateKey(nil)
	_ = a.answerIsolation(ctx, signOps(t, other, protocol.OpsSettings{IssuedAt: time.Now().Add(time.Second),
		Capabilities: protocol.OpsCapabilities{RemoteConnect: true}}))
	if res := a.answerRemoteSession(ctx, signGrant(t, priv, "s-3")); !strings.Contains(res.Error, "switched off") {
		t.Fatalf("a forged document switched it on: %+v", res)
	}

	_ = a.answerIsolation(ctx, signOps(t, priv, protocol.OpsSettings{IssuedAt: time.Now().Add(2 * time.Second),
		Capabilities: protocol.OpsCapabilities{RemoteConnect: true}}))
	if res := a.answerRemoteSession(ctx, signGrant(t, priv, "s-4")); res.Error != "" {
		t.Fatalf("switched on, still refused: %+v", res)
	}
	// No helper here, so the session ends for want of a desktop -- after
	// the switch let it through.
	api.waitReason(t, "no_desktop_session")
}
