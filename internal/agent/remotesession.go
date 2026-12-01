package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	agentremote "github.com/dataspace-security/dssone/internal/agent/remote"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/remoteipc"
)

// Remote connect on this device (internal/agent/remote). The agent verifies
// the grant and relays; the helper in the person's desktop session asks
// them, shows the banner and runs the peer.

func newRemoteManager(a *Agent) *agentremote.Manager {
	return agentremote.New(agentremote.Options{
		DeviceID: a.id.DeviceID,
		Pinned:   ed25519.PublicKey(a.id.BundleSigningKey),
		API:      func() agentremote.API { return a.api() },
		Log:      a.log,
		// A helper whose process the OS does not place in the active
		// desktop session is refused: the channel hands the session grant
		// and WebRTC description to whoever reaches it, and another local
		// account's helper must not be the one asked.
		Sessions: agentremote.DefaultSessions(),
		// The tenant's switch, as the signed ops document says it.
		RemoteConnectOn: a.remoteConnectOn,
	})
}

// remoteConnectOn reports whether remote connect is on in the signed ops
// document. A document that says off (or no document at all) is looked at
// once more, fetched and verified as any polled document is, since it may
// predate the owner switching the capability on; anything but a verified
// "on" is off.
func (a *Agent) remoteConnectOn(ctx context.Context) bool {
	if a.cfg.RemoteSessionsDisabled {
		return false
	}
	if a.ops == nil {
		return false
	}
	if a.ops.Settings().Capabilities.RemoteConnect {
		return true
	}
	if a.api() == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_ = a.refreshOps(ctx)
	return a.ops.Settings().Capabilities.RemoteConnect
}

// scriptExecutionOn reports whether script execution is on in the signed ops
// document. It is the device-side authority for scripts (S-01): the server
// already refuses to issue a script command when the capability is off, but
// the agent must be fail-safe on its own, exactly as remote sessions are
// (remoteConnectOn). A document that says off -- or no document at all -- is
// looked at once more, fetched and verified, since it may predate the owner
// switching the capability on; anything but a verified "on" is off.
func (a *Agent) scriptExecutionOn(ctx context.Context) bool {
	if a.cfg.ScriptsDisabled {
		return false
	}
	if a.ops == nil {
		return false
	}
	if a.ops.Settings().Capabilities.ScriptExecution {
		return true
	}
	if a.api() == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_ = a.refreshOps(ctx)
	return a.ops.Settings().Capabilities.ScriptExecution
}

// remoteLoop serves the helper channel until ctx ends. A failure to open it
// costs remote connect on this device and nothing else.
func (a *Agent) remoteLoop(ctx context.Context) {
	ln, err := browser.ListenNamed(a.cfg.DataDir, remoteipc.SocketName)
	if err != nil {
		a.log.Warn("could not open the remote connect helper channel; remote sessions will be refused", "err", err)
		return
	}
	defer ln.Close()
	a.log.Info("remote connect helper channel open", "endpoint", ln.Addr().String())
	if err := a.remote.Serve(ctx, ln); err != nil && ctx.Err() == nil {
		a.log.Warn("remote connect helper channel stopped", "err", err)
	}
}

// ServeRemote serves the helper channel over ln. For tests, like
// ServeBrowser.
func (a *Agent) ServeRemote(ctx context.Context, ln net.Listener) error {
	return a.remote.Serve(ctx, ln)
}

// answerRemoteSession starts a session from its signed grant. The command is
// answered once the grant verifies; the session reports on its own.
func (a *Agent) answerRemoteSession(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	if err := a.remote.Offer(ctx, payload); err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	return protocol.CommandResult{Result: json.RawMessage(`{"offered":true}`)}
}
