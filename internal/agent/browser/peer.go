package browser

import (
	"context"
	"net"
	"strconv"
	"sync"
)

// Peer is the local account on the other end of one browser-channel
// connection, as the kernel reported it when the connection was accepted.
//
// # Why the agent asks the kernel rather than the extension
//
// A system agent serves every signed-in user on the machine through one
// socket. Each user's browser starts its own copy of dssone-browser-host, and
// every one of them connects to the same path. The only trustworthy answer to
// "whose upload is this" is the uid the kernel attaches to the connection
// (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS): the extension could claim
// anything, and the agent's own account is root, which is nobody.
//
// So an observation made on an identified connection is attributed to that
// uid's account, overriding the agent's default -- which for a system service
// is the service account, and was what every browser event carried until this
// existed. Nothing in a request can change it.
type Peer struct {
	UID uint32
	// PID is the connecting process, 0 where the platform did not say.
	PID int32
	// SID is the connecting process's token user on Windows, where UID is
	// always 0 (DLP-8). Empty elsewhere.
	SID string
	// User is the account name UID resolves to, or "uid:<n>" when the system
	// has no name for it (a directory service that is unreachable, say). Never
	// empty for an identified peer: an empty user would fall back to the
	// agent's default and attribute the event to the service account again.
	User string
}

// peerConn is a connection whose far end the listener identified.
//
// The account name is resolved on first use rather than in Accept, so that a
// slow directory lookup for one user's first connection holds up that
// connection's goroutine and not the accept loop every other user is waiting
// on.
type peerConn struct {
	net.Conn
	once sync.Once
	peer Peer
}

func (c *peerConn) Peer() Peer {
	c.once.Do(func() {
		if c.peer.User == "" {
			c.peer.User = peerUser(c.peer)
		}
	})
	return c.peer
}

// PeerOf reports who is on the other end of conn, if the listener that
// accepted it established that. Connections from anything other than the
// platform listener -- a test's TCP socket, say -- report
// false, and are handled exactly as they were before peers were identified.
func PeerOf(conn net.Conn) (Peer, bool) {
	if pc, ok := conn.(interface{ Peer() Peer }); ok {
		return pc.Peer(), true
	}
	return Peer{}, false
}

type peerCtxKey struct{}

func withPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerCtxKey{}, p)
}

func peerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerCtxKey{}).(Peer)
	return p, ok
}

// promptKey identifies a held justification prompt.
//
// The request id alone is not enough. Every user's extension numbers its
// requests from 1, so on a machine two people are signed in to, an id names
// a different prompt in each of their browsers: keyed by id alone, one
// user's answer would resolve -- or a new prompt would overwrite -- the
// other's. The owner is the peer's uid where the connection was identified.
type promptKey struct {
	owner string
	id    uint64
}

func promptKeyFor(ctx context.Context, id uint64) promptKey {
	if p, ok := peerFrom(ctx); ok {
		// On Windows every peer's UID is 0; the SID is what tells two
		// people's browsers apart.
		if p.SID != "" {
			return promptKey{owner: p.SID, id: id}
		}
		return promptKey{owner: strconv.FormatUint(uint64(p.UID), 10), id: id}
	}
	return promptKey{id: id}
}
