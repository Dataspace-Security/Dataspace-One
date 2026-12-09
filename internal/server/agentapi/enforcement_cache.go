package agentapi

import (
	"context"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// enforcementTTL is how long a replica reuses a tenant's kill-switch reading
// for the command long-poll. Every held poll answers at least every thirty
// seconds, so at 100,000 devices the uncached read would be thousands of
// queries a second; cached, it is one per tenant per TTL per replica, and the
// switch still reaches the fleet within about thirty-five seconds.
const enforcementTTL = 5 * time.Second

type enforcementEntry struct {
	sw protocol.EnforcementSwitch
}

// enforcementCache is per replica; a reading carries AsOf so an agent keeps
// the newest one it has seen from any replica or path.
type enforcementCache struct {
	mu      sync.Mutex
	entries map[uuid.UUID]enforcementEntry
}

// enforcementSwitch is the tenant's kill switch for a command poll answer;
// nil when it cannot be read, which leaves the agent as it is -- the same
// "do not flap on a database blip" rule the heartbeat follows.
func (s *Server) enforcementSwitch(ctx context.Context, tenantID uuid.UUID) *protocol.EnforcementSwitch {
	c := &s.enforcement
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.entries[tenantID]; ok && now.Sub(e.sw.AsOf) < enforcementTTL {
		c.mu.Unlock()
		sw := e.sw
		return &sw
	}
	c.mu.Unlock()

	state, err := s.db.Enforcement(ctx, tenantID)
	if err != nil {
		return nil
	}
	sw := protocol.EnforcementSwitch{Disabled: state.Disabled, Reason: state.Reason, AsOf: now.UTC()}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[uuid.UUID]enforcementEntry)
	}
	c.entries[tenantID] = enforcementEntry{sw: sw}
	c.mu.Unlock()
	return &sw
}

// SetHeartbeatInterval sets the check-in interval sent to agents on every
// heartbeat answer. Zero restores HeartbeatInterval; a negative value sends
// none, leaving each agent on its own configured interval (tests that drive
// agents at sub-second beats, or a deployment that manages it locally).
func (s *Server) SetHeartbeatInterval(d time.Duration) { s.heartbeatEvery = d }

func (s *Server) heartbeatSeconds() int {
	switch {
	case s.heartbeatEvery < 0:
		return 0
	case s.heartbeatEvery > 0:
		return int(s.heartbeatEvery / time.Second)
	default:
		return int(HeartbeatInterval / time.Second)
	}
}
