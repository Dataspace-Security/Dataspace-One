package agentapi

import (
	"context"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// Minimum supported agent version (PRD Part I / Rule 21): a heartbeat from an
// agent below it is answered with UpdateRequired, every time, until it runs
// a version at or above it. The minimum is the newer of the platform's
// (agentversion.PlatformMinimum, from the server's -min-agent-version) and
// the tenant's (coverage settings, 0471).
//
// Read through a short cache: at 100,000 endpoints the heartbeat path is
// several hundred requests a second, and a tenant's setting changes a few
// times a year. A minute's staleness delays an "update now" by at most one
// more beat.

const minVersionTTL = time.Minute

type minVersionEntry struct {
	v  string
	at time.Time
}

type minVersionCache struct {
	mu      sync.Mutex
	entries map[uuid.UUID]minVersionEntry
}

// tenantMinimum is the tenant's own minimum, from the cache when it is fresh.
// A read that fails keeps the last value known, or none: an agent is not told
// to update because the database blinked.
func (s *Server) tenantMinimum(ctx context.Context, tenantID uuid.UUID) string {
	c := &s.minVersions
	c.mu.Lock()
	e, ok := c.entries[tenantID]
	c.mu.Unlock()
	if ok && time.Since(e.at) < minVersionTTL {
		return e.v
	}
	v, err := s.db.MinAgentVersion(ctx, tenantID)
	if err != nil {
		s.log.Warn("could not read the tenant's minimum agent version", "err", err)
		return e.v
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[uuid.UUID]minVersionEntry{}
	}
	c.entries[tenantID] = minVersionEntry{v: v, at: time.Now()}
	c.mu.Unlock()
	return v
}

// updateRequired answers a heartbeat from an agent running `running`.
func (s *Server) updateRequired(ctx context.Context, tenantID uuid.UUID, running string) *protocol.UpdateRequired {
	minimum := agentversion.EffectiveMinimum(agentversion.PlatformMinimum(), s.tenantMinimum(ctx, tenantID))
	if !agentversion.Unsupported(running, minimum) {
		return nil
	}
	return &protocol.UpdateRequired{MinimumVersion: minimum, RunningVersion: running}
}
