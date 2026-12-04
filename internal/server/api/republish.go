package api

import (
	"context"

	"github.com/google/uuid"
)

// republishAgentBundle cuts a new workspace bundle so agents pick up settings
// that live in the signed bundle (MCP process names, AI transcript opt-in).
// Returns false when no bundle service is configured or signing failed; the
// setting itself is already stored.
func (s *Server) republishAgentBundle(ctx context.Context, tenantID, userID uuid.UUID) bool {
	if s.bundles == nil {
		return false
	}
	author := userID
	if _, err := s.bundles.Publish(ctx, tenantID, nil, &author); err != nil {
		if s.log != nil {
			s.log.Warn("agent bundle was not republished", "tenant", tenantID, "err", err)
		}
		return false
	}
	return true
}
