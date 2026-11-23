package bundle

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
)

// SignAgentUpdate signs an agent update descriptor under the tenant's bundle
// signing key (see agentupdate.Signer). The same key, because it is the one
// every agent already pinned at enrolment; the descriptor's purpose field,
// which the agent checks, keeps it from ever being mistaken for a bundle.
func (s *Service) SignAgentUpdate(ctx context.Context, tenantID uuid.UUID, payload []byte) ([]byte, error) {
	key, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	signer, err := pki.LoadSigningKey(ctx, key.PublicKey, key.PrivateKey, s.sealer)
	if err != nil {
		return nil, fmt.Errorf("bundle: load signing key: %w", err)
	}
	return signer.Sign(payload), nil
}
