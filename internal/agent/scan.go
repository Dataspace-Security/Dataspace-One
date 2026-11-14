package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// findingPublisher sends discovery results through whichever client is current.
//
// Indirected through a.api() rather than holding a client, because certificate
// renewal replaces it -- and a scan runs for hours, which is long enough to
// span one.
type findingPublisher struct{ a *Agent }

func (p findingPublisher) PublishFindings(ctx context.Context, batch protocol.FindingBatch) error {
	return p.a.api().PublishFindings(ctx, batch)
}
