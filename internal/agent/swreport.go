package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// softwarePublisher sends software-inventory reports through whichever client
// is current, the same indirection findingPublisher uses and for the same
// reason: certificate renewal replaces the client, and a report loop running
// once a day is long enough to span one.
type softwarePublisher struct{ a *Agent }

func (p softwarePublisher) PublishSoftware(ctx context.Context, report protocol.SoftwareReport) error {
	return p.a.api().PublishSoftware(ctx, report)
}
