package patch

import (
	"context"

	"github.com/google/uuid"
)

// DetectHook is the seam where a detect script (the script library, built
// separately) can say a patch is present on a device when the inventory does
// not show it: a vulnerability fixed by a configuration change, an app that
// does not register itself in Programs and Features, a mitigation that removes
// the vulnerable component. It is consulted only for a patch that applies to a
// device and that its inventory does not show, and only to add "present";
// it can never make a device miss a patch the inventory shows.
//
// No hook is set by default: inventory alone decides. A remediation ("fix")
// script is the same library's business and needs no seam here: it is a
// deployment of a different kind, and the Patches page links to it there.
type DetectHook interface {
	// Present reports whether the latest detect result for this device says
	// the patch's fix is in place. It must answer from stored results, never
	// by running anything: it is called while the Patches page is computed.
	Present(ctx context.Context, tenantID uuid.UUID, endpointID string, p Package) bool
}

// SetDetectHook installs the detection hook. Set once at startup.
func (s *Service) SetDetectHook(h DetectHook) { s.detect = h }
