package agent

import (
	"context"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// patchAPI adapts the agent's (renewable) control-plane client to the patch
// manager's PatchAPI. It resolves the client on every call because a
// certificate renewal replaces it.
type patchAPI struct{ a *Agent }

func (p patchAPI) PatchSync(ctx context.Context, req protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error) {
	return p.a.api().PatchSync(ctx, req)
}

func (p patchAPI) PatchInstallAllowed(ctx context.Context, deploymentID, packageID string) (bool, error) {
	return p.a.api().PatchInstallAllowed(ctx, deploymentID, packageID)
}

func (p patchAPI) PatchDownloadGrant(ctx context.Context, deploymentID, packageID string) (protocol.PatchDownloadGrant, error) {
	return p.a.api().PatchDownloadGrant(ctx, deploymentID, packageID)
}

func (p patchAPI) PatchContent(ctx context.Context, deploymentID, packageID string, rangeStart int64) (*http.Response, error) {
	return p.a.api().PatchContent(ctx, deploymentID, packageID, rangeStart)
}
