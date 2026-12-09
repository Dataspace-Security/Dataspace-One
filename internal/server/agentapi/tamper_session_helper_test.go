package agentapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tamper"
)

// The Windows clipboard helper's report (ADR 0021) is accepted, stored and
// described; it is not an uninstall.
func TestASessionHelperReportIsAccepted(t *testing.T) {
	f := newFixture(t)
	f.server.SetTamper(tamper.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-SESSION-HELPER")
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/tamper", protocol.TamperReport{
		Kind: protocol.TamperSessionHelper, OccurredAt: time.Now().UTC(),
		Detail: `dssone-session stopped in the session of CORP\priya while they were signed in`,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("report: %d %s", resp.StatusCode, body)
	}
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
	if err != nil || len(devices) != 1 || devices[0].UninstalledAt != nil {
		t.Fatalf("devices %v %v", devices, err)
	}
	title, text := tamper.Describe(protocol.TamperSessionHelper, "LAPTOP-7", "x")
	if !strings.Contains(title, "Clipboard protection") || !strings.Contains(text, "dssone-session") {
		t.Fatalf("%q / %q", title, text)
	}
}
