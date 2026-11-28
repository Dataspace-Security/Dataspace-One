package agentapi_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// The agent listener runs with WriteTimeout 60 s (cmd/dssone-server), and the
// policy long-poll holds a request for 5 minutes. Over HTTP/1.1, which is what
// the agent speaks, a response written after the write deadline never arrives:
// the client sees a broken connection ("tls: bad record MAC") instead of the
// 204 at the end of the hold, or instead of a bundle promoted while the poll
// was held. pilot/loadsim found this; this test pins it at a scale a test can
// wait for.
func TestPolicyLongPollOutlivesTheListenerWriteTimeout(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(1200 * time.Millisecond)

	// The same handler and TLS setup as the fixture, with a write timeout far
	// shorter than the hold, as in production.
	srv := httptest.NewUnstartedServer(f.server)
	srv.TLS = f.httpsrv.TLS
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.StartTLS()
	t.Cleanup(srv.Close)

	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-LONGPOLL")
	published := f.addPolicyAndPublish(t, "block-usb", nil)

	resp, err := f.client(cert).Get(srv.URL + "/api/agent/v1/policy?since=" + strconv.FormatInt(published.Version, 10))
	if err != nil {
		t.Fatalf("a held policy poll failed on the wire: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want 204 at the end of the hold", resp.StatusCode)
	}
}
