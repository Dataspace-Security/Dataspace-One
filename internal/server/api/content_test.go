package api_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// Fleet detection content.
//
// The question this surface exists to answer is not "what did we ship" -- the
// control plane has always known that -- but "what is the fleet running". They
// come apart for ordinary reasons and for one alarming one, and the endpoint has
// to keep them apart.

type contentFixture struct {
	server *api.Server
	env    *storetest.Env
	tenant store.Tenant
}

func newContentFixture(t *testing.T, distributing int) *contentFixture {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "apicontent")
	tenant := env.NewTenant(t, "alpha-bank")
	user := newUser(t, env, tenant.ID, "admin@alpha.example", "admin")
	analyst := newUser(t, env, tenant.ID, "analyst@alpha.example", "analyst")

	return &contentFixture{
		env: env, tenant: tenant,
		server: api.New(env.DB, api.Options{
			Auth: stubVerifier{
				"token-admin":   {UserID: user.ID, TenantID: tenant.ID, Email: user.Email, Role: "admin"},
				"token-analyst": {UserID: analyst.ID, TenantID: tenant.ID, Email: analyst.Email, Role: "analyst"},
			},
			Content: api.ContentInfo{
				Version:  distributing,
				Released: time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC),
				Notes:    "New UPI providers.",
			},
			Log: slog.New(slog.DiscardHandler),
		}),
	}
}

// device enrolls one and has it heartbeat with the given content state.
func (f *contentFixture) device(t *testing.T, name string, version int, rejected bool) store.Device {
	t.Helper()
	ctx := context.Background()
	d, err := f.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: f.tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenant.ID, d.ID, time.Now(), 1, store.DeviceHealth{
		ContentVersion: version, ContentRejected: rejected,
	}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
	return d
}

func (f *contentFixture) get(t *testing.T, token string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/content", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec, nil
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return rec, body
}

func fleet(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	f, ok := body["fleet"].(map[string]any)
	if !ok {
		t.Fatalf("no fleet in %v", body)
	}
	return f
}

func TestItReportsWhatIsDistributedAndWhatIsRunning(t *testing.T) {
	f := newContentFixture(t, 12)
	f.device(t, "on-12-a", 12, false)
	f.device(t, "on-12-b", 12, false)
	f.device(t, "on-11", 11, false)

	_, body := f.get(t, "token-admin")

	dist := body["distributing"].(map[string]any)
	if dist["version"] != float64(12) {
		t.Fatalf("distributing %v, want 12", dist["version"])
	}
	fl := fleet(t, body)
	if fl["reporting"] != float64(3) || fl["on_version"] != float64(2) || fl["behind"] != float64(1) {
		t.Fatalf("fleet %v", fl)
	}
	if fl["rejected"] != float64(0) {
		t.Fatalf("rejected %v, want 0", fl["rejected"])
	}
}

// The one that matters. An endpoint refusing a pack is a security signal, and
// before this it lived only in that machine's own log.
func TestARejectionIsCountedAndTheDevicesNamed(t *testing.T) {
	f := newContentFixture(t, 12)
	f.device(t, "good", 12, false)
	f.device(t, "tampered-1", 0, true)
	f.device(t, "tampered-2", 0, true)

	_, body := f.get(t, "token-admin")
	if got := fleet(t, body)["rejected"]; got != float64(2) {
		t.Fatalf("rejected %v, want 2", got)
	}

	names, ok := body["rejecting"].([]any)
	if !ok || len(names) != 2 {
		t.Fatalf("rejecting %v, want two hostnames", body["rejecting"])
	}
	// The hostnames, because "two devices" is a shrug and "these two, both in
	// the Pune branch" is an investigation.
	seen := map[string]bool{}
	for _, n := range names {
		seen[n.(string)] = true
	}
	if !seen["tampered-1"] || !seen["tampered-2"] {
		t.Fatalf("wrong hostnames: %v", names)
	}
}

// A device that rejected a pack must not also be counted as merely behind. It
// is a different and louder condition, and double-counting it would make the
// "behind" number look worse and the rejection look ordinary.
func TestARejectingDeviceIsNotAlsoCountedAsBehind(t *testing.T) {
	f := newContentFixture(t, 12)
	f.device(t, "tampered", 0, true)

	fl := fleet(t, mustBody(t, f, "token-admin"))
	if fl["rejected"] != float64(1) {
		t.Fatalf("rejected %v, want 1", fl["rejected"])
	}
	if fl["behind"] != float64(0) {
		t.Fatalf("behind %v, want 0: a rejection is not a lag", fl["behind"])
	}
}

// No hostnames are listed when nothing was rejected -- a device list on a
// healthy fleet is noise, and this endpoint is polled by the console.
func TestNoDeviceListWhenNothingWasRejected(t *testing.T) {
	f := newContentFixture(t, 12)
	f.device(t, "fine", 12, false)

	body := mustBody(t, f, "token-admin")
	if _, present := body["rejecting"]; present {
		t.Fatalf("a healthy fleet listed devices: %v", body["rejecting"])
	}
}

// A retired device leaves the fleet counts, the same as everywhere else: a
// machine that will never report again would otherwise hold the fleet
// permanently behind.
func TestRetiredDevicesLeaveTheContentCounts(t *testing.T) {
	f := newContentFixture(t, 12)
	old := f.device(t, "old-laptop", 9, false)
	f.device(t, "current", 12, false)

	if got := fleet(t, mustBody(t, f, "token-admin"))["behind"]; got != float64(1) {
		t.Fatalf("precondition: behind %v, want 1", got)
	}
	if _, err := f.env.DB.RetireDevice(context.Background(), f.tenant.ID, old.ID,
		"replaced", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	fl := fleet(t, mustBody(t, f, "token-admin"))
	if fl["behind"] != float64(0) || fl["reporting"] != float64(1) {
		t.Fatalf("a retired device still counts: %v", fl)
	}
}

// A deployment distributing no pack is not a fleet that is behind. Every
// endpoint runs the detector set built into its agent, which is complete.
func TestNoPackMeansNobodyIsBehind(t *testing.T) {
	f := newContentFixture(t, 0)
	f.device(t, "a", 0, false)
	f.device(t, "b", 0, false)

	fl := fleet(t, mustBody(t, f, "token-admin"))
	if fl["behind"] != float64(0) {
		t.Fatalf("behind %v with no pack distributed", fl["behind"])
	}
	if fl["on_version"] != float64(2) {
		t.Fatalf("on_version %v, want 2", fl["on_version"])
	}
}

// A device that has never reported is not claimed to be on anything. It has not
// said what it is running, and inventing an answer is how a console ends up
// asserting coverage it does not have.
func TestADeviceThatHasNeverReportedIsNotCounted(t *testing.T) {
	f := newContentFixture(t, 12)
	if _, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: f.tenant.ID, MachineID: "silent", Hostname: "silent", OS: "windows",
	}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	fl := fleet(t, mustBody(t, f, "token-admin"))
	if fl["reporting"] != float64(0) {
		t.Fatalf("reporting %v, want 0", fl["reporting"])
	}
	if fl["behind"] != float64(0) {
		t.Fatalf("a silent device was counted as behind")
	}
}

// Fleet health is not an administrative secret. The analyst who notices forty
// devices refused a content pack should not need to be an admin to see it.
func TestAnyAuthenticatedRoleMayRead(t *testing.T) {
	f := newContentFixture(t, 12)
	if rec, _ := f.get(t, "token-analyst"); rec.Code != http.StatusOK {
		t.Fatalf("analyst got %d", rec.Code)
	}
	if rec, _ := f.get(t, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated got %d, want 401", rec.Code)
	}
}

// Another tenant's devices are another tenant's problem. The counts go through
// the tenant-scoped role, so this is really a check that nobody added a system
// query for convenience.
func TestContentCountsAreScopedToTheTenant(t *testing.T) {
	f := newContentFixture(t, 12)
	f.device(t, "ours", 12, false)

	other := f.env.NewTenant(t, "beta-nbfc")
	d, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: other.ID, MachineID: "theirs", Hostname: "theirs", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if err := f.env.DB.Heartbeat(context.Background(), other.ID, d.ID, time.Now(), 1,
		store.DeviceHealth{ContentVersion: 0, ContentRejected: true}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	fl := fleet(t, mustBody(t, f, "token-admin"))
	if fl["rejected"] != float64(0) {
		t.Fatalf("another tenant's rejection leaked: %v", fl)
	}
	if fl["reporting"] != float64(1) {
		t.Fatalf("reporting %v, want 1", fl["reporting"])
	}
}

func mustBody(t *testing.T, f *contentFixture, token string) map[string]any {
	t.Helper()
	rec, body := f.get(t, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return body
}
