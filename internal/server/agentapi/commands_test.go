package agentapi_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// getCommands polls the agent's long-poll for operator commands.
func (f *fixture) getCommands(t *testing.T, cert tls.Certificate, since string) (*http.Response, []byte) {
	t.Helper()
	url := f.httpsrv.URL + "/api/agent/v1/commands"
	if since != "" {
		url += "?since=" + since
	}

	resp, err := f.client(cert).Get(url)
	if err != nil {
		t.Fatalf("GET commands: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, body
}

func TestCommandsRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, err := f.client().Get(f.httpsrv.URL + "/api/agent/v1/commands")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestCommandsLongPollDeliversAQueuedCommand: a command created before the
// agent ever asks is still there for its first poll -- the same "check once
// before waiting" property handlePolicy has.
func TestCommandsLongPollDeliversAQueuedCommand(t *testing.T) {
	f := newFixture(t)
	f.server.SetCommandPollTimeout(200 * time.Millisecond)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)

	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil); err != nil {
		t.Fatalf("create command: %v", err)
	}

	resp, body := f.getCommands(t, cert, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var batch protocol.CommandBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(batch.Commands) != 1 {
		t.Fatalf("got %d commands, want 1", len(batch.Commands))
	}
	if batch.Commands[0].Kind != protocol.CommandKindQuery {
		t.Errorf("kind = %q, want %q", batch.Commands[0].Kind, protocol.CommandKindQuery)
	}
}

// TestCommandsLongPollWakesOnANewCommand mirrors TestLongPollWakesOnPublish:
// an empty poll must not sit idle until its timeout when a command arrives
// while it is held open.
func TestCommandsLongPollWakesOnANewCommand(t *testing.T) {
	f := newFixture(t)
	f.server.SetCommandPollTimeout(10 * time.Second)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)

	type result struct {
		status int
		body   []byte
	}
	done := make(chan result, 1)
	go func() {
		resp, body := f.getCommands(t, cert, "")
		done <- result{resp.StatusCode, body}
	}()

	// Let the request reach the notifier before the command is created.
	time.Sleep(300 * time.Millisecond)
	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}
	f.commands.Pending().Notify(f.tenant.ID, deviceID)

	select {
	case got := <-done:
		if got.status != http.StatusOK {
			t.Fatalf("status = %d, want 200 -- the long-poll did not wake", got.status)
		}
		var batch protocol.CommandBatch
		if err := json.Unmarshal(got.body, &batch); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(batch.Commands) != 1 || batch.Commands[0].ID != cmd.ID.String() {
			t.Errorf("commands = %+v, want the one just created", batch.Commands)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not return after a command was queued")
	}
}

// TestCommandsCursorAdvancesOnAnEmptyPoll: the agent needs a fresh cursor even
// when nothing arrived, or it re-asks about a window this poll already
// checked and found empty.
func TestCommandsCursorAdvancesOnAnEmptyPoll(t *testing.T) {
	f := newFixture(t)
	f.server.SetCommandPollTimeout(100 * time.Millisecond)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	before := time.Now()
	resp, body := f.getCommands(t, cert, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var batch protocol.CommandBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(batch.Commands) != 0 {
		t.Fatalf("got %d commands, want 0", len(batch.Commands))
	}
	if !batch.Cursor.After(before) {
		t.Errorf("cursor = %v, want something after %v -- an empty poll left the cursor stale", batch.Cursor, before)
	}
}

// postCommandResult answers one command as the enrolled device.
func (f *fixture) postCommandResult(t *testing.T, cert tls.Certificate, commandID string, result protocol.CommandResult) *http.Response {
	t.Helper()
	resp, _ := f.post(t, f.client(cert), "/api/agent/v1/commands/"+commandID+"/result", result)
	return resp
}

func TestCommandResultRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/commands/"+uuid.NewString()+"/result",
		protocol.CommandResult{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestCommandResultRecordsTheAnswer: what the device posts is what GetCommand
// reads back.
func TestCommandResultRecordsTheAnswer(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)

	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	answer, err := json.Marshal(protocol.DeviceInfoResult{Hostname: "MACHINE-1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	resp := f.postCommandResult(t, cert, cmd.ID.String(), protocol.CommandResult{Result: answer})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}

	got, err := f.env.DB.GetCommand(t.Context(), f.tenant.ID, cmd.ID)
	if err != nil {
		t.Fatalf("get command: %v", err)
	}
	if got.CompletedAt == nil {
		t.Fatal("the command was not marked completed")
	}
	// jsonb reformats on the way through -- key order and whitespace are not
	// preserved, so the comparison decodes both sides rather than comparing
	// bytes.
	var gotInfo, wantInfo protocol.DeviceInfoResult
	if err := json.Unmarshal(got.Result, &gotInfo); err != nil {
		t.Fatalf("decode stored result: %v (%s)", err, got.Result)
	}
	if err := json.Unmarshal(answer, &wantInfo); err != nil {
		t.Fatal(err)
	}
	if gotInfo != wantInfo {
		t.Errorf("stored result = %+v, want %+v", gotInfo, wantInfo)
	}
}

// TestCommandResultRejectsBothResultAndError: exactly one of the two is ever
// set. A device sending both is malformed, not ambiguous.
func TestCommandResultRejectsBothResultAndError(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)

	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	resp := f.postCommandResult(t, cert, cmd.ID.String(), protocol.CommandResult{
		Result: json.RawMessage(`{"a":1}`), Error: "also an error",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// TestCommandResultUnknownIDIsNotFound covers an id that does not exist, was
// already answered, or belongs to a different device -- all the same outcome
// from the caller's side, deliberately, so a hostile guess at another
// device's command id looks identical to a stale retry of its own.
func TestCommandResultUnknownIDIsNotFound(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp := f.postCommandResult(t, cert, uuid.NewString(), protocol.CommandResult{
		Result: json.RawMessage(`{}`),
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

// TestCommandResultDeviceComesFromTheCertificate: the same protection
// retirement gives the discovery and software-inventory endpoints against a
// forged device id -- one device cannot answer, or silently consume, another
// device's command.
func TestCommandResultDeviceComesFromTheCertificate(t *testing.T) {
	f := newFixture(t)
	_, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-B")
	deviceA := uuid.MustParse(enrolledA.DeviceID)

	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceA,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command for device A: %v", err)
	}

	resp := f.postCommandResult(t, certB, cmd.ID.String(), protocol.CommandResult{
		Result: json.RawMessage(`{"stolen":true}`),
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- device B answered device A's command", resp.StatusCode)
	}

	got, err := f.env.DB.GetCommand(t.Context(), f.tenant.ID, cmd.ID)
	if err != nil {
		t.Fatalf("get command: %v", err)
	}
	if got.CompletedAt != nil {
		t.Error("device A's command was completed by device B's request")
	}
}

// TestCommandsAreTenantScoped: tenant B's long-poll never sees tenant A's
// commands, even for its own enrolled device id colliding is not possible,
// but the query itself must still be scoped.
func TestCommandsAreTenantScoped(t *testing.T) {
	f := newFixture(t)
	f.server.SetCommandPollTimeout(200 * time.Millisecond)

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(t.Context(), store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}, "tests@example.invalid")
	if err != nil {
		t.Fatalf("create token for tenant B: %v", err)
	}

	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, _ := f.enroll(t, tokenB, "MACHINE-B")
	f.server.RefreshCAPool()

	deviceA := uuid.MustParse(enrolledA.DeviceID)
	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceA,
		protocol.CommandKindQuery, payload, nil); err != nil {
		t.Fatalf("create command for tenant A: %v", err)
	}

	respA, bodyA := f.getCommands(t, certA, "")
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("tenant A status = %d, body %s", respA.StatusCode, bodyA)
	}
	var batchA protocol.CommandBatch
	if err := json.Unmarshal(bodyA, &batchA); err != nil {
		t.Fatal(err)
	}
	if len(batchA.Commands) != 1 {
		t.Fatalf("tenant A got %d commands, want 1", len(batchA.Commands))
	}

	respB, bodyB := f.getCommands(t, certB, "")
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("tenant B status = %d, body %s", respB.StatusCode, bodyB)
	}
	var batchB protocol.CommandBatch
	if err := json.Unmarshal(bodyB, &batchB); err != nil {
		t.Fatal(err)
	}
	if len(batchB.Commands) != 0 {
		t.Errorf("tenant B got %d commands, want 0 -- it received tenant A's command", len(batchB.Commands))
	}
}

// failingPatch is a patch distributor that also hears about refused
// assignments, as *patch.Service does.
type failingPatch struct {
	tenant, device, command uuid.UUID
	reason                  string
	calls                   int
}

func (p *failingPatch) AuthorizeDownload(context.Context, uuid.UUID, uuid.UUID, string, string) (patchsvc.DownloadGrant, error) {
	return patchsvc.DownloadGrant{}, patchsvc.ErrNotFound
}

func (p *failingPatch) OpenContent(context.Context, uuid.UUID, uuid.UUID, string, string) (io.ReadCloser, objstore.ObjectInfo, string, error) {
	return nil, objstore.ObjectInfo{}, "", patchsvc.ErrNotFound
}

func (p *failingPatch) FailAssignment(_ context.Context, tenantID, deviceID, commandID uuid.UUID, reason string) error {
	p.tenant, p.device, p.command, p.reason = tenantID, deviceID, commandID, reason
	p.calls++
	return nil
}

// TestCommandResultErrorReachesThePatchService: a device that refuses a patch
// ticket only says so by failing the command it arrived in, so the patch
// service has to hear about a failed command or the target stays "assigned".
func TestCommandResultErrorReachesThePatchService(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)
	fake := &failingPatch{}
	f.server.SetPatch(fake)

	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID, protocol.CommandKindUpdate, []byte(`{}`), nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}
	resp := f.postCommandResult(t, cert, cmd.ID.String(), protocol.CommandResult{Error: "tenant is not entitled"})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if fake.calls != 1 || fake.command != cmd.ID || fake.device != deviceID || fake.tenant != f.tenant.ID ||
		fake.reason != "tenant is not entitled" {
		t.Fatalf("patch service heard %+v, want one call for the refused command", fake)
	}

	// A command that succeeded is not a refusal.
	ok, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, deviceID, protocol.CommandKindUpdate, []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.postCommandResult(t, cert, ok.ID.String(), protocol.CommandResult{Result: []byte(`{"ok":true}`)})
	if fake.calls != 1 {
		t.Fatalf("a successful command reached the patch service (%d calls)", fake.calls)
	}
}
