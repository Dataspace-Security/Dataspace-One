package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// Live ad-hoc query from the console: dispatch a bounded, agent-answerable
// question to one device and wait for its reply.
//
// The device side of this exchange is a real agent's long-poll, tested in
// internal/server/agentapi. These tests are about the console's half: who
// may ask, what a device that answers in time looks like, and what a device
// that never answers looks like -- without spinning up mTLS, by completing
// the command directly through the store the way agentapi's handler would.

func TestQueryDeviceRequiresAuth(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()
	body := map[string]any{"table": "device_info"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a-analyst", http.StatusOK},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/query", tc.token, body)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestQueryDeviceRequiresATable(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/query", "token-a",
		map[string]any{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

func TestQueryDeviceMalformedIDIsRejected(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/not-a-uuid/query", "token-a",
		map[string]any{"table": "device_info"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

// TestQueryDeviceOtherTenantsDeviceIsNotFound: the same 404-not-403 rule
// device retirement follows, for the same reason -- telling the caller "that
// exists but is not yours" turns the endpoint into a way to enumerate
// another customer's fleet.
func TestQueryDeviceOtherTenantsDeviceIsNotFound(t *testing.T) {
	f := newFixture(t)

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantB.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("tenant B has no device: %v", err)
	}
	betaID := devices[0].ID.String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+betaID+"/query", "token-a",
		map[string]any{"table": "device_info"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body)
	}
}

// TestQueryDeviceReportsPendingWhenTheDeviceNeverAnswers: a timeout is not an
// error. The device may simply be offline, and the command stays queued for
// whenever it next polls.
func TestQueryDeviceReportsPendingWhenTheDeviceNeverAnswers(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(100 * time.Millisecond)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/query", "token-a",
		map[string]any{"table": "device_info"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["status"] != "pending" {
		t.Errorf("status field = %v, want pending", body["status"])
	}
	if _, ok := body["command_id"]; !ok {
		t.Error("no command_id in the response -- the console has nothing to poll for later")
	}
}

// TestQueryDeviceWaitsForAndReturnsTheAnswer: the wait is real. A device that
// answers while the request is held open is reflected in that same response,
// not on a follow-up poll.
func TestQueryDeviceWaitsForAndReturnsTheAnswer(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(2 * time.Second)
	deviceID := f.firstDevice(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		var cmdID string
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			cmds, err := f.env.DB.PendingCommands(context.Background(), f.tenantA.ID, deviceID, time.Time{})
			if err == nil && len(cmds) == 1 {
				cmdID = cmds[0].ID.String()
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if cmdID == "" {
			t.Error("agent side: no command appeared for the device to answer")
			return
		}

		result, err := json.Marshal(protocol.DeviceInfoResult{Hostname: "alpha-laptop", OS: "windows"})
		if err != nil {
			t.Error(err)
			return
		}
		id, err := uuid.Parse(cmdID)
		if err != nil {
			t.Error(err)
			return
		}
		if err := f.env.DB.CompleteCommand(context.Background(), f.tenantA.ID, deviceID, id, result, ""); err != nil {
			t.Errorf("agent side: complete command: %v", err)
			return
		}
		f.cmds.Results().Notify(id)
	}()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+deviceID.String()+"/query", "token-a",
		map[string]any{"table": "device_info"})
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}

	body := decode(t, rec.Body)
	if body["status"] != "completed" {
		t.Fatalf("status field = %v, want completed: %s", body["status"], rec.Body)
	}
	result, ok := body["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result object in the response: %s", rec.Body)
	}
	if result["hostname"] != "alpha-laptop" {
		t.Errorf("hostname = %v, want alpha-laptop", result["hostname"])
	}
}

// TestQueryDeviceIsAudited: dispatching a live query to someone's endpoint is
// exactly the kind of action the audit trail exists for.
func TestQueryDeviceIsAudited(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()

	before := f.countAudit(t, "device.query")
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/query", "token-a",
		map[string]any{"table": "device_info"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "device.query") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "device.query")
	if detail["table"] != "device_info" {
		t.Errorf("the audit entry does not carry the table asked for: %v", detail)
	}
}

// Remote label-floor write from the console: the console-dispatched side of
// dssonectl label set/clear. Unlike the read-only query above, this is
// admin-only -- see handleSetLabelFloor.

func TestSetLabelFloorRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()
	body := map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", tc.token, body)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestSetLabelFloorRequiresAPath(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"label": "RESTRICTED"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

func TestSetLabelFloorRejectsAnUnknownLabelName(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "TOP SECRET"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

// TestSetLabelFloorAcceptsATenantCustomLabel: once a tenant has configured
// a custom label (POST /api/v1/labels), it must be usable as a remote
// label floor the same way the four built-ins are -- the whole point of
// the tenant-label-hierarchy feature.
func TestSetLabelFloorAcceptsATenantCustomLabel(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()

	rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{"name": "SECRET", "rank": 5})
	if rec.Code != http.StatusOK {
		t.Fatalf("put label: status = %d, body %s", rec.Code, rec.Body)
	}

	rec = f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "SECRET"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
}

func TestSetLabelFloorAllowsAnEmptyLabelAsAClear(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": ""})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
}

func TestSetLabelFloorMalformedIDIsRejected(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/not-a-uuid/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

// TestSetLabelFloorOtherTenantsDeviceIsNotFound: the same 404-not-403 rule
// TestQueryDeviceOtherTenantsDeviceIsNotFound follows, for the same reason.
func TestSetLabelFloorOtherTenantsDeviceIsNotFound(t *testing.T) {
	f := newFixture(t)

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantB.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("tenant B has no device: %v", err)
	}
	betaID := devices[0].ID.String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+betaID+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body)
	}
}

// TestSetLabelFloorReportsPendingWhenTheDeviceNeverAnswers: a timeout is not
// an error, the same as the live query's.
func TestSetLabelFloorReportsPendingWhenTheDeviceNeverAnswers(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(100 * time.Millisecond)
	id := f.firstDevice(t).String()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["status"] != "pending" {
		t.Errorf("status field = %v, want pending", body["status"])
	}
	if _, ok := body["command_id"]; !ok {
		t.Error("no command_id in the response -- the console has nothing to poll for later")
	}
}

// TestSetLabelFloorWaitsForAndReturnsTheAnswer: the wait is real, and the
// command actually queued is CommandKindLabel carrying the path and label
// this request asked for -- not just any pending command.
func TestSetLabelFloorWaitsForAndReturnsTheAnswer(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(2 * time.Second)
	deviceID := f.firstDevice(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		var cmdID string
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			cmds, err := f.env.DB.PendingCommands(context.Background(), f.tenantA.ID, deviceID, time.Time{})
			if err == nil && len(cmds) == 1 {
				cmdID = cmds[0].ID.String()
				if cmds[0].Kind != protocol.CommandKindLabel {
					t.Errorf("command kind = %q, want %q", cmds[0].Kind, protocol.CommandKindLabel)
				}
				var payload protocol.LabelPayload
				if err := json.Unmarshal(cmds[0].Payload, &payload); err != nil {
					t.Error(err)
				} else if payload.Path != "/tmp/memo.docx" || payload.Label != "RESTRICTED" {
					t.Errorf("payload = %+v, want path /tmp/memo.docx, label RESTRICTED", payload)
				}
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if cmdID == "" {
			t.Error("agent side: no command appeared for the device to answer")
			return
		}

		result, err := json.Marshal(protocol.LabelResult{Path: "/tmp/memo.docx", Label: "RESTRICTED"})
		if err != nil {
			t.Error(err)
			return
		}
		id, err := uuid.Parse(cmdID)
		if err != nil {
			t.Error(err)
			return
		}
		if err := f.env.DB.CompleteCommand(context.Background(), f.tenantA.ID, deviceID, id, result, ""); err != nil {
			t.Errorf("agent side: complete command: %v", err)
			return
		}
		f.cmds.Results().Notify(id)
	}()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+deviceID.String()+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"})
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}

	body := decode(t, rec.Body)
	if body["status"] != "completed" {
		t.Fatalf("status field = %v, want completed: %s", body["status"], rec.Body)
	}
	result, ok := body["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result object in the response: %s", rec.Body)
	}
	if result["label"] != "RESTRICTED" {
		t.Errorf("label = %v, want RESTRICTED", result["label"])
	}
}

// TestSetLabelFloorIsAudited: writing a floor onto someone's endpoint,
// remotely, is exactly the kind of action the audit trail exists for.
func TestSetLabelFloorIsAudited(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(50 * time.Millisecond)
	id := f.firstDevice(t).String()

	before := f.countAudit(t, "device.label")
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/label", "token-a",
		map[string]any{"path": "/tmp/memo.docx", "label": "RESTRICTED"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "device.label") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "device.label")
	if detail["path"] != "/tmp/memo.docx" || detail["label"] != "RESTRICTED" {
		t.Errorf("the audit entry does not carry the path/label asked for: %v", detail)
	}
}
