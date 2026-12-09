package agentapi_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// PRD 32: a clone presenting the original's certificate gets a device of its
// own; asking again (a lost answer) gets the same one; the original keeps
// working; the original's own machine id cannot split.
func TestACloneIsGivenItsOwnDevice(t *testing.T) {
	f := newFixture(t)
	original, orig := f.enroll(t, f.newToken(t, 1), "GOLDEN-1")

	ask := func(machineID string) (*http.Response, protocol.EnrollResponse, []byte) {
		t.Helper()
		key, csr := newCSR(t)
		resp, body := f.post(t, f.client(original), "/api/agent/v1/identity/reidentify", protocol.EnrollRequest{
			MachineID: machineID, Hostname: machineID + ".bank.example", OS: "windows",
			OSVersion: "11", AgentVersion: "1.0.0", CSR: csr,
		})
		var out protocol.EnrollResponse
		_ = json.Unmarshal(body, &out)
		if resp.StatusCode == http.StatusCreated {
			leaf, err := x509.ParseCertificate(out.Certificate)
			if err != nil {
				t.Fatal(err)
			}
			cert := tls.Certificate{Certificate: [][]byte{out.Certificate}, PrivateKey: key, Leaf: leaf}
			if r, _ := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); r.StatusCode != http.StatusOK {
				t.Fatalf("the clone's new certificate does not work: %d", r.StatusCode)
			}
		}
		return resp, out, body
	}

	resp, clone, body := ask("CLONE-A")
	if resp.StatusCode != http.StatusCreated || clone.DeviceID == "" || clone.DeviceID == orig.DeviceID {
		t.Fatalf("re-identify: %d %s", resp.StatusCode, body)
	}
	again, clone2, _ := ask("CLONE-A")
	if again.StatusCode != http.StatusCreated || clone2.DeviceID != clone.DeviceID {
		t.Fatalf("asking again made another device: %s vs %s", clone2.DeviceID, clone.DeviceID)
	}
	if r, _, _ := ask("GOLDEN-1"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("the original's own machine id split: %d", r.StatusCode)
	}
	if r, _ := f.post(t, f.client(original), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); r.StatusCode != http.StatusOK {
		t.Fatalf("the original stopped working: %d", r.StatusCode)
	}

	// The new device is linked to the original and in its group.
	cloneID := uuid.MustParse(clone.DeviceID)
	states, err := f.env.DB.DeviceCoverageStates(t.Context(), f.tenant.ID, &cloneID)
	if err != nil || len(states) != 1 || states[0].ClonedFrom == nil || states[0].ClonedFrom.String() != orig.DeviceID ||
		states[0].ClonedFromHostname != "GOLDEN-1.bank.example" {
		t.Fatalf("clone record: %+v %v", states, err)
	}

	// Without a certificate there is nothing to split from.
	if r, _ := f.post(t, f.client(), "/api/agent/v1/identity/reidentify", protocol.EnrollRequest{MachineID: "X"}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous re-identify: %d", r.StatusCode)
	}
}
