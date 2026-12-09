package agentapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
)

// A device gets its workspace's file keys over mTLS; the first fetch makes
// the key, later fetches return the same one; another workspace's key differs.
func TestDevicesGetTheirWorkspaceFileKeys(t *testing.T) {
	f := newFixture(t)
	svc := itops.New(f.env.DB, f.sealer, f.bundles, nil, nil)
	f.server.SetITOps(svc)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	get := func() protocol.FileKeys {
		t.Helper()
		resp, err := f.client(cert).Get(f.httpsrv.URL + protocol.FileKeysPath)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("file keys = %d %s", resp.StatusCode, b)
		}
		var fk protocol.FileKeys
		if err := json.Unmarshal(b, &fk); err != nil {
			t.Fatal(err)
		}
		return fk
	}
	first := get()
	if len(first.Keys) != 1 || first.Current != first.Keys[0].ID || len(first.Keys[0].Key) != 32 {
		t.Fatalf("keys = %+v", first)
	}
	if again := get(); again.Current != first.Current {
		t.Fatal("the key changed between fetches")
	}
	other := f.env.NewTenant(t, "other-filekeys")
	keys, err := svc.FileKeys(t.Context(), other.ID)
	if err != nil || keys[0].ID == first.Current {
		t.Fatalf("another workspace shares the key: %v", err)
	}
	if resp, err := f.client().Get(f.httpsrv.URL + protocol.FileKeysPath); err == nil && resp.StatusCode == http.StatusOK {
		t.Fatal("keys served without a client certificate")
	}
}
