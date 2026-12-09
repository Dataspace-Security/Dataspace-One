package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func quarantineCmd(t *testing.T, priv ed25519.PrivateKey, device, id, action string) json.RawMessage {
	t.Helper()
	g, err := protocol.SignQuarantineGrant(protocol.QuarantineGrant{
		DeviceID: device, QuarantineID: id, Action: action, IssuedAt: time.Now(),
	}, func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(protocol.QuarantinePayload{Grant: g})
	return raw
}

// The agent releases a vault entry only under a grant signed with the key
// it pinned, for this device; a forged or misdirected one moves nothing.
func TestQuarantineCommandNeedsThePinnedKey(t *testing.T) {
	a, priv, _ := opsAgent(t)
	v, err := openVault(a.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.vault = v
	path := filepath.Join(t.TempDir(), "payroll.xlsx")
	if err := os.WriteFile(path, []byte("salary data"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := v.Quarantine(path, "p", "x")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	_, forged, _ := ed25519.GenerateKey(nil)
	if res := a.answerQuarantine(ctx, quarantineCmd(t, forged, opsDevice, e.ID, protocol.QuarantineRelease)); res.Error == "" {
		t.Fatal("a forged grant was obeyed")
	}
	if res := a.answerQuarantine(ctx, quarantineCmd(t, priv, "another-device", e.ID, protocol.QuarantineRelease)); res.Error == "" {
		t.Fatal("a grant for another device was obeyed")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file came back without a valid grant")
	}
	res := a.answerQuarantine(ctx, quarantineCmd(t, priv, opsDevice, e.ID, protocol.QuarantineRelease))
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if b, _ := os.ReadFile(path); string(b) != "salary data" {
		t.Fatalf("released %q", b)
	}
	if res := a.answerQuarantine(ctx, quarantineCmd(t, priv, opsDevice, e.ID, protocol.QuarantineDelete)); !strings.Contains(res.Error, "no such") {
		t.Fatalf("second action on a gone entry: %+v", res)
	}
	if _, n := v.Size(); n != 0 {
		t.Fatal("vault not empty")
	}
}
