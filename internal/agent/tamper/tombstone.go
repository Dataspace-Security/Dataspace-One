package tamper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The uninstall tombstone: written by an uninstall that passed the code check,
// before the service is removed, so the record that the agent was taken off
// on purpose survives the agent. It is what the control plane is told (as an
// uninstall_authorized tamper report, which sets the device's tombstone
// there); and when the uninstall cannot reach the control plane, it stays
// here unreported for an agent still running from this data directory -- the
// uninstall stopped after the check, or the agent was reinstalled keeping its
// identity -- to deliver on its next heartbeat. -purge deletes it with the
// rest of the state.
const tombstoneFile = "uninstalled.json"

// Tombstone is the persisted record of an authorised uninstall.
type Tombstone struct {
	UninstalledAt time.Time `json:"uninstalled_at"`
	// Generation is the uninstall code generation the code was checked
	// against.
	Generation int    `json:"generation,omitempty"`
	Detail     string `json:"detail,omitempty"`
	// Reported is set once the control plane has accepted it.
	Reported bool `json:"reported"`
}

// Report is the tamper report that carries the tombstone.
func (t Tombstone) Report() protocol.TamperReport {
	return protocol.TamperReport{Kind: protocol.TamperUninstallAuthorized, Detail: t.Detail,
		OccurredAt: t.UninstalledAt, Generation: t.Generation}
}

// WriteTombstone persists t, replacing any earlier one.
func WriteTombstone(dataDir string, t Tombstone) error {
	body, err := json.Marshal(t)
	if err != nil {
		return err
	}
	final := filepath.Join(dataDir, tombstoneFile)
	if err := os.WriteFile(final+".tmp", body, 0o600); err != nil {
		return fmt.Errorf("tamper: write uninstall tombstone: %w", err)
	}
	if err := os.Rename(final+".tmp", final); err != nil {
		_ = os.Remove(final + ".tmp")
		return fmt.Errorf("tamper: write uninstall tombstone: %w", err)
	}
	return nil
}

// ReadTombstone returns the tombstone in dataDir; ok is false when there is
// none.
func ReadTombstone(dataDir string) (t Tombstone, ok bool, err error) {
	body, err := os.ReadFile(filepath.Join(dataDir, tombstoneFile))
	if errors.Is(err, os.ErrNotExist) {
		return Tombstone{}, false, nil
	}
	if err != nil {
		return Tombstone{}, false, err
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return Tombstone{}, false, fmt.Errorf("tamper: uninstall tombstone is unreadable: %w", err)
	}
	return t, true, nil
}

// DeliverTombstone sends an unreported tombstone through send and marks it
// reported. delivered is false, with a nil error, when there is nothing to
// send; a send that fails leaves it unreported for the next try.
func DeliverTombstone(dataDir string, send func(protocol.TamperReport) error) (delivered bool, err error) {
	t, ok, err := ReadTombstone(dataDir)
	if err != nil || !ok || t.Reported {
		return false, err
	}
	if err := send(t.Report()); err != nil {
		return false, err
	}
	t.Reported = true
	return true, WriteTombstone(dataDir, t)
}
