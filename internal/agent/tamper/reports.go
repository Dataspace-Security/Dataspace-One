package tamper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Reports the uninstall command could not deliver wait here for the running
// agent to send. A refused uninstall leaves the agent running, so the report
// still reaches the console on the next heartbeat even when the person trying
// pulled the network cable first.
const reportsFile = "tamper-reports.json"

// maxQueued bounds the queue: someone looping on a wrong code must not be able
// to fill the disk.
const maxQueued = 50

// QueueReport adds a report to the queue.
func QueueReport(dataDir string, r protocol.TamperReport) error {
	queued, _ := PendingReports(dataDir)
	queued = append(queued, r)
	if len(queued) > maxQueued {
		queued = queued[len(queued)-maxQueued:]
	}
	return writeReports(dataDir, queued)
}

// PendingReports returns the queued reports, oldest first.
func PendingReports(dataDir string) ([]protocol.TamperReport, error) {
	body, err := os.ReadFile(filepath.Join(dataDir, reportsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []protocol.TamperReport
	if err := json.Unmarshal(body, &out); err != nil {
		// A queue that does not parse is dropped rather than wedging delivery
		// for good; the events in it are lost, which is logged by the caller.
		_ = os.Remove(filepath.Join(dataDir, reportsFile))
		return nil, fmt.Errorf("tamper: queued reports are unreadable: %w", err)
	}
	return out, nil
}

// DropReports removes the first n reports, the ones just delivered.
func DropReports(dataDir string, n int) error {
	queued, err := PendingReports(dataDir)
	if err != nil {
		return err
	}
	if n >= len(queued) {
		err := os.Remove(filepath.Join(dataDir, reportsFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return writeReports(dataDir, queued[n:])
}

func writeReports(dataDir string, r []protocol.TamperReport) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	final := filepath.Join(dataDir, reportsFile)
	if err := os.WriteFile(final+".tmp", body, 0o600); err != nil {
		return fmt.Errorf("tamper: queue report: %w", err)
	}
	return os.Rename(final+".tmp", final)
}
