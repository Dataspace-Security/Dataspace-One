package main

import (
	"log/slog"
	"slices"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
)

// checkIdentityMachine compares the machine this agent runs on with the one
// its identity was enrolled on (PRD 32). A VM cloned, or a disk imaged, after
// enrolment carries the original's device id and certificate: both machines
// would report as one device. The copy keeps protecting this machine (a
// refusal would leave it unprotected) and reports itself on every heartbeat
// so the console shows the clone; the fix is to re-enrol the copy.
//
// An identity enrolled before the machine id was recorded, or under an earlier
// form of the id computed on this machine, adopts the current one, so
// upgrading never raises a false clone.
func checkIdentityMachine(dataDir string, id *config.Identity, log *slog.Logger) (copied bool) {
	current, err := collectors.MachineID()
	if err != nil || current == "" {
		return false
	}
	if id.MachineID == "" || slices.Contains(collectors.LegacyMachineIDs(), id.MachineID) {
		// Enrolled before the id was recorded, or under an earlier form of
		// it on this same machine: take the current one.
		id.MachineID = current
		if err := config.SaveIdentity(dataDir, *id); err != nil {
			log.Warn("could not record the machine id on the identity", "err", err)
		}
		return false
	}
	if id.MachineID != current {
		log.Error("this agent's identity was enrolled on another machine: the data directory was copied (a VM clone or disk image). "+
			"It keeps running and reports the copy; remove the identity file and re-enrol this machine",
			"device_id", id.DeviceID, "identity_path", config.IdentityPath(dataDir))
		return true
	}
	return false
}
