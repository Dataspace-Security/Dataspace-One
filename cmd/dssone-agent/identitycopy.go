package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// machineIDFor is this machine's id as enrolment uses it: a VDI desktop in a
// pool is its pool and slot (collectors.VDIMachineID), anything else the
// machine's own id.
func machineIDFor(inst *protocol.Instance) (string, error) {
	if inst != nil && inst.Kind == protocol.InstanceVDI && strings.TrimSpace(inst.Pool) != "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			return "", fmt.Errorf("vdi: cannot read this desktop's name: %v", err)
		}
		return collectors.VDIMachineID(inst.Pool, host), nil
	}
	return collectors.MachineID()
}

// instanceFrom builds the enrolment's instance description from install or
// enroll flags; a Linux machine that is a public cloud VM says so by itself.
func instanceFrom(kind, pool string, nonPersistent bool) (*protocol.Instance, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	pool = strings.TrimSpace(pool)
	if pool != "" && kind == "" {
		kind = protocol.InstanceVDI
	}
	switch kind {
	case "":
		if nonPersistent {
			return nil, fmt.Errorf("-non-persistent is for a VDI desktop; give -vdi-pool too")
		}
		if collectors.IsCloudInstance() {
			return &protocol.Instance{Kind: protocol.InstanceCloud}, nil
		}
		return nil, nil
	case protocol.InstanceVDI:
		if pool == "" {
			return nil, fmt.Errorf("a VDI desktop needs -vdi-pool: its identity is its pool and slot")
		}
		if len([]rune(pool)) > 100 {
			return nil, fmt.Errorf("-vdi-pool is longer than 100 characters")
		}
		return &protocol.Instance{Kind: kind, Pool: pool, NonPersistent: nonPersistent}, nil
	case protocol.InstanceCloud:
		if pool != "" || nonPersistent {
			return nil, fmt.Errorf("-vdi-pool and -non-persistent are for VDI desktops, not cloud instances")
		}
		return &protocol.Instance{Kind: kind}, nil
	}
	return nil, fmt.Errorf("-instance-kind must be vdi or cloud")
}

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
func checkIdentityMachine(dataDir string, inst *protocol.Instance, id *config.Identity, log *slog.Logger) (copied bool) {
	current, err := machineIDFor(inst)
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

// reidentifyCopy asks the control plane for a device of this machine's own,
// using the copied identity as proof (PRD 32), and keeps the new identity only
// once it has been written. On any failure the copy carries on as before --
// protecting the machine and reporting itself -- and tries again at its next
// start.
func reidentifyCopy(cfg config.Config, current config.Identity, log *slog.Logger) (config.Identity, bool) {
	machineID, err := machineIDFor(cfg.Instance)
	if err != nil {
		return current, false
	}
	hostname, _ := os.Hostname()
	api, err := client.New(cfg.ServerURL, current, cfg.InsecureSkipVerify)
	if err != nil {
		log.Warn("cannot ask for a new identity for this copy", "err", err)
		return current, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	next, err := api.Reidentify(ctx, current, client.MachineInfo{
		MachineID: machineID, Hostname: hostname, OS: runtime.GOOS,
		OSVersion: osVersion(), AgentVersion: version, Instance: cfg.Instance,
	})
	if err != nil {
		log.Warn("the control plane did not give this copy its own identity; running as the copy", "err", err)
		return current, false
	}
	if err := config.SaveIdentity(cfg.DataDir, next); err != nil {
		log.Error("could not save this copy's new identity; running as the copy", "err", err)
		return current, false
	}
	forgetOriginalState(cfg.DataDir, log)
	log.Info("this copy now has its own identity", "device_id", next.DeviceID, "copied_from", current.DeviceID)
	return next, true
}

// forgetOriginalState drops what the copy carried over that belongs to the
// original device: its signed settings, which name the original's device id
// and would not verify under the new one (the server sends this device its
// own on the first heartbeat), and its queue of unsent events, which record
// what happened on the original before the copy was made -- the original
// still holds and uploads them, so sending them again here would attribute
// them to the wrong machine twice over.
func forgetOriginalState(dataDir string, log *slog.Logger) {
	if cfg, err := config.LoadFromDataDir(dataDir); err == nil && cfg.SignedSettings != nil {
		cfg.SignedSettings = nil
		if err := config.Save(dataDir, cfg); err != nil {
			log.Warn("could not drop the original's signed settings", "err", err)
		}
	}
	if err := os.RemoveAll(filepath.Join(dataDir, "spool")); err != nil {
		log.Warn("could not clear the original's queued events", "err", err)
	}
}
