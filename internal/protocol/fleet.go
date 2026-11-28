package protocol

import "time"

// Fleet facts and commands added for the Device 360, Patches and File
// integrity pages. Everything here is additive: an older agent leaves the
// fields out and the server reads their absence as "not reported by this
// agent version", never as a value.

// DeviceFacts is what an agent knows about the machine it runs on, beyond
// its own health: who uses it, its address, whether its system disk is
// encrypted and how full that disk is. Carried on the heartbeat
// (Heartbeat.Facts); nil from an agent that predates it.
//
// Every field is optional on its own as well: a fact the agent could not
// read this time is left empty rather than guessed, and the server keeps
// the last value it had for PrimaryUser, which is legitimately absent while
// nobody is signed in.
type DeviceFacts struct {
	// CollectedAt is when the agent read these facts, on its own clock.
	CollectedAt time.Time `json:"collected_at"`
	// PrimaryUser is the account signed in at the device's console when the
	// agent looked (DOMAIN\name on Windows, the login name elsewhere).
	// Empty when nobody was signed in or the OS would not say.
	PrimaryUser string `json:"primary_user,omitempty"`
	// IPAddress is the device's primary local address: the first IPv4
	// address of an interface that is up and not a loopback, preferring a
	// private range. Empty when it has none.
	IPAddress string `json:"ip_address,omitempty"`
	// DiskEncryption is DiskEncryptionOn or DiskEncryptionOff for the
	// system disk; empty when the agent could not tell.
	DiskEncryption string `json:"disk_encryption,omitempty"`
	// DiskEncryptionMethod names the technology when DiskEncryption is on:
	// "BitLocker", "FileVault" or "LUKS".
	DiskEncryptionMethod string `json:"disk_encryption_method,omitempty"`
	// DiskFreeBytes and DiskTotalBytes describe the system volume; zero
	// when they could not be read.
	DiskFreeBytes  int64 `json:"disk_free_bytes,omitempty"`
	DiskTotalBytes int64 `json:"disk_total_bytes,omitempty"`
}

// Values of DeviceFacts.DiskEncryption.
const (
	DiskEncryptionOn  = "on"
	DiskEncryptionOff = "off"
)

// CommandKindPatchScan asks the agent to re-inventory now: list installed
// updates and software and send them on its next patch sync and software
// report, instead of waiting for its own schedule. It changes nothing on
// the device. An agent that predates it answers "unsupported command kind",
// which the console reports as such.
const CommandKindPatchScan = "patch_scan"

// PatchScanResult is the agent's answer to CommandKindPatchScan.
type PatchScanResult struct {
	// Patch is true when the patch engine will send a fresh inventory on
	// its next sync; Software when the software lister will send a fresh
	// list. Either may be false on a platform without that engine.
	Patch    bool `json:"patch"`
	Software bool `json:"software"`
}

// FIMWatch is one administrator-chosen watched path with its options, the
// richer form of FIMSettings.ExtraPaths. The server lists every path in
// ExtraPaths as well, so an agent that only knows ExtraPaths still watches
// it (every change kind, hashes only).
type FIMWatch struct {
	Path string `json:"path"`
	// Ops are the change kinds to report: FIMOpCreated, FIMOpModified,
	// FIMOpDeleted, FIMOpPermissions. Empty means all of them.
	Ops []string `json:"ops,omitempty"`
	// ScanSensitive asks the agent to scan a changed or created file for
	// sensitive data on the device and report only the counts.
	ScanSensitive bool `json:"scan_sensitive,omitempty"`
}

// Change-kind names a FIMWatch can select. Modified is reported as the
// FIMChanged kind; permissions as FIMPermissions.
const (
	FIMOpCreated     = "created"
	FIMOpModified    = "modified"
	FIMOpDeleted     = "deleted"
	FIMOpPermissions = "permissions"
)

// FIMPermissions is the FIM change kind for a file whose permissions (mode)
// changed while its content did not. Only agents that know FIMWatch report
// it.
const FIMPermissions = "permissions"

// FIMOpAllowed reports whether a change of kind (FIMChanged, FIMCreated,
// FIMDeleted, FIMPermissions) is selected by ops; empty ops select all.
func FIMOpAllowed(ops []string, kind string) bool {
	if len(ops) == 0 {
		return true
	}
	want := kind
	if kind == FIMChanged {
		want = FIMOpModified
	}
	for _, o := range ops {
		if o == want {
			return true
		}
	}
	return false
}
