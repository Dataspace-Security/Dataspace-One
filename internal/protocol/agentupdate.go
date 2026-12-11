package protocol

import "time"

// AgentUpdatePurpose is the first field of every signed update descriptor.
// The tenant's bundle signing key signs policy as well; a purpose that the
// agent checks means a signature over one kind of document can never be
// passed off as the other.
const AgentUpdatePurpose = "dssone-agent-update/v1"

// AgentUpdateDescriptor is what the control plane signs when an agent update
// starts or is rolled back: which version, and the SHA-256 of every
// platform's file. The agent verifies it under the bundle signing key it
// pinned at enrolment, then checks the file it downloads against the sum in
// here, so neither the transport nor the server that serves the bytes is
// trusted on its own.
type AgentUpdateDescriptor struct {
	Purpose  string `json:"purpose"`
	TenantID string `json:"tenant_id"`
	Version  string `json:"version"`
	// Rollback marks an explicit roll back: the one case in which an agent
	// accepts a version older than its own.
	Rollback bool `json:"rollback"`
	// Seq is this tenant's strictly-increasing sequence number for the update
	// or rollback, assigned when the control plane records it and signed here
	// so a device cannot be shown a stale or replayed offer. The agent acts
	// on offers in seq order and refuses any it has already passed: a
	// lower-or-equal seq is out of order and is dropped rather than rolled
	// backwards. Zero on descriptors signed before the column existed.
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// Files maps a release file name (dssone-agent-<os>-<arch>[.exe], and
	// the release's installer packages: dssone-agent_<v>-<n>_<arch>.deb,
	// dssone-agent-<v>-<n>.<arch>.rpm, DataspaceOneAgent-<x64|arm64>.msi,
	// DataspaceOneAgent-<v>.pkg) to its lowercase hex SHA-256. An agent
	// installed from a package takes its package; every other agent takes
	// its binary. A rollback may carry none, when the server no
	// longer has the old release: an agent that kept the previous binary
	// restores it from disk.
	Files map[string]string `json:"files"`
}

// AgentUpdate rides on the heartbeat response when the device's ring has
// been reached by an agent version other than the one it reported running.
type AgentUpdate struct {
	Version  string `json:"version"`
	Rollback bool   `json:"rollback,omitempty"`
	// Descriptor is the exact JSON the control plane signed, and Signature
	// is Ed25519 over it.
	Descriptor []byte `json:"descriptor"`
	Signature  []byte `json:"signature"`
}

// Agent update states, as a device reports them in AgentUpdateStatus.
const (
	// UpdateDownloading: fetching and verifying the new binary.
	UpdateDownloading = "downloading"
	// UpdateInstalling: an agent installed from a package (.deb, .rpm, .msi,
	// .pkg) has handed the verified package of the new version to the
	// platform's installer, which runs outside the agent's service and
	// restarts it. The next word is from the new version, or "failed" with
	// the installer's reason while the old one keeps running.
	UpdateInstalling = "installing"
	// UpdateRestarting: the new binary is in place and the agent is exiting
	// so the service manager starts it. The last word from the old binary.
	UpdateRestarting = "restarting"
	// UpdateConfirming: the new binary is running and has not yet proved it
	// stays up; the previous one is kept to fall back to.
	UpdateConfirming = "confirming"
	// UpdateUpdated: the new binary has stayed up and checked in.
	UpdateUpdated = "updated"
	// UpdateFailed: the update did not happen or did not hold. Detail says
	// why, including "the new binary did not stay up and the previous one
	// was restored".
	UpdateFailed = "failed"
	// UpdateRefused: this install does not update itself (a per-user
	// install, an -insecure agent, one not run by a service manager, or an
	// offer to downgrade that is not a rollback).
	UpdateRefused = "refused"
	// UpdateManaged: reported by agents released before package installs
	// updated themselves (UpdateInstalling): installed by the system's
	// package manager and not updated by itself. Kept so the control plane
	// still understands such an agent; a current one never reports it.
	UpdateManaged = "managed"
)

// AgentUpdateStatus is a device's report of its self-update, on every
// heartbeat once it has been offered one.
type AgentUpdateStatus struct {
	State string `json:"state"`
	// Target is the version the state is about.
	Target string `json:"target,omitempty"`
	// Previous is the version the agent ran before Target.
	Previous string    `json:"previous,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	At       time.Time `json:"at"`
}
