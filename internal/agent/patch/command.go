package agent

import (
	"context"
	"errors"
	"log/slog"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// This file is the command-driven entry to the OS install engine, used when the
// engine is folded into cmd/dssone-agent and driven over the DLP long-poll
// command channel (protocol.CommandKindUpdate / CommandKindUninstall /
// CommandKindPatchStatus) instead of the patcher's own check-in protocol.
//
// It is a DISTINCT code path from the DLP decision loop: nothing here reads or
// writes DLP observations, verdicts or spool; it only drives the per-OS
// Platform install/inventory primitives. And it is FAIL-SAFE by construction
// (the opposite of the DLP core, which is fail-open): an install runs only
// after the signed manifest, payload hash, approval and entitlement have all
// been checked; absent or unverified anything, it installs nothing and returns
// an error.

// CommandEngine performs single-shot install / uninstall / status for one
// package, dispatched from a command rather than a server check-in.
//
// It holds only the OS Platform integration and a logger; it deliberately does
// NOT embed the patcher's standalone server client (enroll/check-in/report),
// because the DLP agent delivers commands over its own channel and must not
// stand up a second distribution channel.
type CommandEngine struct {
	plat Platform
	log  *slog.Logger
}

// NewCommandEngine builds a command-driven engine over a Platform. The Platform
// is the per-OS integration (NativePlatform on a real host); it must not reach
// the network.
func NewCommandEngine(plat Platform, log *slog.Logger) *CommandEngine {
	if log == nil {
		log = slog.Default()
	}
	return &CommandEngine{plat: plat, log: log}
}

// ErrUnverifiedPatch is returned by InstallOne/UninstallOne when the fail-safe
// preconditions (a signed manifest reference, payload hash, approval and
// entitlement) are not all present and verifiable from the command payload.
// The caller must install nothing and report this as a command error.
var ErrUnverifiedPatch = errors.New("patch engine: refusing to apply an unverified/unapproved/un-entitled patch")

// InstallOne applies a single package named by the command payload, FAIL-SAFE.
//
// The command payload (protocol.UpdatePayload: package id + optional KB) names
// WHAT to install but carries no signed manifest, no content URL, no payload
// hash and no approval/entitlement proof. Those are exactly the things the
// engine must verify before it writes anything to the machine (the
// sign-what-you-install rule the server-driven path enforces via signedPackage
// + download hash-verify before plat.Install). None of them is available here,
// so InstallOne verifies that it cannot verify and refuses: it installs nothing
// and returns ErrUnverifiedPatch. This is the fail-safe posture ADR-0004 draws
// the line at for the patch side.
//
// When a later phase threads a signed-manifest reference + pinned patch trust
// keys to the agent, this is the single place that gains the verify-then-
// plat.Install body; until then the refusal is the correct behaviour, not a
// stub, because applying an unverified patch is precisely what must never
// happen.
func (e *CommandEngine) InstallOne(ctx context.Context, p patchtypes.Assignment) (patchtypes.Report, error) {
	_ = ctx
	e.log.Warn("patch install refused: no verified signed manifest/approval/entitlement available over the command channel",
		"package", p.PackageID, "kb", p.KB)
	return patchtypes.Report{
		PackageID: p.PackageID,
		State:     "failed",
		ExitCode:  -1,
		Detail:    ErrUnverifiedPatch.Error(),
	}, ErrUnverifiedPatch
}

// UninstallOne removes a single package, FAIL-SAFE. A removal is the
// "rollback" operation of the install engine and, like an install, the
// server-driven path only performs it against a verified signed package
// (signedPackage runs before rollback). The command payload carries no such
// manifest, so UninstallOne refuses rather than running an unverified removal.
func (e *CommandEngine) UninstallOne(ctx context.Context, p patchtypes.Assignment) (patchtypes.Report, error) {
	_ = ctx
	e.log.Warn("patch uninstall refused: no verified signed manifest/approval/entitlement available over the command channel",
		"package", p.PackageID, "kb", p.KB)
	return patchtypes.Report{
		PackageID: p.PackageID,
		State:     "failed",
		ExitCode:  -1,
		Detail:    ErrUnverifiedPatch.Error(),
	}, ErrUnverifiedPatch
}

// Status reports the current per-package install state from the LOCAL
// inventory. It needs no trust material (it reads what the OS already has
// installed, not what a server asserts), so unlike install/uninstall it returns
// real data over the command channel. The caller maps this onto the protocol's
// PatchStatusResult.
func (e *CommandEngine) Status(ctx context.Context) ([]patchtypes.InventoryItem, bool, error) {
	_ = ctx
	if e.plat == nil {
		return nil, false, errors.New("patch engine: no platform integration")
	}
	return e.plat.Inventory()
}
