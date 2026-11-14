package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/protocol"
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
// after the signed ticket, payload hash, approval and entitlement have all
// been checked; absent or unverified anything, it installs nothing and returns
// an error.

// CommandEngine performs single-shot install / uninstall / status for one
// package, dispatched from a command rather than a server check-in.
//
// It holds the OS Platform integration, a logger and the Trust it verifies
// tickets against; it deliberately does NOT embed the patcher's standalone
// server client (enroll/check-in/report), because the DLP agent delivers
// commands over its own channel and must not stand up a second distribution
// channel.
type CommandEngine struct {
	plat  Platform
	log   *slog.Logger
	trust Trust
	// mgr is the two-phase manager that stages and installs. Nil (a device with
	// no manager) means every verified ticket still ends in ErrNotStaged:
	// nothing installs without the staged flow.
	mgr *Manager
}

// SetManager attaches the two-phase manager. Call it before commands are
// answered.
func (e *CommandEngine) SetManager(m *Manager) { e.mgr = m }

// NewCommandEngine builds a command-driven engine over a Platform. The Platform
// is the per-OS integration (NativePlatform on a real host); it must not reach
// the network. The Trust carries the patch signing keys pinned at enrollment,
// this device's identity and the entitlement gate; with no pinned key every
// install is refused.
func NewCommandEngine(plat Platform, log *slog.Logger, tr Trust) *CommandEngine {
	if log == nil {
		log = slog.Default()
	}
	return &CommandEngine{plat: plat, log: log, trust: tr}
}

// ErrUnverifiedPatch is returned by InstallOne/UninstallOne when the fail-safe
// preconditions (a signed ticket, payload hash, approval and entitlement) are
// not all present and verifiable. The caller must install nothing and report
// this as a command error. Every typed verification failure in ticket.go wraps
// it.
var ErrUnverifiedPatch = errors.New("patch engine: refusing to apply an unverified/unapproved/un-entitled patch")

// ErrTicketMismatch is returned when a ticket verifies but authorises a
// different package or operation than the command asked for. It wraps
// ErrUnverifiedPatch: a validly signed ticket for something else is no
// authorisation for this.
var ErrTicketMismatch = fmt.Errorf("%w: ticket does not authorise this package/operation", ErrUnverifiedPatch)

// ErrNotStaged is returned after a ticket verified but the verified install
// body is not reached from this entry point: the install runs only from the
// staged-install flow, never directly from the command that delivers the
// assignment. It does NOT wrap ErrUnverifiedPatch (the ticket was fine); the
// point is that nothing is installed here.
var ErrNotStaged = errors.New("patch engine: ticket verified but the package is not staged; install runs only from the staged-install flow")

// verify checks the ticket and that it authorises exactly this package and
// operation. Any failure returns a failed Report carrying the reason.
func (e *CommandEngine) verify(p patchtypes.Assignment, st protocol.SignedPatchTicket, op string) (patchtypes.Report, error) {
	fail := func(err error) (patchtypes.Report, error) {
		e.log.Warn("patch "+op+" refused", "package", p.PackageID, "kb", p.KB, "reason", err)
		return patchtypes.Report{
			DeploymentID: p.DeploymentID,
			PackageID:    p.PackageID,
			State:        "failed",
			ExitCode:     -1,
			Detail:       err.Error(),
		}, err
	}

	tk, _, err := e.trust.VerifyTicket(st)
	if err != nil {
		return fail(err)
	}
	if tk.PackageID != p.PackageID || tk.Operation != op {
		return fail(ErrTicketMismatch)
	}
	return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID}, nil
}

// Stage accepts an assignment: it verifies the signed ticket (for an install or
// a rollback), creates the staging directory in state "assigned", persists it
// and returns immediately. The download and the install happen later, in the
// manager. Nothing is installed here.
func (e *CommandEngine) Stage(ctx context.Context, p patchtypes.Assignment, st protocol.SignedPatchTicket) (patchtypes.Report, error) {
	_ = ctx
	tk, _, err := e.trust.VerifyTicket(st)
	if err != nil {
		e.log.Warn("patch assignment refused", "package", p.PackageID, "reason", err)
		return patchtypes.Report{DeploymentID: p.DeploymentID, PackageID: p.PackageID, State: "failed", ExitCode: -1, Detail: err.Error()}, err
	}
	if tk.PackageID != p.PackageID {
		e.log.Warn("patch assignment refused", "package", p.PackageID, "reason", ErrTicketMismatch)
		return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: p.PackageID, State: "failed", ExitCode: -1, Detail: ErrTicketMismatch.Error()}, ErrTicketMismatch
	}
	if e.mgr == nil {
		return patchtypes.Report{DeploymentID: tk.DeploymentID, PackageID: tk.PackageID, State: "failed", ExitCode: -1, Detail: ErrNotStaged.Error()}, ErrNotStaged
	}
	return e.mgr.Accept(st)
}

// InstallOne installs a package that is already staged, FAIL-SAFE, as an
// administrator-style command.
//
// The signed ticket is verified first (VerifyTicket: pinned key, signature,
// tenant+device binding, validity window, hash binding, approval, entitlement)
// and must authorise this package for "install". Any failure installs nothing
// and returns a failed Report plus the typed error. It then hands over to the
// manager, which re-verifies, re-hashes the staged file and runs preflight. A
// package that was never staged is not installed: ErrNotStaged.
func (e *CommandEngine) InstallOne(ctx context.Context, p patchtypes.Assignment, st protocol.SignedPatchTicket) (patchtypes.Report, error) {
	return e.installStagedFromTicket(ctx, p, st, protocol.PatchOpInstall)
}

// UninstallOne removes a single package, FAIL-SAFE. A removal is the "rollback"
// operation of the install engine and needs a verified ticket whose operation
// is "rollback", exactly as an install needs one for "install"; it is never
// derived from bare identifiers. As with InstallOne, a rollback that was not
// staged first is not run.
func (e *CommandEngine) UninstallOne(ctx context.Context, p patchtypes.Assignment, st protocol.SignedPatchTicket) (patchtypes.Report, error) {
	return e.installStagedFromTicket(ctx, p, st, protocol.PatchOpRollback)
}

func (e *CommandEngine) installStagedFromTicket(ctx context.Context, p patchtypes.Assignment, st protocol.SignedPatchTicket, op string) (patchtypes.Report, error) {
	rep, err := e.verify(p, st, op)
	if err != nil {
		return rep, err
	}
	if e.mgr == nil {
		rep.State, rep.ExitCode, rep.Detail = "failed", -1, ErrNotStaged.Error()
		return rep, ErrNotStaged
	}
	return e.mgr.InstallStaged(ctx, rep.DeploymentID, rep.PackageID, "", false)
}

// InstallStaged runs the administrator trigger (the install_staged command) for
// the named staged assignment. The manager re-verifies the ticket it holds, so
// the command itself carries no authority: a forged or stale command installs
// nothing.
func (e *CommandEngine) InstallStaged(ctx context.Context, deploymentID, packageID, triggerID string, ignoreWindow bool) (patchtypes.Report, error) {
	if e.mgr == nil {
		return patchtypes.Report{DeploymentID: deploymentID, PackageID: packageID, State: "failed", ExitCode: -1, Detail: ErrNotStaged.Error()}, ErrNotStaged
	}
	return e.mgr.InstallStaged(ctx, deploymentID, packageID, triggerID, ignoreWindow)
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
