package selfupdate

import (
	"fmt"

	"github.com/dataspace-security/dssone/internal/agentversion"
)

// Action is what to do with a verified offer.
type Action int

const (
	// Nothing: already running it, or an earlier attempt rules it out.
	Nothing Action = iota
	// Refuse: this install does not take this offer; reported as refused.
	Refuse
	// Download: fetch, verify and swap in the offered binary.
	Download
	// RestorePrevious: a rollback to the version this agent ran before,
	// whose binary is still on disk.
	RestorePrevious
	// Unavailable: there is no binary for this platform to take.
	Unavailable
	// InstallPackage: fetch and verify the release's installer package
	// (.deb, .rpm, .msi, .pkg) and hand it to the platform's installer,
	// running outside the agent's service. For an agent a package installed;
	// see package.go.
	InstallPackage
)

// Env is what the decision depends on besides the offer.
type Env struct {
	// Running is this binary's version.
	Running string
	// UserMode, Insecure and Supervised describe how the agent is run.
	UserMode   bool
	Insecure   bool
	Supervised bool
	// Package is how the agent was installed: "" for a plain binary, else
	// the package kind (agentversion.PackageDeb, ...).
	Package string
	// ViaPackage is whether this offer is to be taken as the release's
	// package (Offer.File and SHA256 then name the package, not the binary).
	// Always so for a deb or rpm install, whose binary the agent must not
	// replace; for an MSI or pkg install whenever the release has one.
	ViaPackage bool
	// ReadOnlyDir names the executable's directory when the service's
	// sandbox keeps it read-only (an older unit, written before the agent
	// listed its install directory in ReadWritePaths=); empty otherwise.
	ReadOnlyDir string
	State       State
	// HavePrevious is whether the previous binary is still on disk.
	HavePrevious bool
}

// Decision is an Action and, for Refuse, Nothing and Unavailable, why.
type Decision struct {
	Action Action
	Reason string
}

// Decide is whether to take an offer. Pure, so every rule is a table test.
func Decide(o Offer, e Env) Decision {
	if o.Version == e.Running {
		return Decision{Action: Nothing, Reason: "already running " + o.Version}
	}
	// The signed sequence orders every start and rollback the control plane
	// issues. An offer at or below the highest this machine has acted on is
	// a step it is already past: a replayed "roll back to vX", or an old
	// start, must not move it backwards.
	if d, stale := outOfOrder(o, e.State); stale {
		return d
	}
	// How the agent is installed decides first: an install that cannot
	// update itself safely says so whatever it is offered.
	switch {
	case e.UserMode:
		return Decision{Action: Refuse, Reason: "installed for one user without administrator rights; " +
			"it is updated by installing the new version, not by itself"}
	case e.Insecure:
		return Decision{Action: Refuse, Reason: "running with -insecure, so it does not verify the control plane " +
			"and will not take a program from it"}
	case !e.Supervised:
		return Decision{Action: Refuse, Reason: "not running under a service manager, so nothing would " +
			"start the new version after it exits"}
	case e.ReadOnlyDir != "":
		return Decision{Action: Refuse, Reason: "the service keeps " + e.ReadOnlyDir + " read-only " +
			"(ProtectSystem=strict without it in ReadWritePaths=), so the new binary cannot be put in place; " +
			"run `dssone-agent install` again from there to rewrite the unit, after which it updates itself"}
	}
	if e.State.Phase == phasePending {
		return Decision{Action: Nothing, Reason: fmt.Sprintf("still confirming %s", e.State.Target)}
	}
	if !o.Rollback && agentversion.Older(o.Version, e.Running) {
		return Decision{Action: Refuse, Reason: fmt.Sprintf("offered %s, which is older than the running %s, "+
			"and not as a rollback", o.Version, e.Running)}
	}
	if !e.ViaPackage && o.Rollback && e.HavePrevious && e.State.Previous == o.Version &&
		(o.SHA256 == "" || e.State.PreviousSHA256 == "" || o.SHA256 == e.State.PreviousSHA256) {
		return Decision{Action: RestorePrevious}
	}
	if o.SHA256 == "" && SystemPackage(e.Package) {
		return Decision{Action: Unavailable, Reason: fmt.Sprintf("the control plane has no .%s of %s for this machine; "+
			"an agent installed from the .%s is updated with the package, never by replacing its files", e.Package,
			o.Version, e.Package)}
	}
	if o.SHA256 == "" {
		return Decision{Action: Unavailable, Reason: fmt.Sprintf("the control plane has no %s binary of %s", o.File, o.Version)}
	}
	if e.State.abandoned(o.Version, o.SHA256) {
		return Decision{Action: Nothing, Reason: fmt.Sprintf("%s already failed to stay up on this machine", o.Version)}
	}
	if e.ViaPackage {
		return Decision{Action: InstallPackage}
	}
	return Decision{Action: Download}
}

// outOfOrder refuses an offer whose sequence the device has already passed.
// Equal is the offer it last acted on, re-sent by the heartbeat: nothing to
// do, and nothing to report over what it already says (a version that did
// not stay up keeps saying so). Lower is refused and reported. An unsequenced
// offer (seq 0, signed before the control plane numbered them) is accepted
// only by a device that has never acted on a sequenced one.
func outOfOrder(o Offer, st State) (Decision, bool) {
	switch {
	case st.HighestSeq == 0:
		return Decision{}, false
	case o.Seq == st.HighestSeq:
		return Decision{Action: Nothing, Reason: fmt.Sprintf("already acted on update %d", o.Seq)}, true
	case o.Seq < st.HighestSeq:
		return Decision{Action: Refuse, Reason: fmt.Sprintf("offered update %d (%s), but this machine has "+
			"already acted on update %d; an older offer is out of order and is not applied", o.Seq, o.Version,
			st.HighestSeq)}, true
	}
	return Decision{}, false
}
