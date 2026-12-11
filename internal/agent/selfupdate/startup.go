package selfupdate

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// StartResult is what OnStart decided.
type StartResult int

const (
	// StartNormal: run the agent.
	StartNormal StartResult = iota
	// StartRestored: the previous binary was put back; exit with
	// RestartExitCode so the service manager starts it.
	StartRestored
)

// OnStart runs before the agent does, every start. While a swapped-in binary
// is still unconfirmed it counts the start, and on the start after MaxStarts
// it restores the previous binary instead.
//
// It is the new binary that does this, so it catches a version that starts
// and then crashes or is killed before it has run ConfirmAfter; a binary that
// cannot start at all is caught before the swap, by running it with
// `version`.
func OnStart(dataDir, exe, running string, renameAside bool, now time.Time, log *slog.Logger) (StartResult, error) {
	if log == nil {
		log = slog.Default()
	}
	removeStaleStaged(exe, log)
	st, err := LoadState(dataDir)
	if err != nil {
		if IsCorruptState(err) {
			// A state.json that does not parse (a write that died halfway)
			// cannot be half-applied: discard it and let the control plane's
			// next offer re-sync the floor. Starting is unaffected.
			log.Warn("agent update state corrupt; discarding it, the next offer re-syncs the sequence",
				"err", err)
			if err := resetCorruptState(dataDir); err != nil {
				log.Warn("could not discard the corrupt agent update state", "err", err)
			}
			return StartNormal, nil
		}
		return StartNormal, err
	}
	if st.Phase != phasePending {
		return StartNormal, nil
	}
	if st.Package != "" {
		return StartNormal, packageStart(dataDir, running, st, now, log)
	}
	if running != st.Target {
		// Not the binary that was swapped in: someone reinstalled by hand,
		// or the swap was undone outside the agent. Nothing to confirm.
		log.Warn("an agent update was pending, but a different version started; forgetting it",
			"pending", st.Target, "running", running)
		st.Phase = phaseNone
		st.Status = protocol.AgentUpdateStatus{}
		return StartNormal, SaveState(dataDir, st)
	}
	if st.Starts < MaxStarts {
		st.Starts++
		st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateConfirming, Target: st.Target,
			Previous: st.Previous, At: now.UTC(),
			Detail: fmt.Sprintf("start %d of %d before it is trusted", st.Starts, MaxStarts)}
		log.Info("updated agent starting", "version", st.Target, "previous", st.Previous, "start", st.Starts)
		return StartNormal, SaveState(dataDir, st)
	}

	p := Paths{Exe: exe}
	st.Phase = phaseFailed
	st.abandon(st.Target, st.TargetSHA256)
	if err := Restore(exe, p.Previous(), p.Failed(), renameAside); err != nil {
		st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateFailed, Target: st.Target,
			Previous: st.Previous, At: now.UTC(),
			Detail: fmt.Sprintf("%s did not stay up after %d starts, and the previous binary could not be restored: %v",
				st.Target, st.Starts, err)}
		log.Error("agent update did not stay up and could not be undone", "version", st.Target, "err", err)
		return StartNormal, SaveState(dataDir, st)
	}
	st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateFailed, Target: st.Target,
		Previous: st.Previous, At: now.UTC(),
		Detail: fmt.Sprintf("%s did not stay up after %d starts; %s was restored", st.Target, st.Starts, st.Previous)}
	log.Error("agent update did not stay up; restored the previous binary",
		"version", st.Target, "restored", st.Previous)
	if err := SaveState(dataDir, st); err != nil {
		return StartRestored, err
	}
	return StartRestored, nil
}

// packageStart is OnStart for an update handed to the system installer
// (package.go). Which version started says how the install went: the target
// is counted and confirmed like a swapped binary; any other version means
// the install did not take, and the installer's own result says why. There
// is no <exe>.prev to put back: a package-installed version that does not
// stay up is reported, and rolled back from the console (which offers the
// earlier version's package).
func packageStart(dataDir, running string, st State, now time.Time, log *slog.Logger) error {
	if st.PackageFile != "" {
		_ = os.Remove(st.PackageFile)
		st.PackageFile = ""
	}
	if running != st.Target {
		j := Job{Kind: st.Package, Package: st.Target, Log: filepath.Join(Dir(dataDir), "install.log"),
			Result: filepath.Join(Dir(dataDir), "install-result")}
		code, done, rerr := readResult(j.Result)
		var detail string
		switch {
		case rerr != nil:
			detail = fmt.Sprintf("the install of %s did not take (%v); %s is still installed", st.Target, rerr, running)
		case done && !installerSucceeded(st.Package, code):
			j.Package = st.Target
			detail = fmt.Sprintf("%s did not install: %s", st.Target, installFailure(j, code))
		case done:
			detail = fmt.Sprintf("the system installer reported success, but %s started rather than %s", running, st.Target)
		default:
			detail = fmt.Sprintf("the install of %s did not finish; %s is still installed", st.Target, running)
		}
		log.Warn("agent package update did not take", "target", st.Target, "running", running, "detail", detail)
		st.Phase = phaseNone
		st.Package = ""
		// Held as a failed attempt is, so a release that does not install
		// here is not tried again at once on every start.
		st.HoldKey, st.HoldUntil = st.Target+"@"+st.TargetSHA256, now.Add(retryAfterFailure).UTC()
		st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateFailed, Target: st.Target,
			Previous: st.Previous, At: now.UTC(), Detail: detail}
		return SaveState(dataDir, st)
	}
	if st.Starts < MaxStarts {
		st.Starts++
		st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateConfirming, Target: st.Target,
			Previous: st.Previous, At: now.UTC(),
			Detail: fmt.Sprintf("start %d of %d before it is trusted", st.Starts, MaxStarts)}
		log.Info("updated agent starting", "version", st.Target, "previous", st.Previous, "start", st.Starts,
			"installed_by", st.Package)
		return SaveState(dataDir, st)
	}
	st.Phase = phaseFailed
	st.abandon(st.Target, st.TargetSHA256)
	st.Status = protocol.AgentUpdateStatus{State: protocol.UpdateFailed, Target: st.Target,
		Previous: st.Previous, At: now.UTC(),
		Detail: fmt.Sprintf("%s did not stay up after %d starts; it was installed from its .%s, so there is no "+
			"earlier binary here to put back: roll the update back from the console", st.Target, st.Starts, st.Package)}
	log.Error("agent package update did not stay up", "version", st.Target)
	return SaveState(dataDir, st)
}

// removeStaleStaged deletes a staged binary left beside exe by an update
// that died between staging and the swap. No update is under way while the
// agent starts, so anything at the staged name is left over.
func removeStaleStaged(exe string, log *slog.Logger) {
	if exe == "" {
		return
	}
	staged := Paths{Exe: exe}.Staged()
	if staged == exe {
		return
	}
	fi, err := os.Lstat(staged)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if err := os.Remove(staged); err != nil {
		log.Warn("could not remove a staged agent binary left by an earlier update", "path", staged, "err", err)
		return
	}
	log.Info("removed a staged agent binary left by an earlier update", "path", staged)
}
