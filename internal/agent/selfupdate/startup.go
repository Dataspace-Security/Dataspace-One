package selfupdate

import (
	"fmt"
	"log/slog"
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
