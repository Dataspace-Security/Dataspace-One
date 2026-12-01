package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"sync"

	"github.com/dataspace-security/dssone/internal/agent/scriptrun"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Scripts an administrator runs from the console (CommandKindScript).
//
// A script can take minutes, and the command loop answers one command at a
// time, so a verified job runs off the loop: one script at a time on this
// device, at most maxQueuedScripts waiting behind it, and anything past that
// refused rather than queued without bound. Verification -- the signature,
// the device, the lifetime, the per-user rule, the replay ledger -- happens
// on the loop, before anything is queued, so a job this device will not run
// is answered at once.

// maxQueuedScripts bounds the jobs waiting for the one running.
const maxQueuedScripts = 16

type scriptJobs struct {
	runner *scriptrun.Runner
	// slot is held by the one script running.
	slot chan struct{}

	mu      sync.Mutex
	waiting int
}

func (a *Agent) scriptJobs() *scriptJobs {
	// Only ever called from the command loop's goroutine, so the lazy
	// construction does not race.
	if a.scripts == nil {
		a.scripts = &scriptJobs{
			runner: &scriptrun.Runner{
				DataDir: a.cfg.DataDir, DeviceID: a.id.DeviceID,
				Pinned:   ed25519.PublicKey(a.id.BundleSigningKey),
				UserMode: a.cfg.UserMode,
			},
			slot: make(chan struct{}, 1),
		}
	}
	return a.scripts
}

// startScript verifies a script command and, if it may run here, runs it in
// the background and posts the result when it finishes. A refusal is posted
// at once, as the command's error.
func (a *Agent) startScript(ctx context.Context, cmd protocol.Command) {
	refuse := func(reason string) {
		a.log.Warn("script refused", "command_id", cmd.ID, "reason", reason)
		if err := a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Error: reason}); err != nil {
			a.log.Debug("could not post command result", "command_id", cmd.ID, "err", err)
		}
	}
	// S-01: the tenant's switch, as the signed ops document says it, is the
	// device-side authority. The server already refuses to issue the command
	// when the capability is off; this check is what makes the agent itself
	// fail-safe, the same way remote sessions are refused (remoteConnectOn).
	if !a.scriptExecutionOn(ctx) {
		refuse("script execution is switched off for this organisation")
		return
	}
	jobs := a.scriptJobs()
	job, err := jobs.runner.Open(cmd.Payload)
	if err != nil {
		refuse("script refused: " + err.Error())
		return
	}
	jobs.mu.Lock()
	if jobs.waiting >= maxQueuedScripts {
		jobs.mu.Unlock()
		refuse("script refused: too many scripts are already waiting on this device")
		return
	}
	jobs.waiting++
	jobs.mu.Unlock()

	go func() {
		defer func() {
			if v := recover(); v != nil {
				a.crashes.Add(1)
				a.log.Error("script panicked", "command_id", cmd.ID, "panic", v)
				_ = a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Error: "internal error"})
			}
		}()
		select {
		case jobs.slot <- struct{}{}:
		case <-ctx.Done():
			return
		}
		jobs.mu.Lock()
		jobs.waiting--
		jobs.mu.Unlock()
		defer func() { <-jobs.slot }()

		// Recorded before it runs: a crash part-way through must not run it
		// twice. A job that cannot be recorded does not run.
		if err := jobs.runner.Claim(job); err != nil {
			refuse("script refused: " + err.Error())
			return
		}
		a.log.Info("running script", "command_id", cmd.ID, "run_id", job.RunID, "script", job.Name,
			"version", job.Version, "tier", job.Tier, "mode", job.Mode)
		res := jobs.runner.Run(ctx, job)
		body, err := json.Marshal(res)
		if err != nil {
			refuse("could not encode the script result")
			return
		}
		if err := a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Result: body}); err != nil {
			a.log.Debug("could not post script result", "command_id", cmd.ID, "err", err)
		}
	}()
}
