package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// commandLoop long-polls for operator commands and answers each one.
//
// Errors from Commands are treated the same way policyLoop treats a failed
// poll -- back off and retry -- except ErrUnauthorized, which stops the loop
// the same way it stops every other sync loop: re-enrollment needs an
// operator, and hammering a control plane that has already rejected this
// certificate helps nobody.
func (a *Agent) commandLoop(ctx context.Context) {
	backoff := newBackoff()
	var cursor time.Time

	for {
		if ctx.Err() != nil {
			return
		}

		batch, err := a.api().Commands(ctx, cursor)
		switch {
		case errors.Is(err, client.ErrUnauthorized):
			a.log.Error("control plane rejected our certificate; re-enrollment required")
			return
		case err != nil:
			wait := backoff.next()
			a.log.Debug("command poll failed", "err", err, "retry_in", wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		backoff.reset()
		cursor = batch.Cursor

		for _, cmd := range batch.Commands {
			a.answerCommand(ctx, cmd)
		}
	}
}

// answerCommand dispatches one command and posts its result. Never returns
// an error to the caller: a command this agent cannot answer is reported
// back as an error result, not dropped silently and not something that
// stops the loop -- the same "one bad input must not take the channel down"
// rule handle() already applies to file content.
func (a *Agent) answerCommand(ctx context.Context, cmd protocol.Command) {
	defer func() {
		if v := recover(); v != nil {
			a.crashes.Add(1)
			a.log.Error("command handling panicked", "command_id", cmd.ID, "kind", cmd.Kind, "panic", v)
			_ = a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Error: "internal error"})
		}
	}()

	result := protocol.CommandResult{}
	switch cmd.Kind {
	case protocol.CommandKindQuery:
		result = a.answerQuery(cmd.Payload)
	case protocol.CommandKindLabel:
		result = a.answerLabel(cmd.Payload)
	default:
		result.Error = "unsupported command kind: " + cmd.Kind
	}

	if err := a.api().PostCommandResult(ctx, cmd.ID, result); err != nil {
		a.log.Debug("could not post command result", "command_id", cmd.ID, "err", err)
	}
}

func (a *Agent) answerQuery(payload json.RawMessage) protocol.CommandResult {
	var q protocol.QueryPayload
	if err := json.Unmarshal(payload, &q); err != nil {
		return protocol.CommandResult{Error: "malformed query payload"}
	}

	switch q.Table {
	case "device_info":
		return a.answerDeviceInfo()
	default:
		return protocol.CommandResult{Error: "unknown table: " + q.Table}
	}
}

func (a *Agent) answerDeviceInfo() protocol.CommandResult {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}

	info := protocol.DeviceInfoResult{
		Hostname:      hostname,
		OS:            runtime.GOOS,
		AgentVersion:  a.loop.Version(),
		Mode:          string(a.cfg.Mode),
		BundleVersion: a.cache.Version(),
		UptimeSeconds: int64(time.Since(a.started).Seconds()),
	}
	body, err := json.Marshal(info)
	if err != nil {
		// Nothing above can fail to marshal; if it somehow did, the operator
		// gets a clear reason rather than a silently empty answer.
		return protocol.CommandResult{Error: "could not encode device_info"}
	}
	return protocol.CommandResult{Result: body}
}

// answerLabel writes or clears a label floor on this device's own
// filesystem -- the same write dsctl label set/clear performs from a
// terminal here, dispatched from the console instead. Trusts Path the way
// it trusts any operator-issued command: the control plane that can push a
// policy bundle this agent blocks or redacts on can already do far more
// than write a ten-byte sidecar file next to one path it names.
func (a *Agent) answerLabel(payload json.RawMessage) protocol.CommandResult {
	var p protocol.LabelPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed label payload"}
	}
	if p.Path == "" {
		return protocol.CommandResult{Error: "path is required"}
	}

	res := protocol.LabelResult{Path: p.Path}
	if p.Label == "" {
		if err := detection.ClearLabelFloor(p.Path); err != nil {
			return protocol.CommandResult{Error: err.Error()}
		}
		res.Cleared = true
	} else {
		var custom []detection.Label
		if a.cache != nil {
			if b := a.cache.Bundle(); b != nil {
				custom = b.Labels
			}
		}
		label, ok := detection.ParseLabelNameIn(custom, p.Label)
		if !ok {
			return protocol.CommandResult{Error: fmt.Sprintf(
				"%q is not one of this tenant's labels (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, "+
					"or a custom one configured for this tenant)", p.Label)}
		}
		if err := detection.SetLabelFloor(p.Path, label); err != nil {
			return protocol.CommandResult{Error: err.Error()}
		}
		res.Label = label.Name
	}

	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode label result"}
	}
	return protocol.CommandResult{Result: body}
}
