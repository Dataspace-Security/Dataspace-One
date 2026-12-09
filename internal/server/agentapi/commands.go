package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// commandPollTimeout bounds how long a /commands request is held open.
//
// Thirty seconds, not policy's five minutes: an operator watching a live
// query is staring at a spinner, and this is the latency an offline device
// costs them before the console gives up and says so -- not the latency
// budget a background sync loop can absorb without anyone noticing.
const commandPollTimeout = 30 * time.Second

// SetCommandPollTimeout overrides how long a /commands request is held open,
// the same override handlePolicy's SetPollTimeout gives tests and
// load-balancer-constrained deployments.
func (s *Server) SetCommandPollTimeout(d time.Duration) {
	if d > 0 {
		s.commandPollTimeout = d
	}
}

func (s *Server) commandPollFor() time.Duration {
	if s.commandPollTimeout > 0 {
		return s.commandPollTimeout
	}
	return commandPollTimeout
}

// handleCommands is the agent's long-poll for pending operator commands.
//
// Same shape as handlePolicy: check once, hold the connection on the shared
// notifier if there is nothing yet, check once more if woken, and answer
// either way once the timeout is reached. Unlike policy's 204, an empty
// result here is a 200 with an empty list and an advanced cursor -- the
// agent needs the cursor even when nothing arrived, or it would re-ask about
// a window this poll already checked and found empty.
func (s *Server) handleCommands(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.commands == nil {
		writeError(w, http.StatusServiceUnavailable, "commands are not configured")
		return
	}

	since := parseSince(r.URL.Query().Get("since"))

	if sent := s.tryServeCommands(w, r, device, since); sent {
		return
	}

	if woke := s.commands.Pending().Wait(r.Context(), device.TenantID, device.DeviceID, s.commandPollFor()); woke {
		if sent := s.tryServeCommands(w, r, device, since); sent {
			return
		}
	}

	writeJSON(w, http.StatusOK, protocol.CommandBatch{Cursor: time.Now().UTC(),
		Enforcement: s.enforcementSwitch(r.Context(), device.TenantID)})
}

func parseSince(raw string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{} // a fresh agent's first poll: everything ever queued
	}
	return t
}

func (s *Server) tryServeCommands(w http.ResponseWriter, r *http.Request, device tenancy.Device, since time.Time) bool {
	cmds, err := s.db.PendingCommands(r.Context(), device.TenantID, device.DeviceID, since)
	if err != nil {
		s.log.Error("read pending commands", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return true
	}
	if len(cmds) == 0 {
		return false
	}

	batch := protocol.CommandBatch{
		Commands:    make([]protocol.Command, 0, len(cmds)),
		Cursor:      time.Now().UTC(),
		Enforcement: s.enforcementSwitch(r.Context(), device.TenantID),
	}
	for _, c := range cmds {
		if c.Kind == protocol.CommandKindRemoteSession && s.withholdRemoteCommand(r, device, c.Payload) {
			// Remote connect is off: the grant is never handed over. The
			// command is answered here so a later poll does not offer it
			// again.
			if err := s.db.CompleteCommand(r.Context(), device.TenantID, device.DeviceID, c.ID, nil,
				"remote connect is switched off for this workspace"); err != nil && !errors.Is(err, store.ErrCommandNotFound) {
				s.log.Error("withhold remote session command", "err", err, "device_id", device.DeviceID)
			}
			continue
		}
		batch.Commands = append(batch.Commands, protocol.Command{
			ID: c.ID.String(), Kind: c.Kind, Payload: c.Payload, CreatedAt: c.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, batch)
	return true
}

// handleCommandResult records a device's answer to one command.
//
// The device comes from the certificate, never the URL path or the body --
// CompleteCommand's (tenant, device, id) scope is what makes a forged id
// affect nothing rather than let one device answer, or wipe, another's
// command.
func (s *Server) handleCommandResult(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.commands == nil {
		writeError(w, http.StatusServiceUnavailable, "commands are not configured")
		return
	}

	commandID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed command id")
		return
	}

	var result protocol.CommandResult
	if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(result.Result) > 0 && result.Error != "" {
		writeError(w, http.StatusBadRequest, "a result carries an answer or an error, never both")
		return
	}

	err = s.db.CompleteCommand(r.Context(), device.TenantID, device.DeviceID, commandID,
		result.Result, result.Error)
	switch {
	case err == nil:
		s.commands.Results().Notify(commandID)
		// A script command's answer settles its run target, which keeps the
		// output under the workspace's retention; any other command is left
		// alone.
		if _, serr := scripts.RecordCommandResult(r.Context(), s.db, device.TenantID, device.DeviceID, commandID, result); serr != nil {
			s.log.Error("record script result", "err", serr, "device_id", device.DeviceID)
		}
		// A wake, diagnostics or encryption answer settles its request
		// (patch_ops.go); any other command is left alone there.
		s.patchCommandAnswered(r.Context(), device, commandID, result)
		// A refused patch assignment is only ever reported here, as a failed
		// command; tell the patch service so the target says why.
		if result.Error == "" {
			s.retrievalCommandAnswered(r.Context(), device, commandID, result.Result)
		}
		if result.Error != "" {
			// A refused file retrieval likewise: the device says why on the
			// command, and the retrieval should say it too.
			s.retrievalCommandFailed(r.Context(), device, commandID, result.Error)
			if f, ok := s.patch.(PatchAssignmentFailer); ok {
				if ferr := f.FailAssignment(r.Context(), device.TenantID, device.DeviceID, commandID, result.Error); ferr != nil {
					s.log.Error("record refused patch assignment", "err", ferr, "device_id", device.DeviceID)
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrCommandNotFound):
		// Not this device's command, already answered, or does not exist.
		// Never distinguished for the caller: an agent racing its own retry
		// against itself and a hostile guess at another device's command id
		// should look identical from here.
		writeError(w, http.StatusNotFound, "command not found")
	default:
		s.log.Error("complete command", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
