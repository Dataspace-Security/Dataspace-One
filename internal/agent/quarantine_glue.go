package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"crypto/ed25519"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/agent/quarantine"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// openVault opens the quarantine vault in the data directory, under the
// spool's key: the agent's own key for data it holds at rest.
func openVault(dataDir string) (*quarantine.Vault, error) {
	key, err := config.SpoolKey(dataDir)
	if err != nil {
		return nil, err
	}
	return quarantine.Open(filepath.Join(dataDir, "quarantine"), key)
}

// quarantineNote is left where a quarantined file was.
func quarantineNote(e quarantine.Entry, message string) string {
	msg := fmt.Sprintf("This file was moved to quarantine by your organisation's data protection policy.\n\n"+
		"Original: %s\nWhen: %s\nReference: %s\n\nAsk your IT or security team to release it if you need it.\n",
		e.OriginalPath, e.QuarantinedAt.Format("2006-01-02 15:04 MST"), e.ID)
	if message != "" {
		msg += "\n" + message + "\n"
	}
	return msg
}

// shouldQuarantine is a result whose file the agent moves into the vault:
// a quarantine verdict that enforcement applied, on a local file.
func (a *Agent) shouldQuarantine(result decision.Result) bool {
	if a.vault == nil || !result.Applied {
		return false
	}
	// A saved screenshot cannot be un-taken; Block takes the file away,
	// into the vault where an administrator can release it.
	blockedCapture := result.Verdict == policy.Block && result.Event.Channel == "screenshot"
	if result.Verdict != policy.Quarantine && !blockedCapture {
		return false
	}
	// A print job's path is its document name, which on Windows can be the
	// printed file's full path. Quarantine on print cancels the job; it does
	// not take away the document the person printed from.
	if result.Event.Channel == "print" {
		return false
	}
	p := result.Event.Object.Path
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// quarantineAndRecord moves the file, then spools the event naming the vault
// entry (or why the move failed: the operation was blocked either way). Run
// off the decision path, so a large file never holds the answer the kernel
// or the browser is waiting for.
func (a *Agent) quarantineAndRecord(result decision.Result, what string) {
	e, err := a.vault.Quarantine(result.Event.Object.Path, result.Event.Verdict.PolicyID, "")
	if err == nil {
		_ = os.WriteFile(e.OriginalPath+quarantine.NoteSuffix, []byte(quarantineNote(e, result.Message)), 0o644) // #nosec G306 -- the note left for the file's owner to read
		result.Event.Verdict.QuarantineID = e.ID
		a.log.Info("quarantined a file", "path", e.OriginalPath, "id", e.ID)
	} else {
		result.Event.Verdict.QuarantineError = err.Error()
		a.log.Warn("could not quarantine a file; it was still blocked", "path", result.Event.Object.Path, "err", err)
	}
	if err := a.spool.Append(result.Event); err != nil {
		a.dropped.Add(1)
		a.log.Warn("could not spool an event", "kind", what, "err", err)
	}
}

// answerQuarantine releases or deletes a vault entry under a grant signed
// with the tenant key the agent pinned at enrolment.
func (a *Agent) answerQuarantine(_ context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.QuarantinePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed quarantine payload"}
	}
	g, err := p.Grant.Open(ed25519.PublicKey(a.id.BundleSigningKey), a.id.DeviceID)
	if err != nil {
		return protocol.CommandResult{Error: "the quarantine grant does not verify under the pinned key"}
	}
	if a.vault == nil {
		return protocol.CommandResult{Error: "this agent has no quarantine vault"}
	}
	var e quarantine.Entry
	switch g.Action {
	case protocol.QuarantineRelease:
		e, err = a.vault.Release(g.QuarantineID)
	case protocol.QuarantineDelete:
		e, err = a.vault.Delete(g.QuarantineID)
	}
	if errors.Is(err, os.ErrNotExist) {
		return protocol.CommandResult{Error: "no such quarantined file on this device"}
	}
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	out, _ := json.Marshal(map[string]any{"action": g.Action, "original_path": e.OriginalPath, "sha256": e.SHA256})
	return protocol.CommandResult{Result: out}
}

func openVaultOrNil(dataDir string, log interface{ Warn(string, ...any) }) *quarantine.Vault {
	if dataDir == "" {
		return nil
	}
	v, err := openVault(dataDir)
	if err != nil {
		log.Warn("quarantine vault unavailable; quarantine verdicts will block without moving the file", "err", err)
		return nil
	}
	return v
}
