package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/isolation"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// removeInstalledAgent takes the agent off this machine. Tests replace it;
// the default removes the service or the per-user install.
var removeInstalledAgent = defaultRemoveInstalledAgent

// answerRemoveAgent handles a console request to uninstall this agent.
// The command arrived on the agent's authenticated channel, so it is the
// authorisation. A person at the keyboard still needs the uninstall code.
func (a *Agent) answerRemoveAgent(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.RemoveAgentPayload
	if err := json.Unmarshal(payload, &p); err != nil || strings.TrimSpace(p.Reason) == "" {
		return protocol.CommandResult{Error: "a reason is required"}
	}
	reason := strings.TrimSpace(p.Reason)
	if err := removeInstalledAgent(a.cfg.UserMode, a.cfg.DataDir); err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	detail := "removed from the console: " + reason
	if len(detail) > 500 {
		detail = detail[:500]
	}
	a.reportRemoved(ctx, detail)
	body, _ := json.Marshal(map[string]bool{"removed": true})
	return protocol.CommandResult{Result: body}
}

func (a *Agent) reportRemoved(ctx context.Context, detail string) {
	now := time.Now().UTC()
	_ = tamper.WriteTombstone(a.cfg.DataDir, tamper.Tombstone{UninstalledAt: now, Detail: detail})
	api := a.api()
	if api == nil {
		return
	}
	_ = api.ReportTamper(ctx, protocol.TamperReport{
		Kind: protocol.TamperUninstallAuthorized, Detail: detail, OccurredAt: now,
	})
}

func defaultRemoveInstalledAgent(userMode bool, dataDir string) error {
	if err := service.Harden(false); err != nil && !errors.Is(err, service.ErrHardeningUnsupported) {
		return fmt.Errorf("could not lift service protection: %w. On this machine run: dssone-agent uninstall", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// Isolation rules outlive the process. Take them out while this process
	// can still run the firewall tools.
	_ = isolation.RemoveAll(ctx, runtime.GOOS, nil, nil, nil)
	if userMode {
		if err := service.UninstallUser(dataDir); err != nil {
			return fmt.Errorf("could not remove the per-user agent: %w. On this machine run: dssone-agent uninstall -user", err)
		}
		return nil
	}
	if err := service.Uninstall(); err != nil {
		return fmt.Errorf("could not remove the agent service: %w. On this machine run: dssone-agent uninstall", err)
	}
	return nil
}
