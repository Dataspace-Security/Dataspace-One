package insights

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Risk-based remediation (PRD Part H, P3 item 3).
//
// Rules read risk signals and write proposals. Writing a proposal is an R1
// draft: it changes nothing anywhere. A proposal for an R3 or R4 action is
// submitted to the approval engine (internal/server/approvalflow) as an
// automation-action request, decided under the workspace's policy for that
// type, and even approved it runs nothing by itself: a person applies it
// through the action's own page, which keeps that page's permission and
// step-up checks. The table's check constraint holds the line too: an R3
// or R4 proposal cannot be marked approved or applied without the request
// that approved it (migration 0620).
//
// The rules:
//
//	kev_internet_facing   a known-exploited patch is missing on an
//	                      internet-facing device -> propose an emergency
//	                      deployment to those devices first (R3)
//	repeated_usb_exfil    a device recorded RepeatedUSBThreshold or more USB
//	                      copies of restricted data in seven days while a USB
//	                      exception is in force on it -> propose revoking the
//	                      exception, so the device is back under the policy's
//	                      USB rule (read-only, where that is the rule) (R3)

// Rule names.
const (
	RuleKEVInternetFacing = "kev_internet_facing"
	RuleRepeatedUSBExfil  = "repeated_usb_exfil"
	RuleOptimization      = "optimization"
)

// Actions a proposal can name.
const (
	ActionEmergencyRing    = "patch.emergency_ring"
	ActionRevokeException  = "exception.revoke"
	ActionMaintenanceWin   = "patch.maintenance_window"
	ActionRelayAssign      = "patch.relay_assign"
	RepeatedUSBThreshold   = 3
	emergencyRecoveryPlan  = "Pause or halt the deployment from Patches; later rings wait for promotion. Each package's declared recovery method (uninstall or rollback) undoes an install on a device."
	revokeRecoveryPlan     = "A person on the device can ask for a new exception, and an administrator can grant one from Requests; nothing on the device is deleted."
	defaultDraftRecovery   = "Undo the change from the page it was made on."
	maxHostsInProposalText = 10
)

// ActionRisk is the risk level of a proposal action. An action this list
// does not know is R4, the most guarded, until someone decides otherwise.
func ActionRisk(action string) string {
	switch action {
	case ActionEmergencyRing, ActionRevokeException, ActionRelayAssign:
		return "R3"
	case ActionMaintenanceWin:
		return "R2"
	}
	return "R4"
}

// ActionLabel is an action as the console names it.
func ActionLabel(action string) string {
	switch action {
	case ActionEmergencyRing:
		return "Emergency deployment, internet-facing devices first"
	case ActionRevokeException:
		return "Revoke the device's USB exception"
	case ActionMaintenanceWin:
		return "Set a maintenance window"
	case ActionRelayAssign:
		return "Choose a patch relay"
	}
	return action
}

// RemediationInput is what the rules read.
type RemediationInput struct {
	Priorities []PriorityRow
	USB        map[uuid.UUID]int // restricted USB copies per device, 7 days
	Grants     []store.ActiveGrant
	Devices    map[uuid.UUID]store.InsightDevice
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// ProposeRemediations evaluates the rules.
func ProposeRemediations(in RemediationInput) []store.RemediationProposal {
	var out []store.RemediationProposal
	for _, r := range in.Priorities {
		if !r.KEV || r.Exposure.InternetFacing == 0 {
			continue
		}
		hosts := r.InternetFacingHosts
		out = append(out, store.RemediationProposal{
			Rule: RuleKEVInternetFacing, Action: ActionEmergencyRing, RiskLevel: ActionRisk(ActionEmergencyRing),
			Title: fmt.Sprintf("Emergency deployment of %s to %d internet-facing device(s)", r.Title, r.Exposure.InternetFacing),
			Detail: mustJSON(map[string]any{
				"package_id": r.PackageID, "kev_due": r.KEVDue, "cves": r.CVEs,
				"internet_facing": r.Exposure.InternetFacing, "missing": r.Missing, "hosts": hosts,
				"priority": r.Score,
				"signal": fmt.Sprintf("Known exploited (CISA KEV%s) and missing on internet-facing devices: %s.",
					dueText(r.KEVDue), strings.Join(firstN(hosts, maxHostsInProposalText), ", ")),
			}),
			TargetKind: "package", TargetID: r.PackageID, TargetLabel: r.Title,
			RecoveryPlan: emergencyRecoveryPlan,
			DedupeKey:    RuleKEVInternetFacing + "|" + r.PackageID,
		})
	}
	devIDs := make([]uuid.UUID, 0, len(in.USB))
	for id := range in.USB {
		devIDs = append(devIDs, id)
	}
	sort.Slice(devIDs, func(i, j int) bool { return devIDs[i].String() < devIDs[j].String() })
	for _, id := range devIDs {
		n := in.USB[id]
		if n < RepeatedUSBThreshold {
			continue
		}
		host := in.Devices[id].Hostname
		if host == "" {
			host = id.String()
		}
		for _, g := range in.Grants {
			if g.DeviceID != id || (g.Channel != "" && g.Channel != "usb") {
				continue
			}
			out = append(out, store.RemediationProposal{
				Rule: RuleRepeatedUSBExfil, Action: ActionRevokeException, RiskLevel: ActionRisk(ActionRevokeException),
				Title: fmt.Sprintf("Revoke the USB exception on %s after %d restricted copies to USB", host, n),
				Detail: mustJSON(map[string]any{
					"device_id": id.String(), "grant_id": g.ID.String(), "policy_name": g.PolicyName,
					"usb_copies_7d": n, "expires_at": g.ExpiresAt,
					"signal": fmt.Sprintf("%d copies of restricted data to USB in seven days while an exception for %q is in force. "+
						"An indicator for review; revoking returns the device to the policy's own USB rule.", n, g.PolicyName),
				}),
				TargetKind: "exception_grant", TargetID: g.ID.String(), TargetLabel: host,
				RecoveryPlan: revokeRecoveryPlan,
				DedupeKey:    RuleRepeatedUSBExfil + "|" + g.ID.String(),
			})
		}
	}
	return out
}

func dueText(due string) string {
	if due == "" {
		return ""
	}
	return ", CISA due " + due
}

// DraftProposal turns a recommendation's draft into a proposal.
func DraftProposal(f store.InsightFinding, d Draft) store.RemediationProposal {
	rec := d.Recovery
	if rec == "" {
		rec = defaultDraftRecovery
	}
	risk := ActionRisk(d.Action)
	if d.RiskLevel != "" && riskRank(d.RiskLevel) > riskRank(risk) {
		risk = d.RiskLevel // a draft may only be more guarded than its action
	}
	return store.RemediationProposal{
		Rule: RuleOptimization, Action: d.Action, RiskLevel: risk, Title: d.Title,
		Detail: mustJSON(map[string]any{"finding_id": f.ID.String(), "finding": f.Title, "params": d.Params,
			"signal": f.Title}),
		TargetKind: d.TargetKind, TargetID: d.TargetID, TargetLabel: f.SubjectLabel,
		RecoveryPlan: rec,
		DedupeKey:    RuleOptimization + "|" + f.ID.String(),
	}
}

func riskRank(r string) int {
	switch r {
	case "R0":
		return 0
	case "R1":
		return 1
	case "R2":
		return 2
	case "R3":
		return 3
	case "R4":
		return 4
	}
	return 4
}

// NeedsApproval reports whether a proposal at this level must be approved
// through the approval engine before anyone may apply it (Rule 14).
func NeedsApproval(risk string) bool { return riskRank(risk) >= 3 }
