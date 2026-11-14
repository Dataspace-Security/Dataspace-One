package ingest

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// severityCache resolves the severity an administrator gave each policy, once
// per policy per batch.
//
// An incident used to derive its severity from the verdict alone (severityFor:
// every block "high"), so the Severity field in the policy editor reached
// nothing -- not the incident, not the alert that follows it. When the event
// names the policy that decided it, that policy's own severity wins.
type severityCache map[uuid.UUID]string

// lookup returns the policy's severity, or "" when the policy is gone or
// cannot be read -- and then severityFor's verdict-based answer stands, so a
// lookup failure never loses an incident, only its finer grading.
func (c severityCache) lookup(ctx context.Context, db *store.DB, tenantID, policyID uuid.UUID) string {
	if sev, ok := c[policyID]; ok {
		return sev
	}
	sev, err := db.PolicySeverity(ctx, tenantID, policyID)
	if err != nil || !validSeverity[sev] {
		sev = ""
	}
	c[policyID] = sev
	return sev
}

var validSeverity = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
