package maintenance

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// StrictRepeatSweepInterval is how often justified overrides are counted for
// stricter-on-repeat. A minute: the block is worth having before the user's
// next attempt, and the count is one indexed query per tenant that has the
// feature on.
const StrictRepeatSweepInterval = time.Minute

// EscalationHistory is how long an ended block stays listed before it is
// deleted.
const EscalationHistory = 7 * 24 * time.Hour

// OverrideRefresher re-signs what devices are served when overrides change;
// *bundle.Service is the real one.
type OverrideRefresher interface {
	RefreshOverrides(ctx context.Context, tenantID uuid.UUID) (bundle.RefreshResult, error)
}

// RunStrictRepeatSweep opens stricter-on-repeat blocks as thresholds are
// reached, until ctx ends.
//
// Safe on every replica: a block is opened by an atomic upsert
// (store.OpenEscalation) that only one sweep wins, and only the winner
// audits, notifies and refreshes.
func RunStrictRepeatSweep(ctx context.Context, db *store.DB, bundles OverrideRefresher, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(StrictRepeatSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			strictRepeatSweepOnce(ctx, db, bundles, notifier, log, reg, time.Now())
		}
	}
}

func strictRepeatSweepOnce(ctx context.Context, db *store.DB, bundles OverrideRefresher, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry, now time.Time) {
	tenants, err := db.TenantsWithStrictRepeat(ctx)
	if err != nil {
		reg.WorkerPass("strict_repeat", err)
		log.Warn("strict-repeat sweep: list tenants failed", "err", err)
		return
	}
	var firstErr error
	for _, t := range tenants {
		if _, err := SweepTenantStrictRepeat(ctx, db, bundles, notifier, t, now); err != nil {
			log.Warn("strict-repeat sweep failed", "tenant", t, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	reg.WorkerPass("strict_repeat", firstErr)
}

// SweepTenantStrictRepeat opens a block for every (policy, user) pair whose
// justified overrides in the last day reached the tenant's threshold, records
// each in the audit log, tells the tenant's admins, and refreshes the bundles
// so devices pick the block up. It returns the blocks it opened. Exported for
// tests, which drive it with their own clock.
func SweepTenantStrictRepeat(ctx context.Context, db *store.DB, bundles OverrideRefresher, notifier *notify.Service, tenantID uuid.UUID, now time.Time) ([]store.Escalation, error) {
	settings, err := db.AdaptiveSettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !settings.StrictRepeatEnabled {
		return nil, nil
	}
	if _, err := db.PruneEscalations(ctx, tenantID, now.Add(-EscalationHistory)); err != nil {
		return nil, fmt.Errorf("prune escalations: %w", err)
	}

	candidates, err := db.RepeatCandidates(ctx, tenantID, settings.StrictRepeatThreshold, now)
	if err != nil {
		return nil, err
	}
	var opened []store.Escalation
	for _, c := range candidates {
		e, ok, err := db.OpenEscalation(ctx, tenantID, c, now)
		if err != nil {
			return opened, err
		}
		if ok {
			opened = append(opened, e)
		}
	}
	if len(opened) == 0 {
		return nil, nil
	}

	// Devices first: the block is what matters, the paperwork follows.
	var refreshErr error
	if bundles != nil {
		_, refreshErr = bundles.RefreshOverrides(ctx, tenantID)
	}

	for _, e := range opened {
		// No actor: the rule engaged on its own, from events the tenant's
		// devices reported. The user ref is the one those events carry.
		detail, _ := json.Marshal(map[string]any{
			"policy_id": e.PolicyID, "policy_name": e.PolicyName, "user": e.ActorUser,
			"count": e.TriggerCount, "threshold": settings.StrictRepeatThreshold,
			"expires_at": e.ExpiresAt,
		})
		if _, err := db.AppendAudit(ctx, store.AuditEntry{
			TenantID: tenantID, OccurredAt: now, Action: "adaptive.strict_repeat.engaged",
			TargetType: "adaptive_escalation", TargetID: e.ID.String(), Detail: detail,
		}); err != nil {
			return opened, fmt.Errorf("audit escalation: %w", err)
		}
	}
	// The notice names each user the way the tenant's lists do (notify.Who);
	// the audit entry above keeps the recorded reference.
	shown := make([]store.Escalation, len(opened))
	for i, e := range opened {
		e.ActorUser = notifier.Who(ctx, tenantID, e.ActorUser)
		shown[i] = e
	}
	notifyAdmins(ctx, db, notifier, tenantID, strictRepeatNotice(shown, settings.StrictRepeatThreshold))
	return opened, refreshErr
}

// strictRepeatNotice names the rule and the user ref as events already record
// it, and nothing else: no content, no device, no history.
func strictRepeatNotice(opened []store.Escalation, threshold int) notify.Payload {
	const named = 5
	lines := make([]string, 0, named+1)
	for i, e := range opened {
		if i == named {
			lines = append(lines, fmt.Sprintf("and %d more", len(opened)-named))
			break
		}
		lines = append(lines, fmt.Sprintf("%s: %q blocks for 24 hours after %d justified overrides",
			e.ActorUser, policyLabel(e), e.TriggerCount))
	}
	title := fmt.Sprintf("Stricter-on-repeat: %q now blocks %s for 24 hours", policyLabel(opened[0]), opened[0].ActorUser)
	if len(opened) > 1 {
		title = fmt.Sprintf("Stricter-on-repeat engaged for %d users", len(opened))
	}
	lines = append(lines, fmt.Sprintf("Threshold: %d justified overrides of one rule within 24 hours. An admin can lift a block early.", threshold))
	body := ""
	for i, l := range lines {
		if i > 0 {
			body += "\n"
		}
		body += l
	}
	return notify.Payload{Title: title, Body: body, Link: "/adaptive"}
}

func policyLabel(e store.Escalation) string {
	if e.PolicyName != "" {
		return e.PolicyName
	}
	return e.PolicyID.String()
}

// notifyAdmins emits p to each owner and admin, one by one: the catalogue's
// recipients are everyone in the tenant, and this is an admin's decision to
// review.
func notifyAdmins(ctx context.Context, db *store.DB, notifier *notify.Service, tenantID uuid.UUID, p notify.Payload) {
	if notifier == nil {
		return
	}
	users, err := db.ListUsers(ctx, tenantID)
	if err != nil {
		return
	}
	for _, u := range users {
		if u.Disabled || (u.Role != "owner" && u.Role != "admin") {
			continue
		}
		id := u.ID
		p.Recipient = &id
		notifier.Emit(ctx, tenantID, notify.AdaptiveStrictRepeat, p)
	}
}
