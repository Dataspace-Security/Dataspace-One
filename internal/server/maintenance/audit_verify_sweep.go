package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// ChainAlert is told when a workspace's audit hash chain does not verify.
// Nil means the sweep only logs, which is how it behaved before the alert.
type ChainAlert func(ctx context.Context, tenantID uuid.UUID, detail string)

// AuditVerifySweepInterval is how often the sweep looks for workspaces whose
// audit chain has not been checked for a day.
const AuditVerifySweepInterval = time.Hour

// auditVerifyEvery is how old the newest check may be before the sweep runs
// another: the "nightly" chain check the Audit log's Verified stat reports.
const auditVerifyEvery = 24 * time.Hour

// auditVerifyClaimKind is the notification_claims kind a replica takes before
// checking a workspace's chain on schedule.
const auditVerifyClaimKind = "audit_verify_sweep"

// RunAuditVerifySweep re-checks each workspace's audit hash chain once a day
// and records the outcome (gaps-p8, GC2), so the Audit log can say when the
// chain was last verified even if nobody pressed "Verify chain". Read-only on
// the log itself; replicas racing check each workspace once (a claim).
func RunAuditVerifySweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, alert ChainAlert) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(AuditVerifySweepInterval)
	defer ticker.Stop()
	for {
		AuditVerifySweepOnce(ctx, db, log, reg, time.Now(), alert)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// AuditVerifySweepOnce checks every workspace whose last recorded check is
// older than a day (or that has none). Exported for tests.
func AuditVerifySweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, now time.Time, alert ChainAlert) int {
	tenants, err := db.AllTenantIDs(ctx)
	if err != nil {
		reg.WorkerPass("audit_verify", err)
		log.Warn("audit verify sweep: list tenants failed", "err", err)
		return 0
	}
	var firstErr error
	n := 0
	for _, t := range tenants {
		last, err := db.LastAuditVerification(ctx, t)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if last != nil && now.Sub(last.VerifiedAt) < auditVerifyEvery {
			continue
		}
		// One replica per due check: every replica runs a pass at start,
		// and a full chain scan per workspace on each of them is load at
		// deploy time for duplicate records. The claim names the check it
		// replaces and the day, so a replica that claims and dies leaves
		// the next day's pass free to try again.
		prev := "none"
		if last != nil {
			prev = last.VerifiedAt.UTC().Format(time.RFC3339Nano)
		}
		claimed, err := db.ClaimNotification(ctx, t, auditVerifyClaimKind, prev+"|"+now.UTC().Format("2006-01-02"))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !claimed {
			continue
		}
		v, err := db.VerifyAndRecordAuditChain(ctx, t, "")
		if err != nil && v.Detail == "" {
			log.Warn("audit verify sweep failed", "tenant", t, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !v.Verified {
			log.Error("audit chain does not verify", "tenant", t, "detail", v.Detail)
			if alert != nil {
				alert(ctx, t, v.Detail)
			}
		}
		n++
	}
	reg.WorkerPass("audit_verify", firstErr)
	return n
}
