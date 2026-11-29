package tamper

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AutoRotateInterval is how often the schedule sweep looks for workspaces
// whose rotation has come due (gaps-p8, GC5).
const AutoRotateInterval = time.Hour

// AutoRotateOnce rotates every agent secret for each workspace whose
// schedule is due, writing a system audit row for each in the same
// transaction. It returns the workspaces rotated. Exported for tests.
//
// The schedule is the owner's standing decision, taken behind the same
// checks as a rotation by hand (owner, step-up, and a second person when the
// workspace requires one for agent.secrets.rotate), so each scheduled run is
// not asked again.
func (s *Service) AutoRotateOnce(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	if !s.Ready() {
		return nil, nil
	}
	due, err := s.db.AutoRotationsDue(ctx, now)
	if err != nil {
		return nil, err
	}
	var done []uuid.UUID
	for _, d := range due {
		rotated := false
		err := s.db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			// Due is re-checked under the schedule row's lock: another
			// replica may have rotated since the list above was read.
			dueAt, still, err := store.ClaimAutoRotationTx(ctx, tx, d.TenantID, now)
			if err != nil || !still {
				return err
			}
			d.DueAt = dueAt
			sealed, err := s.NewSealedKey(ctx)
			if err != nil {
				return err
			}
			sec, err := store.RotateAgentSecretsTx(ctx, tx, d.TenantID, sealed, nil, now)
			if err != nil {
				return err
			}
			detail, _ := json.Marshal(map[string]any{
				"scope": store.RotateAll, "scheduled": true, "due_at": d.DueAt,
				"code_generation": sec.CodeGeneration, "settings_version": sec.Version,
				"rotated_at": sec.SecretsRotatedAt,
			})
			_, err = s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
				TenantID: d.TenantID, Action: "agent.secrets.rotate", TargetType: "tenant",
				TargetID: d.TenantID.String(), Detail: detail, OccurredAt: now,
			})
			rotated = err == nil
			return err
		})
		if err != nil {
			s.log.Warn("scheduled agent secret rotation failed", "tenant", d.TenantID, "err", err)
			continue
		}
		if rotated {
			done = append(done, d.TenantID)
		}
	}
	return done, nil
}

// RunAutoRotate runs AutoRotateOnce every AutoRotateInterval until ctx ends.
// Safe on every replica: each rotation re-checks the schedule under its row
// lock (store.ClaimAutoRotationTx), so passes racing rotate once per cycle.
func (s *Service) RunAutoRotate(ctx context.Context, log *slog.Logger) {
	if s == nil {
		return
	}
	if log == nil {
		log = s.log
	}
	ticker := time.NewTicker(AutoRotateInterval)
	defer ticker.Stop()
	for {
		if done, err := s.AutoRotateOnce(ctx, s.now()); err != nil {
			log.Warn("agent secret rotation schedule", "err", err)
		} else if len(done) > 0 {
			log.Info("agent secrets rotated on schedule", "workspaces", len(done))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
