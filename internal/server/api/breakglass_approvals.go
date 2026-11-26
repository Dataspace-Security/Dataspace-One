package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// The two-person break-glass rule (0131's breakglass_two_person). While the
// owner has it on, handleActivateBreakGlass queues the request as
// 'breakglass.activate' in change approvals instead of elevating at once;
// this executor is what the second person's approval runs. See
// internal/server/breakglass for the whole rule.
//
// The activation happens in the deciding transaction (Apply): the grant and
// the approval that authorised it commit or roll back together, and if the
// requester got a live grant in the meantime the activation is refused and
// the decision stays pending. The activated alarm (Activates) only fires
// after the approval has really committed -- the grant row is the record,
// the alarm is the nudge, and a nudge failure must not fail the approval.

// breakGlassActivateParams is what an approved breakglass.activate applies:
// the grant's fields, decided by the requester when they asked.
type breakGlassActivateParams struct {
	Reason   string `json:"reason"`
	Minutes  int    `json:"minutes"`
	ClientIP string `json:"client_ip"`
}

// registerBreakGlassExecutor installs the breakglass.activate executor.
// Called from New after s.breakglass is built.
func (s *Server) registerBreakGlassExecutor() {
	s.changes.Register(store.ChangeActionBreakGlassActivate, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var pp breakGlassActivateParams
			if err := json.Unmarshal(raw, &pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			switch {
			case strings.TrimSpace(pp.Reason) == "":
				return fmt.Errorf("%w: a reason is required", changeapproval.ErrInvalidParams)
			case pp.Minutes < 0:
				return fmt.Errorf("%w: minutes must not be negative", changeapproval.ErrInvalidParams)
			case pp.Minutes > int(breakglass.MaxDuration/time.Minute):
				return fmt.Errorf("%w: a grant lasts at most 120 minutes", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			var pp breakGlassActivateParams
			if err := json.Unmarshal(a.Params, &pp); err != nil {
				return err
			}
			// Read outside the deciding tenant transaction: the settings are
			// the cap at decision time, and they only ever shorten a window.
			settings, err := s.db.IdentitySettingsFor(ctx, a.TenantID)
			if err != nil {
				return err
			}
			limit := settings.BreakglassMaxMinutes
			if limit == 0 {
				limit = int(breakglass.MaxDuration / time.Minute)
			}
			minutes := 0
			switch {
			case pp.Minutes > 0:
				minutes = pp.Minutes
				if minutes > limit {
					minutes = limit
				}
			default:
				minutes = int(breakglass.DefaultDuration / time.Minute)
				if minutes > limit {
					minutes = limit
				}
			}
			now := s.breakglass.Now()
			g := store.BreakGlassGrant{
				TenantID: a.TenantID, ID: store.NewID(), UserID: a.RequestedBy,
				UserEmail: a.RequestedByEmail, Reason: pp.Reason,
				RequestedAt: now, ExpiresAt: now.Add(time.Duration(minutes) * time.Minute),
				ClientIP: pp.ClientIP,
			}
			grantDetail, _ := json.Marshal(map[string]any{
				"reason": pp.Reason, "expires_at": g.ExpiresAt, "ip": pp.ClientIP,
				"change_approval": a.ID.String(),
			})
			audit := store.AuditEntry{
				TenantID: a.TenantID, ActorID: &a.RequestedBy, ActorEmail: a.RequestedByEmail,
				Action: "break_glass.activate", TargetType: "break_glass", TargetID: g.ID.String(),
				Detail: grantDetail,
			}
			err = s.db.ActivateBreakGlassTx(ctx, tx, g, audit)
			if errors.Is(err, store.ErrBreakGlassActive) {
				// A live grant the requester has meanwhile: the second
				// person's decision stays pending, and the refusal (409)
				// says why it could not be applied.
				return fmt.Errorf("%w: %v", breakglass.ErrAlreadyActive, err)
			}
			if err != nil {
				return err
			}
			// The approver's own row in the same transaction; the grant's row
			// is audit above.
			return s.txAudit(ctx, tx, approver, "break_glass.activate", "break_glass", g.ID.String(),
				map[string]any{
					"grant_id": g.ID.String(), "requested_by": a.RequestedByEmail,
					"change_approval": a.ID.String(),
				})
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			rows, err := s.db.ListBreakGlass(ctx, a.TenantID, &a.RequestedBy, 10)
			if err != nil {
				s.log.Warn("break-glass: could not list the requester's grants to announce the activation", "err", err)
				return nil
			}
			for _, g := range rows {
				if g.RevokedAt == nil {
					s.breakglass.Activated(ctx, a.TenantID, g)
					break
				}
			}
			return nil
		},
	})
}
