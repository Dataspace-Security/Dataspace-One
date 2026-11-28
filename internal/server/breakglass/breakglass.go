// Package breakglass is time-boxed, reason-required, auto-expiring elevation
// for a user who is already signed in.
//
// It is NOT the SSO recovery session (tenancy.Principal.BreakGlass): that is a
// way to sign in when the identity provider is broken. This adds permission
// for at most two hours to someone who can already sign in.
//
// The rules:
//
//   - a reason of at least MinReasonLen characters, kept on the grant and in
//     the audit row;
//   - at most MaxDuration, and no extension: a second window needs a second
//     request with its own reason, and while one is live a request is refused;
//   - an auditor can never hold one;
//   - what a grant adds is decided in internal/server/rbac.Effective (the admin
//     set minus rbac.manage, approval.configure and break-glass administration),
//     so a grant cannot extend itself, change who is privileged, or reconfigure
//     approvals;
//   - the grant row and its audit entry commit in one transaction;
//   - expiry is a SQL comparison on every read (ActiveGrant). The sweeper only
//     writes the audit row for the end and alerts; stopping it cannot leave a
//     grant alive;
//   - the session is time-boxed: a grant lasts at most MaxDuration, and the
//     owner may tighten it per workspace with breakglass_max_minutes
//     (0131's tenant_identity_settings, 30..120, default 120). It only ever
//     shortens a window, so the schema's two-hour ceiling still holds;
//   - while the owner's two-person rule is on (0131's
//     tenant_identity_settings.breakglass_two_person), the activation is
//     queued as a change request (change_approvals' 'breakglass.activate'):
//     a second, different, step-up-proven owner or administrator approves
//     it before anything elevates anyone, and every owner and administrator
//     is told at the request and again at the activation. A queued request
//     is itself time-boxed by 0083's 24-hour expiry window.
//
// An activation is never silent: webhook, an in-app notification (and email,
// through notify's preferences) for every owner and administrator, a Warn log
// line and a deployment-wide counter with no tenant label.
package breakglass

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Policy constants.
const (
	MaxDuration     = 2 * time.Hour
	DefaultDuration = 30 * time.Minute
	MinReasonLen    = 15
	// SweepInterval is how often the expiry sweep runs.
	SweepInterval = time.Minute

	// ActivationsMetric counts activations across the deployment. No labels:
	// per-tenant numbers do not belong on /metrics (see internal/server/metrics).
	ActivationsMetric = "breakglass_activations_total"

	sweepBatch = 200
)

// Errors a caller maps to HTTP statuses.
var (
	ErrReasonTooShort = errors.New("breakglass: a reason of at least 15 characters is required")
	// ErrTooLong means a requested window is past the ceiling the caller
	// passed. The default message names 120, the schema's two-hour ceiling;
	// a caller that wraps it with the tenant's own limit says so.
	ErrTooLong       = errors.New("breakglass: a grant lasts at most 120 minutes")
	ErrBadDuration   = errors.New("breakglass: minutes must be positive")
	ErrAuditor       = errors.New("breakglass: an auditor cannot hold elevated access")
	ErrAlreadyActive = errors.New("breakglass: you already hold a live grant; it cannot be extended")
	ErrNotAllowed    = errors.New("breakglass: you may only end your own grant")
	ErrNotFound      = store.ErrBreakGlassNotFound
	ErrNotLive       = store.ErrBreakGlassNotLive
)

// ValidateMinutes checks a requested window against a cap: 0 means "the
// default" and is always OK; 1..cap is OK; more is the ErrTooLong sentinel
// named with the cap; negative is bad.
func ValidateMinutes(minutes, cap int) error {
	switch {
	case minutes < 0:
		return ErrBadDuration
	case minutes > cap:
		return fmt.Errorf("%w: this workspace caps a grant at %d minutes", ErrTooLong, cap)
	}
	return nil
}

// Options configure a Service. Everything is optional.
type Options struct {
	Webhooks *webhooks.Service
	Notify   *notify.Service
	Metrics  *metrics.Registry
	Log      *slog.Logger
	// Now is the clock; tests inject one to pass expires_at.
	Now func() time.Time
}

// Service is the elevation workflow.
type Service struct {
	db       *store.DB
	webhooks *webhooks.Service
	notify   *notify.Service
	reg      *metrics.Registry
	log      *slog.Logger
	now      func() time.Time
}

// New builds a Service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{db: db, webhooks: opt.Webhooks, notify: opt.Notify, reg: opt.Metrics, log: opt.Log, now: opt.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

func detail(m map[string]any) json.RawMessage {
	b, _ := json.Marshal(m)
	return b
}

// Activate grants p elevated access for minutes (0 means DefaultDuration),
// never more than the workspace's cap. The caller has already checked
// breakglass.request.
func (s *Service) Activate(ctx context.Context, p tenancy.Principal, reason string, minutes int, ip string) (store.BreakGlassGrant, error) {
	if p.Role == "auditor" {
		return store.BreakGlassGrant{}, ErrAuditor
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < MinReasonLen {
		return store.BreakGlassGrant{}, ErrReasonTooShort
	}
	settings, err := s.db.IdentitySettingsFor(ctx, p.TenantID)
	if err != nil {
		return store.BreakGlassGrant{}, err
	}
	limit := settings.BreakglassMaxMinutes
	if limit == 0 {
		limit = int(MaxDuration / time.Minute)
	}
	if err := ValidateMinutes(minutes, limit); err != nil {
		return store.BreakGlassGrant{}, err
	}
	d := DefaultDuration
	switch {
	case minutes > 0:
		d = time.Duration(minutes) * time.Minute
	case DefaultDuration > time.Duration(limit)*time.Minute:
		d = time.Duration(limit) * time.Minute
	}

	now := s.now()
	g := store.BreakGlassGrant{
		TenantID: p.TenantID, ID: store.NewID(), UserID: p.UserID, UserEmail: p.Email,
		Reason: reason, RequestedAt: now, ExpiresAt: now.Add(d), ClientIP: ip,
	}
	uid := p.UserID
	err = s.db.ActivateBreakGlass(ctx, g, store.AuditEntry{
		TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
		Action: "break_glass.activate", TargetType: "break_glass", TargetID: g.ID.String(),
		Detail: detail(map[string]any{"reason": reason, "expires_at": g.ExpiresAt, "ip": ip}),
	})
	switch {
	case errors.Is(err, store.ErrBreakGlassActive):
		return store.BreakGlassGrant{}, ErrAlreadyActive
	case err != nil:
		return store.BreakGlassGrant{}, err
	}

	s.Activated(ctx, p.TenantID, g)
	return g, nil
}

// Now is the clock the service hands out; tests inject it through Options.Now
// and the approval executor calls it so a grant's expiry follows the same
// clock the reads of it do.
func (s *Service) Now() time.Time {
	return s.now()
}

// Activated is the outside-world alarm a live grant raises: the webhook, the
// owner and admin notifications, the counter and the Warn line. The direct
// path (Activate) and the approval's commit (api.registerBreakGlassExecutor)
// both end here, so an elevation never goes unannounced whichever way it
// took effect.
func (s *Service) Activated(ctx context.Context, tenantID uuid.UUID, g store.BreakGlassGrant) {
	s.reg.Counter(ActivationsMetric, "Break-glass elevations activated.", nil, 1)
	s.log.Warn("break-glass elevation activated",
		"tenant", tenantID, "grant", g.ID, "user", g.UserEmail, "expires_at", g.ExpiresAt, "ip", g.ClientIP)
	s.alert(ctx, tenantID, webhooks.EventBreakglassActivated, notify.BreakglassActivated, g,
		"Break-glass access started",
		fmt.Sprintf("%s took elevated access until %s UTC. The reason is in the audit log.",
			g.UserEmail, g.ExpiresAt.UTC().Format("15:04")),
		map[string]any{"grant_id": g.ID.String(), "user": g.UserEmail, "expires_at": g.ExpiresAt})
}

// RequestedAlert tells every owner and administrator that a break-glass
// elevation is waiting for their decision: while the two-person rule is on,
// nobody is elevated until the second person approves, and that second person
// has to be told the first person is asking. Fire-and-forget like alert();
// the pending request's audit row is the record, this is the nudge.
func (s *Service) RequestedAlert(ctx context.Context, tenantID uuid.UUID, requestedBy, approvalID string) {
	owners, err := s.db.PrivilegedUserIDs(ctx, tenantID)
	if err != nil {
		s.log.Warn("break-glass: could not list owners to tell of the request", "err", err)
		return
	}
	for _, id := range owners {
		id := id
		s.notify.Emit(ctx, tenantID, notify.BreakglassRequested, notify.Payload{
			Title: "Break-glass elevation requested",
			Body: requestedBy + " requested elevated access; it takes effect only when a " +
				"second, different, step-up-proven owner or admin approves the change request.",
			Link: "/change-approvals", Recipient: &id,
		})
	}
}

// ActiveGrant implements api.ElevationChecker: the id of the user's live
// grant, decided by a SQL comparison against the clock on every call. A read
// error is "no grant" -- elevation only ever adds permission, so failing to
// find one fails towards less access.
func (s *Service) ActiveGrant(ctx context.Context, tenantID, userID uuid.UUID) (uuid.UUID, bool) {
	g, err := s.db.ActiveBreakGlass(ctx, tenantID, userID, s.now())
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("break-glass lookup failed; treating as no grant", "err", err)
		}
		return uuid.Nil, false
	}
	return g.ID, true
}

// Revoke ends a live grant now. The holder may end their own; ending someone
// else's needs mayRevokeOthers (breakglass.revoke, checked by the caller).
func (s *Service) Revoke(ctx context.Context, p tenancy.Principal, id uuid.UUID, why string, mayRevokeOthers bool) (store.BreakGlassGrant, error) {
	cur, err := s.db.GetBreakGlass(ctx, p.TenantID, id)
	if err != nil {
		return store.BreakGlassGrant{}, err
	}
	if cur.UserID != p.UserID && !mayRevokeOthers {
		return store.BreakGlassGrant{}, ErrNotAllowed
	}
	why = strings.TrimSpace(why)
	uid := p.UserID
	g, err := s.db.RevokeBreakGlass(ctx, p.TenantID, id, p.UserID, why, s.now(), store.AuditEntry{
		TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
		Action: "break_glass.revoke", TargetType: "break_glass", TargetID: id.String(),
		Detail: detail(map[string]any{"holder": cur.UserEmail, "holder_id": cur.UserID.String(), "why": why}),
	})
	if err != nil {
		return store.BreakGlassGrant{}, err
	}
	s.alert(ctx, p.TenantID, webhooks.EventBreakglassEnded, notify.BreakglassEnded, g,
		"Break-glass access ended",
		fmt.Sprintf("%s's elevated access was revoked by %s.", g.UserEmail, p.Email),
		map[string]any{"grant_id": g.ID.String(), "user": g.UserEmail, "how": "revoked", "ended_by": p.Email})
	return g, nil
}

// SweepExpired audits and announces the end of every grant that ran out. It
// never decides whether a grant is live (reads do), so it is safe on every
// replica: the audit write is guarded by ended_audited under a row lock, and a
// second pass finds nothing. It returns how many ends this call recorded.
func (s *Service) SweepExpired(ctx context.Context, now time.Time) (int, error) {
	due, err := s.db.ExpiredBreakGlassIDs(ctx, now, sweepBatch)
	if err != nil {
		return 0, err
	}
	n := 0
	var firstErr error
	for _, d := range due {
		g, done, err := s.db.AuditExpiredBreakGlass(ctx, d.TenantID, d.ID, now, store.AuditEntry{
			TenantID: d.TenantID, ActorEmail: "system",
			Action: "break_glass.expire", TargetType: "break_glass", TargetID: d.ID.String(),
			Detail: detail(map[string]any{"swept_at": now}),
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			s.log.Error("break-glass expiry audit failed", "grant", d.ID, "err", err)
			continue
		}
		if !done {
			continue
		}
		n++
		s.alert(ctx, g.TenantID, webhooks.EventBreakglassEnded, notify.BreakglassEnded, g,
			"Break-glass access ended",
			fmt.Sprintf("%s's elevated access expired.", g.UserEmail),
			map[string]any{"grant_id": g.ID.String(), "user": g.UserEmail, "how": "expired"})
	}
	return n, firstErr
}

// Run sweeps until ctx ends, once at start and then every SweepInterval.
// Safe on every replica.
func (s *Service) Run(ctx context.Context, reg *metrics.Registry) {
	pass := func() {
		_, err := s.SweepExpired(ctx, s.now())
		reg.WorkerPass("breakglass_expiry", err)
		if err != nil {
			s.log.Warn("break-glass expiry sweep failed", "err", err)
		}
	}
	pass()
	t := time.NewTicker(SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// alert tells the outside world and every owner. Best effort and never
// returns an error: the audit row is the record, this is the nudge.
func (s *Service) alert(ctx context.Context, tenantID uuid.UUID, event string, kind notify.Kind, g store.BreakGlassGrant, title, body string, data map[string]any) {
	data["link"] = s.webhooks.Link("/break-glass")
	s.webhooks.Emit(ctx, tenantID, event, data)

	owners, err := s.db.PrivilegedUserIDs(ctx, tenantID)
	if err != nil {
		s.log.Warn("break-glass: could not list owners to notify", "err", err)
		return
	}
	for _, id := range owners {
		id := id
		s.notify.Emit(ctx, tenantID, kind, notify.Payload{
			Title: title, Body: body, Link: "/break-glass", Recipient: &id,
		})
	}
}
