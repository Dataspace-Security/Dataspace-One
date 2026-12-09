package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Account lifecycle: the billing facts internal/server/tenancy/account.go
// turns into a state, the platform operations that change them, and the
// sweep that advances the dunning clock. See 0056_account_state.sql.

// TenantAccount is the billing-relevant slice of a tenant row.
type TenantAccount struct {
	ID              uuid.UUID
	Slug            string
	Name            string
	Plan            string
	TrialEndsAt     *time.Time
	SuspendedAt     *time.Time
	SuspendedReason string
	PaymentFailedAt *time.Time
	DunningStep     int
	ReadOnlySince   *time.Time
	// OTPFallbackUntil is the break-glass fallback window; see
	// SetOTPFallback.
	OTPFallbackUntil *time.Time
	// PendingPlan is a trial's chosen plan, or a paid plan's scheduled
	// downgrade; billing.EffectivePlan reads it.
	PendingPlan *string
}

// ErrSuspendReason is the one validation SuspendTenant does of its own: the
// reason is shown to owners verbatim by the gate, so it is a closed set.
var ErrSuspendReason = errors.New("store: suspension reason must be non_payment, terms or legal_hold")

const accountColumns = `id, slug, name, plan, trial_ends_at, suspended_at,
	coalesce(suspended_reason, ''), payment_failed_at, dunning_step,
	read_only_since, otp_fallback_until, pending_plan`

func scanAccount(row pgx.Row) (TenantAccount, error) {
	var a TenantAccount
	err := row.Scan(&a.ID, &a.Slug, &a.Name, &a.Plan, &a.TrialEndsAt, &a.SuspendedAt,
		&a.SuspendedReason, &a.PaymentFailedAt, &a.DunningStep, &a.ReadOnlySince,
		&a.OTPFallbackUntil, &a.PendingPlan)
	return a, err
}

// TenantAccount reads the account facts for a tenant already established.
//
// System-scoped: the authentication middleware reads this before any
// handler runs, on every request, for every role -- including ones RLS
// would not let read the tenant row -- and the sweep below has no
// principal at all.
func (db *DB) TenantAccount(ctx context.Context, tenantID uuid.UUID) (TenantAccount, error) {
	var a TenantAccount
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, err = scanAccount(tx.QueryRow(ctx,
			`select `+accountColumns+` from tenants where id = $1 and deleted_at is null`, tenantID))
		return err
	})
	if err != nil {
		return TenantAccount{}, fmt.Errorf("store: tenant account: %w", err)
	}
	return a, nil
}

// TenantAccountBySlug is the same read for the sign-in path, where the
// tenant is named by the slug the user typed and nothing is authenticated
// yet -- the same standing FindUser and OIDCConfigBySlug already have.
func (db *DB) TenantAccountBySlug(ctx context.Context, slug string) (TenantAccount, error) {
	var a TenantAccount
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, err = scanAccount(tx.QueryRow(ctx,
			`select `+accountColumns+` from tenants where slug = $1 and deleted_at is null`, slug))
		return err
	})
	if err != nil {
		return TenantAccount{}, err
	}
	return a, nil
}

// SetTenantPlan records the plan a tenant is on and, for a trial, when it
// ends. A paid plan clears the trial clock: the trial is over because a
// plan was chosen, not because time ran out.
func (db *DB) SetTenantPlan(ctx context.Context, tenantID uuid.UUID, plan string, trialEndsAt *time.Time) error {
	if plan == "" {
		return fmt.Errorf("store: plan cannot be empty")
	}
	if plan != "trial" {
		trialEndsAt = nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`update tenants set plan = $2, trial_ends_at = $3 where id = $1`,
			tenantID, plan, trialEndsAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// SuspendTenant is the platform act. By slug, because the operator naming
// the tenant is not a user of it -- this is the one write path that takes a
// tenant identifier from a request body, and it is guarded by the platform
// token rather than a principal. Idempotent: suspending twice keeps the
// first timestamp, so "suspended on 1 Oct" stays true.
func (db *DB) SuspendTenant(ctx context.Context, slug, reason string, now time.Time) (uuid.UUID, error) {
	switch reason {
	case "non_payment", "terms", "legal_hold":
	default:
		return uuid.Nil, ErrSuspendReason
	}
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update tenants
			set suspended_at = coalesce(suspended_at, $2),
			    suspended_reason = $3,
			    read_only_since = coalesce(read_only_since, $2)
			where slug = $1 and deleted_at is null
			returning id`, slug, now, reason).Scan(&id)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// UnsuspendTenant lifts a suspension. It does not touch the dunning clock:
// a tenant suspended for non-payment whose card still fails is lifted by
// MarkPaymentRecovered, which clears both.
func (db *DB) UnsuspendTenant(ctx context.Context, slug string) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update tenants
			set suspended_at = null, suspended_reason = null,
			    read_only_since = case when payment_failed_at is null then null else read_only_since end
			where slug = $1 and deleted_at is null
			returning id`, slug).Scan(&id)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// MarkPaymentFailed starts the dunning clock, or leaves it running if it
// already is: a second failed retry does not restart the thirty days.
func (db *DB) MarkPaymentFailed(ctx context.Context, slug string, now time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update tenants
			set payment_failed_at = coalesce(payment_failed_at, $2),
			    dunning_step = greatest(dunning_step, 1)
			where slug = $1 and deleted_at is null
			returning id`, slug, now).Scan(&id)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// MarkPaymentFailedFor is MarkPaymentFailed for a caller who holds the
// tenant's id, not its slug: a provider webhook names the tenant by id,
// and the slug is the operator's handle, not the processor's. Same rule --
// the clock starts on the first failure and a retry does not restart it.
func (db *DB) MarkPaymentFailedFor(ctx context.Context, tenantID uuid.UUID, now time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenants
			set payment_failed_at = coalesce(payment_failed_at, $2),
			    dunning_step = greatest(dunning_step, 1)
			where id = $1 and deleted_at is null`, tenantID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// MarkPaymentRecoveredFor is MarkPaymentRecovered for a caller who holds
// the tenant's id. Lifts only the non-payment suspension, the same way the
// slug form does: a legal hold outlives a card that finally worked.
func (db *DB) MarkPaymentRecoveredFor(ctx context.Context, tenantID uuid.UUID) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenants
			set payment_failed_at = null,
			    dunning_step = 0,
			    read_only_since = case when (plan = 'trial' and trial_ends_at <= now()) or plan = 'cancelled'
			                           then read_only_since else null end,
			    suspended_at = case when suspended_reason = 'non_payment' then null else suspended_at end,
			    suspended_reason = case when suspended_reason = 'non_payment' then null else suspended_reason end
			where id = $1 and deleted_at is null`, tenantID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return clearDunningNotices(ctx, tx, tenantID)
	})
}

// MarkPaymentRecovered ends dunning after a successful charge: the clock,
// the step, the read-only mark, and a suspension that was for non-payment
// (and only that one -- a legal hold does not lift because a card worked).
func (db *DB) MarkPaymentRecovered(ctx context.Context, slug string) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			update tenants
			set payment_failed_at = null,
			    dunning_step = 0,
			    read_only_since = case when (plan = 'trial' and trial_ends_at <= now()) or plan = 'cancelled'
			                           then read_only_since else null end,
			    suspended_at = case when suspended_reason = 'non_payment' then null else suspended_at end,
			    suspended_reason = case when suspended_reason = 'non_payment' then null else suspended_reason end
			where slug = $1 and deleted_at is null
			returning id`, slug).Scan(&id); err != nil {
			return err
		}
		return clearDunningNotices(ctx, tx, id)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// clearDunningNotices drops claimed dunning emails so a later failure can
// notify again. The primary key is (tenant, kind) and was never cleared (N6).
func clearDunningNotices(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `select set_config('app.tenant_id', $1, true)`, tenantID.String()); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		delete from account_notices
		where tenant_id = $1 and kind like 'dunning_%'`, tenantID)
	return err
}

// AccountSweepResult is what one pass of AdvanceAccountStates changed.
type AccountSweepResult struct {
	// DunningAdvanced is tenants whose recorded step moved up.
	DunningAdvanced int64
	// ReadOnly is tenants first marked read-only this pass, by either path.
	ReadOnly int64
	// Suspended is tenants suspended for non-payment this pass (day 30).
	Suspended int64
}

// AdvanceAccountStates records where every tenant's dunning clock has got
// to, marks consoles read-only when a trial ends, a subscription is
// cancelled or dunning reaches day 14, and suspends for non-payment at
// day 30.
//
// Cross-tenant and idempotent, like the quarantine sweep: each statement
// only touches rows whose recorded state is behind the clock, so running
// it on every replica is correct rather than duplicated. The state function
// derives the same answer from the clocks alone; what this persists is the
// record -- "step 3 was reached" is what a future email per step keys off,
// and read_only_since is what the gate prints.
func (db *DB) AdvanceAccountStates(ctx context.Context, now time.Time) (AccountSweepResult, error) {
	var res AccountSweepResult
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// The step implied by the clock, in SQL, mirroring tenancy.DunningDays.
		tag, err := tx.Exec(ctx, `
			update tenants set dunning_step = implied.step
			from (
				select id,
				       case when payment_failed_at <= $1::timestamptz - interval '30 days' then 5
				            when payment_failed_at <= $1::timestamptz - interval '14 days' then 4
				            when payment_failed_at <= $1::timestamptz - interval '7 days' then 3
				            when payment_failed_at <= $1::timestamptz - interval '3 days' then 2
				            else 1 end as step
				from tenants
				where payment_failed_at is not null and deleted_at is null
			) implied
			where tenants.id = implied.id and tenants.dunning_step < implied.step`, now)
		if err != nil {
			return err
		}
		res.DunningAdvanced = tag.RowsAffected()

		// The three paths to read-only: dunning day 14, an ended trial, and
		// a subscription the billing sweep marked cancelled at period end.
		tag, err = tx.Exec(ctx, `
			update tenants set read_only_since = $1
			where read_only_since is null and deleted_at is null
			  and (dunning_step >= 4
			       or plan = 'cancelled'
			       or (plan = 'trial' and trial_ends_at is not null and trial_ends_at <= $1::timestamptz))`, now)
		if err != nil {
			return err
		}
		res.ReadOnly = tag.RowsAffected()

		tag, err = tx.Exec(ctx, `
			update tenants set suspended_at = $1, suspended_reason = 'non_payment'
			where suspended_at is null and deleted_at is null and dunning_step >= 5`, now)
		if err != nil {
			return err
		}
		res.Suspended = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return AccountSweepResult{}, fmt.Errorf("store: advance account states: %w", err)
	}
	return res, nil
}

// SetOTPFallback opens (or, with nil, closes) the window in which the
// sign-in page leads with email codes because SSO is known to be broken.
func (db *DB) SetOTPFallback(ctx context.Context, tenantID uuid.UUID, until *time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`update tenants set otp_fallback_until = $2 where id = $1`, tenantID, until)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// ErrNoRecoveryCode is SignInRecoveryCodeHash's answer when the workspace has
// no unspent recovery code -- none was ever minted, or it has been used. The
// caller answers exactly as it would for a wrong code.
var ErrNoRecoveryCode = errors.New("store: no recovery code")

// SetSignInRecoveryCode stores the hash of a freshly minted owner recovery
// (break-glass) code, replacing any earlier one. The code is a workspace
// sign-in setting, not part of either SSO configuration: saving OIDC or SAML
// mints one, and so can an owner directly, so a SAML-only workspace has one
// too. createdBy is the person minting it (uuid.Nil for none).
//
// System-scoped because tenant_signin_recovery, like tenant_oidc, is not
// readable or writable by dlp_app (0116). The legacy tenant_oidc column is
// cleared in the same transaction, so an older code cannot outlive its
// replacement through the fallback in SignInRecoveryCodeHash.
func (db *DB) SetSignInRecoveryCode(ctx context.Context, tenantID, createdBy uuid.UUID, hash []byte) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return setSignInRecoveryCodeTx(ctx, tx, tenantID, createdBy, hash)
	})
}

func setSignInRecoveryCodeTx(ctx context.Context, tx pgx.Tx, tenantID, createdBy uuid.UUID, hash []byte) error {
	var by *uuid.UUID
	if createdBy != uuid.Nil {
		by = &createdBy
	}
	if _, err := tx.Exec(ctx, `
		insert into tenant_signin_recovery (tenant_id, code_hash, created_at, created_by)
		values ($1, $2, now(), $3)
		on conflict (tenant_id) do update
		set code_hash = excluded.code_hash, created_at = excluded.created_at, created_by = excluded.created_by`,
		tenantID, hash, by); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		`update tenant_oidc set recovery_code_hash = null where tenant_id = $1`, tenantID)
	return err
}

// closeOTPFallbackTx is SetOTPFallback(tenant, nil) inside a caller's
// transaction: a sign-in save is what ends a break-glass email fallback.
func closeOTPFallbackTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `update tenants set otp_fallback_until = null where id = $1`, tenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// RecoveryCodeStatus is what the settings page may know about the code:
// whether one is waiting to be used, and when and by whom it was minted.
// Never the hash.
type RecoveryCodeStatus struct {
	Set       bool       `json:"set"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
}

// SignInRecoveryCodeStatus reports whether the workspace holds an unspent
// recovery code. A code carried only in the legacy tenant_oidc column (minted
// by a replica on the previous release) counts, with no date.
func (db *DB) SignInRecoveryCodeStatus(ctx context.Context, tenantID uuid.UUID) (RecoveryCodeStatus, error) {
	var st RecoveryCodeStatus
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select r.created_at, r.created_by, (r.code_hash is not null or o.recovery_code_hash is not null)
			from tenants t
			left join tenant_signin_recovery r on r.tenant_id = t.id
			left join tenant_oidc o on o.tenant_id = t.id
			where t.id = $1`, tenantID).Scan(&st.CreatedAt, &st.CreatedBy, &st.Set)
	})
	if err != nil {
		return RecoveryCodeStatus{}, fmt.Errorf("store: recovery code status: %w", err)
	}
	if !st.Set {
		st.CreatedAt, st.CreatedBy = nil, nil
	}
	return st, nil
}

// SignInRecoveryCodeHash resolves a slug to the tenant and its stored
// recovery hash, whichever SSO the workspace uses. ErrNoRecoveryCode when
// there is none to check.
//
// Falls back to the legacy tenant_oidc column: 0116 copies every code it
// finds there, but a replica still on the previous release during an
// upgrade writes only that column, and a code it has just shown an owner
// must work.
func (db *DB) SignInRecoveryCodeHash(ctx context.Context, slug string) (uuid.UUID, []byte, error) {
	var id uuid.UUID
	var hash []byte
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.id, coalesce(r.code_hash, o.recovery_code_hash)
			from tenants t
			left join tenant_signin_recovery r on r.tenant_id = t.id
			left join tenant_oidc o on o.tenant_id = t.id
			where t.slug = $1 and t.deleted_at is null`, slug).Scan(&id, &hash)
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && len(hash) == 0) {
		return uuid.Nil, nil, ErrNoRecoveryCode
	}
	if err != nil {
		return uuid.Nil, nil, fmt.Errorf("store: recovery code: %w", err)
	}
	return id, hash, nil
}

// BreakGlassSessionLifetime is how long a recovery session lasts: long
// enough to fix an identity provider's certificate, not long enough to be a
// standing bypass of it.
const BreakGlassSessionLifetime = 60 * time.Minute

// CreateBreakGlassSession is CreateSession for the SSO recovery path: a
// shorter lifetime and the break_glass mark the audit log and the fallback
// endpoint read.
func (db *DB) CreateBreakGlassSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time) (Session, string, error) {
	token, hash, err := NewSessionToken()
	if err != nil {
		return Session{}, "", err
	}
	s := Session{
		ID: NewID(), TenantID: tenantID, UserID: userID,
		ExpiresAt: now.Add(BreakGlassSessionLifetime),
	}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into sessions (id, tenant_id, user_id, token_hash, expires_at, user_agent, ip, break_glass, auth_method)
			values ($1, $2, $3, $4, $5, $6, $7, true, 'recovery')
			returning created_at, last_seen_at`,
			s.ID, s.TenantID, s.UserID, hash, s.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64),
		).Scan(&s.CreatedAt, &s.LastSeenAt)
	})
	if err != nil {
		return Session{}, "", fmt.Errorf("store: create break-glass session: %w", err)
	}
	return s, token, nil
}

// ErrRecoveryCodeSpent is RedeemRecoveryCode's answer when the stored hash
// no longer equals the one the caller verified a moment ago: another
// request redeemed the code first, or an SSO save rotated it in between.
// The caller answers exactly as it would for a wrong code.
var ErrRecoveryCodeSpent = errors.New("store: recovery code already used")

// RedeemRecoveryCode is CreateBreakGlassSession with the code spent in the
// same transaction: the stored hash is removed where it still equals
// codeHash, and the session is issued only when that landed. A break-glass
// code is a key to the whole workspace that bypasses the identity provider,
// and a key that keeps working after it has been used once is a standing
// bypass, not a recovery path. Saving the fixed SSO configuration, or an
// owner under Sign-in settings, mints the next one (SetSignInRecoveryCode).
//
// Both places a code can be are spent: the workspace row (0116) and the
// legacy tenant_oidc column SignInRecoveryCodeHash falls back to.
//
// System-scoped because neither table is readable or writable by dlp_app;
// the sessions row is written in that same transaction so a failure between
// the two cannot leave the code spent with no session issued, or the
// reverse.
func (db *DB) RedeemRecoveryCode(ctx context.Context, tenantID, userID uuid.UUID, codeHash []byte, userAgent, ip string, now time.Time) (Session, string, error) {
	token, hash, err := NewSessionToken()
	if err != nil {
		return Session{}, "", err
	}
	s := Session{
		ID: NewID(), TenantID: tenantID, UserID: userID,
		ExpiresAt: now.Add(BreakGlassSessionLifetime),
	}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		spent, err := tx.Exec(ctx, `
			delete from tenant_signin_recovery
			where tenant_id = $1 and code_hash = $2`, tenantID, codeHash)
		if err != nil {
			return err
		}
		legacy, err := tx.Exec(ctx, `
			update tenant_oidc set recovery_code_hash = null
			where tenant_id = $1 and recovery_code_hash = $2`, tenantID, codeHash)
		if err != nil {
			return err
		}
		if spent.RowsAffected()+legacy.RowsAffected() == 0 {
			return ErrRecoveryCodeSpent
		}
		return tx.QueryRow(ctx, `
			insert into sessions (id, tenant_id, user_id, token_hash, expires_at, user_agent, ip, break_glass, auth_method)
			values ($1, $2, $3, $4, $5, $6, $7, true, 'recovery')
			returning created_at, last_seen_at`,
			s.ID, s.TenantID, s.UserID, hash, s.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64),
		).Scan(&s.CreatedAt, &s.LastSeenAt)
	})
	if errors.Is(err, ErrRecoveryCodeSpent) {
		return Session{}, "", err
	}
	if err != nil {
		return Session{}, "", fmt.Errorf("store: redeem recovery code: %w", err)
	}
	return s, token, nil
}

// ErrNotOnTrial: the workspace is on a paid plan; extending a trial would
// take it off the plan it pays for.
var ErrNotOnTrial = errors.New("store: workspace is on a paid plan")

// ErrTrialOpenEnded: the workspace is on a trial with no end date, so there
// is nothing to extend, and giving it one would end an open-ended trial.
var ErrTrialOpenEnded = errors.New("store: trial has no end date")

// ExtendTrial gives a workspace on a trial (or one whose trial ended, or that
// was cancelled) a trial ending days after the later of now and its current
// trial end, and lifts the read-only state an ended trial or a cancellation
// caused. Dunning on a failed payment is left alone. Returns the new end and
// the plan it was on. A platform operator's act (handlePlatformExtendTrial).
func (db *DB) ExtendTrial(ctx context.Context, tenantID uuid.UUID, days int, now time.Time) (time.Time, string, error) {
	var end time.Time
	var was string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select plan from tenants where id = $1 and deleted_at is null for update`, tenantID).Scan(&was); err != nil {
			return err
		}
		if was != "trial" && was != "cancelled" {
			return ErrNotOnTrial
		}
		var open bool
		if err := tx.QueryRow(ctx, `select trial_ends_at is null from tenants where id = $1`, tenantID).Scan(&open); err != nil {
			return err
		}
		if open && was == "trial" {
			return ErrTrialOpenEnded
		}
		// read_only_since stays only where dunning itself made the workspace
		// read-only (step 4 on, the sweeper's rule above); an ended trial's or
		// a cancellation's mark goes.
		return tx.QueryRow(ctx, `
			update tenants
			set plan = 'trial',
			    trial_ends_at = greatest(trial_ends_at, $2) + make_interval(days => $3),
			    read_only_since = case when dunning_step >= 4 then read_only_since else null end
			where id = $1
			returning trial_ends_at`, tenantID, now, days).Scan(&end)
	})
	return end, was, err
}
