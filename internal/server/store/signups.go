package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Self-serve workspace sign-up: the rows behind internal/server/api/signup.go.
//
// Everything here is system-scoped by necessity, the same reasoning
// CreateTenant already gives: there is no tenant to bind to until the
// sign-up completes, and completing it is what makes one.

// SignupLifetime bounds how long an emailed sign-up code is honoured. Longer
// than OTPLifetime: the person has just filled in a form and is opening
// their inbox for the first time, not re-reading one they already have open.
const SignupLifetime = 15 * time.Minute

// MaxSignupAttempts bounds how many wrong codes one sign-up tolerates before
// it is spent and the person starts over -- the same cap MaxOTPAttempts puts
// on a sign-in code, for the same reason.
const MaxSignupAttempts = 5

// TrialLength is how long a self-served workspace runs before a plan has to
// be chosen for real. It is attached to the workspace, starts when the
// workspace is created, and is the same for every member. 15 days.
const TrialLength = 15 * 24 * time.Hour

// TrialSeatLimit is how many devices a trial may enrol; the board promises
// "no card until you enrol the 26th".
const TrialSeatLimit = 25

// ErrSignupInvalid covers every reason a sign-up code does not verify: wrong,
// expired, already used, too many attempts, or no such sign-up. Never
// distinguished for the caller, the same reason ErrOTPInvalid is not.
var ErrSignupInvalid = errors.New("store: sign-up code is invalid or expired")

// ErrSlugTaken is returned when the workspace address a sign-up asked for
// belongs to a tenant by the time the sign-up completes -- a race between
// two people, or one person starting twice. The caller tells them so rather
// than silently handing them a different address.
var ErrSlugTaken = errors.New("store: workspace slug is taken")

// Signup is a workspace sign-up in flight: what the form collected, held
// until the emailed code proves the address is the person's.
type Signup struct {
	ID           uuid.UUID
	Email        string
	Name         string
	OrgName      string
	Slug         string
	Region       string
	Plan         string
	BillingCycle string
	ExpiresAt    time.Time
	CreatedAt    time.Time

	// The in-console "Create workspace" extras (0223, GC12). CopyPoliciesFrom
	// is the workspace whose policy definitions are copied in, switched off
	// and unpublished, once the new workspace exists; CopyRequestedBy is the
	// member there who asked. TestData labels the new workspace.
	CopyPoliciesFrom *uuid.UUID
	CopyRequestedBy  *uuid.UUID
	TestData         bool
}

// SignupResult is what CompleteSignup made: the tenant (with its starting
// dlp entitlement row), its owner, and the owner's first session with the
// cookie value the caller sets once.
type SignupResult struct {
	Signup  Signup
	Tenant  Tenant
	Owner   User
	Session Session
	Token   string
}

// SlugAvailable reports whether no tenant holds the slug. A deleted tenant
// still holds its slug -- tenants.slug is unique over the whole table -- so
// an address once used is never offered to someone else.
func (db *DB) SlugAvailable(ctx context.Context, slug string) (bool, error) {
	var exists bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select exists (select 1 from tenants where slug = $1)`, slug).Scan(&exists)
	})
	if err != nil {
		return false, fmt.Errorf("store: slug available: %w", err)
	}
	return !exists, nil
}

// CreateSignup records a sign-up in flight. Only the hash of the code is
// stored; the caller holds the plaintext just long enough to email it.
func (db *DB) CreateSignup(ctx context.Context, s Signup, codeHash []byte, now time.Time) (Signup, error) {
	s.ID = NewID()
	s.ExpiresAt = now.Add(SignupLifetime)
	s.CreatedAt = now
	if s.BillingCycle == "" {
		s.BillingCycle = "monthly"
	}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into signups (id, email, name, org_name, slug, region, plan, billing_cycle,
			                     code_hash, expires_at, created_at,
			                     copy_policies_from, copy_requested_by, test_data)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
			s.ID, s.Email, s.Name, s.OrgName, s.Slug, s.Region, s.Plan, s.BillingCycle,
			codeHash, s.ExpiresAt, s.CreatedAt, s.CopyPoliciesFrom, s.CopyRequestedBy, s.TestData)
		return err
	})
	if err != nil {
		return Signup{}, fmt.Errorf("store: create signup: %w", err)
	}
	return s, nil
}

// SweepAbandonedSignups deletes sign-ups that expired without being used.
// A consumed row stays: it is what stops the same code from making a second
// workspace.
func (db *DB) SweepAbandonedSignups(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from signups
			where consumed_at is null and expires_at <= $1`, now)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: sweep abandoned sign-ups: %w", err)
	}
	return n, nil
}

// CompleteSignup checks a code against a sign-up and, if it verifies, makes
// the workspace: the tenant, its owner, and the owner's first session, in
// one transaction -- so a failure anywhere leaves no tenant without an
// owner and no owner without a tenant.
//
// A wrong code is counted against the sign-up before the verdict is
// returned, the same way VerifyOTP does it: the increment is committed and
// ErrSignupInvalid is produced afterwards, since returning an error from
// inside the transaction would roll the increment back along with the
// rest. A sign-up that reaches MaxSignupAttempts is spent, and so is one
// that succeeds -- the same code can never make a second workspace.
func (db *DB) CompleteSignup(ctx context.Context, id uuid.UUID, codeHash []byte, userAgent, ip string, now time.Time) (SignupResult, error) {
	var (
		valid  bool
		result SignupResult
	)
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var (
			s          Signup
			storedHash []byte
			consumedAt *time.Time
			attempts   int
		)
		err := tx.QueryRow(ctx, `
			select id, email, name, org_name, slug, region, plan, billing_cycle,
			       code_hash, expires_at, consumed_at, attempts,
			       copy_policies_from, copy_requested_by, test_data
			from signups where id = $1
			for update`, id,
		).Scan(&s.ID, &s.Email, &s.Name, &s.OrgName, &s.Slug, &s.Region, &s.Plan, &s.BillingCycle,
			&storedHash, &s.ExpiresAt, &consumedAt, &attempts,
			&s.CopyPoliciesFrom, &s.CopyRequestedBy, &s.TestData)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // no such sign-up; valid stays false
		}
		if err != nil {
			return err
		}
		if consumedAt != nil || now.After(s.ExpiresAt) || attempts >= MaxSignupAttempts {
			return nil // already spent, expired, or exhausted
		}

		// Constant time, the same reason VerifyOTP gives: comparing a
		// caller-supplied digest with == would leak how many leading bytes
		// matched to a patient attacker timing responses.
		match := subtle.ConstantTimeCompare(storedHash, codeHash) == 1
		spend := match || attempts+1 >= MaxSignupAttempts
		var consumedArg any
		if spend {
			consumedArg = now
		}
		if _, err := tx.Exec(ctx, `
			update signups set attempts = attempts + 1, consumed_at = $2 where id = $1`,
			id, consumedArg); err != nil {
			return err
		}
		if !match {
			return nil
		}

		// The workspace starts on a trial of the plan that was chosen, not
		// on the plan itself: plan = 'trial' is what the account state
		// function and the account sweep read as "the trial clock
		// applies", and pending_plan carries the choice so the billing
		// page can say "trial of Team" and convert to it when the owner
		// confirms.
		tenant := Tenant{ID: NewID(), Slug: s.Slug, Name: s.OrgName, Edition: "saas"}
		err = tx.QueryRow(ctx, `
			insert into tenants (id, slug, name, edition, region, plan, pending_plan, trial_ends_at, seat_limit, billing_cycle, test_data)
			values ($1, $2, $3, $4, $5, 'trial', $6, $7, $8, $9, $10)
			returning created_at`,
			tenant.ID, tenant.Slug, tenant.Name, tenant.Edition,
			s.Region, s.Plan, now.Add(TrialLength), TrialSeatLimit, s.BillingCycle, s.TestData,
		).Scan(&tenant.CreatedAt)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrSlugTaken
			}
			return err
		}

		// The workspace must be meterable from its first row: 0072 back-filled
		// an entitlement for every tenant that existed when it ran, but a
		// sign-up tenant is new, so the seeding 0072 did for the old tenants
		// happens here instead, in this same transaction -- a failed sign-up
		// rolls the entitlement back with the tenant. The features are the
		// chosen plan's (s.Plan): a trial's effective plan is the one it is a
		// trial of, and that is the plan the tenant will pay for, so seeding
		// the entitlement with it keeps the row and the request-path plan
		// gate agreeing. IncludedFeatures is the shared 0072 mapping (the
		// migration is applied and cannot call a function, and billing
		// imports store, not the reverse, so the one source lives here).
		// Only a dlp row: a plan includes no patcher features, and the
		// patcher product is sold a la carte through the superadmin grant
		// (SetTenantEntitlement), so sign-up owns no patcher row.
		if _, err := tx.Exec(ctx, `
			insert into tenant_entitlements
			    (id, tenant_id, product, allowed_features, seats, cycle, expires_at)
			values ($1, $2, 'dlp', $3, $4, $5, null)`,
			NewID(), tenant.ID, IncludedFeatures(s.Plan), TrialSeatLimit, s.BillingCycle,
		); err != nil {
			return err
		}

		owner := User{
			ID: NewID(), TenantID: tenant.ID, Email: s.Email, DisplayName: s.Name,
			Role: "owner", MayViewEvidence: true,
		}
		// The owner typed a code sent to this address, so the address is
		// verified from the first row (see migration 0059).
		if _, err := tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, may_view_evidence, email_verified_at)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			owner.ID, owner.TenantID, owner.Email, owner.DisplayName, owner.Role, owner.MayViewEvidence, now,
		); err != nil {
			return err
		}

		token, hash, err := NewSessionToken()
		if err != nil {
			return err
		}
		session := Session{
			ID: NewID(), TenantID: tenant.ID, UserID: owner.ID,
			ExpiresAt: now.Add(SessionLifetime),
		}
		if err := tx.QueryRow(ctx, `
			insert into sessions (id, tenant_id, user_id, token_hash, expires_at, user_agent, ip)
			values ($1, $2, $3, $4, $5, $6, $7)
			returning created_at, last_seen_at`,
			session.ID, session.TenantID, session.UserID, hash, session.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64),
		).Scan(&session.CreatedAt, &session.LastSeenAt); err != nil {
			return err
		}

		valid = true
		result = SignupResult{Signup: s, Tenant: tenant, Owner: owner, Session: session, Token: token}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrSlugTaken) {
			return SignupResult{}, ErrSlugTaken
		}
		return SignupResult{}, fmt.Errorf("store: complete signup: %w", err)
	}
	if !valid {
		return SignupResult{}, ErrSignupInvalid
	}
	return result, nil
}
