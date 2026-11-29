package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// First-run onboarding: what a new tenant has and has not done yet, derived
// from the tables that already record it. See 0057_onboarding.sql for why
// nothing here is stored separately.

// OnboardingState is the raw material for the welcome checklist. Counts, not
// booleans, so the console can say "2 devices, 1 checked in" rather than only
// ticking a box; the handler turns them into steps.
type OnboardingState struct {
	// DevicesEnrolled is every live device; DevicesCheckedIn is those that
	// have sent at least one heartbeat. Enrolling is the installer talking to
	// the control plane; checking in is the agent running afterwards, which
	// is the fact the first step is really waiting for.
	DevicesEnrolled  int
	DevicesCheckedIn int

	// BundleVersion is the newest published bundle, 0 when none; DevicesOnBundle
	// is how many live devices report holding any bundle at all.
	BundleVersion     int64
	BundlePolicyCount int
	DevicesOnBundle   int
	PoliciesEnabled   int

	// Events is capped at EventCountCap. The checklist asks "has anything
	// arrived", and a full count over a year of events to answer that would
	// make the welcome page the slowest query a mature tenant runs.
	Events int

	// DevicesEnforcing and DevicesMonitoring are live devices by mode.
	// EnforcementDisabled is the tenant kill switch (0008_rollout.sql).
	DevicesEnforcing    int
	DevicesMonitoring   int
	EnforcementDisabled bool

	// Users is enabled human console accounts, service accounts excluded for
	// the reason ListUsers gives. OpenInvitations is pending invitations when
	// an invitations table exists in this deployment, else 0.
	Users           int
	OpenInvitations int

	SIEMDestinations      int
	TicketingDestinations int

	// DismissedAt is when this user, not the tenant, said "not now".
	DismissedAt *time.Time
}

// EventCountCap bounds OnboardingState.Events.
const EventCountCap = 10000

// OnboardingState reads the checklist's inputs in one transaction.
func (db *DB) OnboardingState(ctx context.Context, tenantID, userID uuid.UUID) (OnboardingState, error) {
	var s OnboardingState
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select
			  (select count(*) from devices where retired_at is null),
			  (select count(*) from devices where retired_at is null and last_seen_at is not null),
			  (select coalesce(max(version), 0) from policy_bundles),
			  (select coalesce((select policy_count from policy_bundles order by version desc limit 1), 0)),
			  (select count(*) from devices where retired_at is null and bundle_version > 0),
			  (select count(*) from policies where enabled),
			  (select count(*) from (select 1 from events limit $1) capped),
			  (select count(*) from devices where retired_at is null and mode = 'enforce'),
			  (select count(*) from devices where retired_at is null and mode = 'monitor'),
			  (select enforcement_disabled from tenants where id = $2),
			  (select count(*) from users where not is_service_account and not disabled),
			  (select count(*) from siem_destinations),
			  (select count(*) from ticketing_destinations),
			  (select onboarding_dismissed_at from users where id = $3)`,
			EventCountCap, tenantID, userID,
		).Scan(&s.DevicesEnrolled, &s.DevicesCheckedIn,
			&s.BundleVersion, &s.BundlePolicyCount, &s.DevicesOnBundle, &s.PoliciesEnabled,
			&s.Events,
			&s.DevicesEnforcing, &s.DevicesMonitoring, &s.EnforcementDisabled,
			&s.Users, &s.SIEMDestinations, &s.TicketingDestinations,
			&s.DismissedAt)
		if err != nil {
			return err
		}

		open, err := openInvitations(ctx, tx)
		if err != nil {
			return err
		}
		s.OpenInvitations = open
		return nil
	})
	if err != nil {
		return OnboardingState{}, fmt.Errorf("store: onboarding state: %w", err)
	}
	return s, nil
}

// openInvitations counts pending rows in an invitations table, if this
// deployment has one.
//
// Invitations are another feature's table and may not be in this schema at
// all, so the catalogue is consulted first and the predicate is built from
// whichever lifecycle columns that table turns out to carry. A missing table
// is simply zero; a present one is queried through the same transaction, so
// RLS scopes it to the tenant like everything else here.
func openInvitations(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, `
		select column_name from information_schema.columns
		where table_schema = 'public' and table_name = 'invitations'`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	columns := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(columns) == 0 {
		return 0, nil
	}

	predicates := []string{"true"}
	if columns["accepted_at"] {
		predicates = append(predicates, "accepted_at is null")
	}
	if columns["revoked_at"] {
		predicates = append(predicates, "revoked_at is null")
	}
	if columns["expires_at"] {
		predicates = append(predicates, "(expires_at is null or expires_at > now())")
	}
	if columns["status"] {
		predicates = append(predicates, "status = 'pending'")
	}

	var n int
	err = tx.QueryRow(ctx,
		`select count(*) from invitations where `+strings.Join(predicates, " and ")).Scan(&n)
	return n, err
}

// DismissOnboarding records that a user does not want the welcome checklist
// offered again. Idempotent: dismissing twice keeps the first timestamp,
// which is the honest answer to "when did they say no". Returns
// pgx.ErrNoRows when the user is not in the tenant.
func (db *DB) DismissOnboarding(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) (time.Time, error) {
	var at time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update users
			set onboarding_dismissed_at = coalesce(onboarding_dismissed_at, $2)
			where id = $1
			returning onboarding_dismissed_at`, userID, now).Scan(&at)
	})
	if err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// RestoreOnboarding undoes a dismissal: the checklist shows on Overview
// again and the welcome page opens after sign-in until the person skips it
// once more. Returns pgx.ErrNoRows when the user is not in the tenant.
func (db *DB) RestoreOnboarding(ctx context.Context, tenantID, userID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update users set onboarding_dismissed_at = null where id = $1`, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
