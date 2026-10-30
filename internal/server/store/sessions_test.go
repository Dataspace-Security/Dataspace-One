package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// sessions_user_idx (tenant_id, user_id, created_at desc) has existed since
// the sessions table's own migration, but nothing read it until
// ListSessions: "you are also signed in on Chrome/Windows from 10.1.2.3,
// last active 2 hours ago" is the fact a user notices something is wrong
// from, and it was written on every login and never surfaced.

func TestListSessionsReturnsOwnValidSessionsNewestFirst(t *testing.T) {
	tenant := newTenant(t, "alpha")
	user := newUser(t, tenant, "sessions-newest@alpha.example")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	older, _, err := testDB.CreateSession(ctx, tenant.ID, user, "Chrome on Windows", "10.1.2.3", now)
	if err != nil {
		t.Fatalf("create older session: %v", err)
	}
	newer, _, err := testDB.CreateSession(ctx, tenant.ID, user, "Safari on macOS", "10.1.2.4", now.Add(time.Second))
	if err != nil {
		t.Fatalf("create newer session: %v", err)
	}

	sessions, err := testDB.ListSessions(ctx, tenant.ID, user, now)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(sessions))
	}
	if sessions[0].ID != newer.ID || sessions[1].ID != older.ID {
		t.Fatalf("ids = [%s, %s], want [%s, %s] (newest first)",
			sessions[0].ID, sessions[1].ID, newer.ID, older.ID)
	}
	if sessions[0].UserAgent != "Safari on macOS" || sessions[0].IP != "10.1.2.4" {
		t.Errorf("sessions[0] = %+v, want UserAgent=Safari on macOS IP=10.1.2.4", sessions[0])
	}
	if sessions[1].UserAgent != "Chrome on Windows" || sessions[1].IP != "10.1.2.3" {
		t.Errorf("sessions[1] = %+v, want UserAgent=Chrome on Windows IP=10.1.2.3", sessions[1])
	}
}

func TestListSessionsExcludesRevokedAndExpired(t *testing.T) {
	tenant := newTenant(t, "alpha")
	user := newUser(t, tenant, "sessions-excl@alpha.example")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	valid, _, err := testDB.CreateSession(ctx, tenant.ID, user, "kept", "10.0.0.1", now)
	if err != nil {
		t.Fatalf("create valid session: %v", err)
	}
	revoked, _, err := testDB.CreateSession(ctx, tenant.ID, user, "revoked", "10.0.0.2", now)
	if err != nil {
		t.Fatalf("create session to revoke: %v", err)
	}
	if err := testDB.RevokeSession(ctx, tenant.ID, revoked.ID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	expired, _, err := testDB.CreateSession(ctx, tenant.ID, user, "expired", "10.0.0.3", now)
	if err != nil {
		t.Fatalf("create session to expire: %v", err)
	}
	// Push its expiry into the past directly -- CreateSession always sets
	// expires_at = now + SessionLifetime, so there is no store method that
	// produces an already-expired row.
	if _, err := adminConn(t).Exec(ctx,
		`update sessions set expires_at = $1 where id = $2`,
		now.Add(-time.Minute), expired.ID); err != nil {
		t.Fatalf("expire session: %v", err)
	}

	sessions, err := testDB.ListSessions(ctx, tenant.ID, user, now)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != valid.ID {
		t.Fatalf("sessions = %+v, want exactly [%s]", sessions, valid.ID)
	}
}

func TestListSessionsIsUserScoped(t *testing.T) {
	tenant := newTenant(t, "alpha")
	userA := newUser(t, tenant, "sessions-scope-a@alpha.example")
	userB := newUser(t, tenant, "sessions-scope-b@alpha.example")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	if _, _, err := testDB.CreateSession(ctx, tenant.ID, userA, "a's session", "10.0.1.1", now); err != nil {
		t.Fatalf("create session for A: %v", err)
	}

	sessions, err := testDB.ListSessions(ctx, tenant.ID, userB, now)
	if err != nil {
		t.Fatalf("list for B: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("user B sees %d of user A's sessions, want 0", len(sessions))
	}
}

func TestRevokeUserSessionEndsIt(t *testing.T) {
	tenant := newTenant(t, "alpha")
	user := newUser(t, tenant, "sessions-revoke@alpha.example")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	session, _, err := testDB.CreateSession(ctx, tenant.ID, user, "to revoke", "10.0.2.1", now)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := testDB.RevokeUserSession(ctx, tenant.ID, user, session.ID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	sessions, err := testDB.ListSessions(ctx, tenant.ID, user, now)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions = %+v, want the revoked one gone", sessions)
	}
}

// TestRevokeUserSessionCannotEndAnotherUsersSession: without user_id in the
// WHERE clause, a session id alone would let one user in a tenant end a
// colleague's session -- the exact bug RevokeUserSession's own scoping
// exists to prevent, unlike RevokeSession (the sign-out path), which is
// only ever called with the caller's own SessionID and never an id taken
// from a request.
func TestRevokeUserSessionCannotEndAnotherUsersSession(t *testing.T) {
	tenant := newTenant(t, "alpha")
	owner := newUser(t, tenant, "sessions-owner@alpha.example")
	attacker := newUser(t, tenant, "sessions-attacker@alpha.example")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	session, _, err := testDB.CreateSession(ctx, tenant.ID, owner, "owner's session", "10.0.3.1", now)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	err = testDB.RevokeUserSession(ctx, tenant.ID, attacker, session.ID, now)
	if !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("revoke by a different user: err = %v, want ErrSessionInvalid", err)
	}

	sessions, listErr := testDB.ListSessions(ctx, tenant.ID, owner, now)
	if listErr != nil {
		t.Fatalf("list: %v", listErr)
	}
	if len(sessions) != 1 || sessions[0].ID != session.ID {
		t.Fatalf("owner's session was affected by another user's revoke attempt: %+v", sessions)
	}
}

func TestRevokeUserSessionOnAnUnknownIDIsErrSessionInvalid(t *testing.T) {
	tenant := newTenant(t, "alpha")
	user := newUser(t, tenant, "sessions-unknown@alpha.example")
	ctx := context.Background()

	err := testDB.RevokeUserSession(ctx, tenant.ID, user, uuid.New(), time.Now())
	if !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("err = %v, want ErrSessionInvalid", err)
	}
}
