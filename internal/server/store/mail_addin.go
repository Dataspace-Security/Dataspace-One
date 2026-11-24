package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The Outlook add-in's token and the stand-in device its events are recorded
// against. See 0107_mail_addin_and_ocr.sql.

// MailAddinMachineID is the stand-in device's machine id. Reserved-looking,
// and retired from the moment it is created, so no agent enrols as it.
const MailAddinMachineID = "dssone:outlook-addin"

// MailAddinHostname is how the stand-in device reads in the console.
const MailAddinHostname = "Outlook add-in"

// ErrNoMailAddinToken is returned when a token does not authenticate: unknown,
// revoked, or its tenant deleted.
var ErrNoMailAddinToken = errors.New("store: no such add-in token")

// MailAddinToken is one issued token, as the console shows it. The token
// itself is never stored; Hint is its first few characters.
type MailAddinToken struct {
	ID         uuid.UUID  `json:"id"`
	Hint       string     `json:"hint"`
	DeviceID   uuid.UUID  `json:"device_id"`
	CreatedBy  *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// MailAddinPrincipal is who a token authenticates as: a tenant, and the
// stand-in device the add-in's events belong to.
type MailAddinPrincipal struct {
	TokenID  uuid.UUID
	TenantID uuid.UUID
	DeviceID uuid.UUID
}

// IssueMailAddinToken stores a new token for the tenant and revokes the one it
// replaces, in one transaction: there is never a moment with two live tokens,
// nor one with none that a concurrent issue could fill. The stand-in device
// is created, retired, the first time.
func (db *DB) IssueMailAddinToken(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID, hash []byte, hint string) (MailAddinToken, error) {
	var t MailAddinToken
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		deviceID, err := mailAddinDevice(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update mail_addin_tokens set revoked_at = now(), revoked_by = $1
			where revoked_at is null`, by); err != nil {
			return err
		}
		t = MailAddinToken{ID: NewID(), Hint: hint, DeviceID: deviceID, CreatedBy: by}
		return tx.QueryRow(ctx, `
			insert into mail_addin_tokens (id, tenant_id, device_id, token_hash, token_hint, created_by)
			values ($1, $2, $3, $4, $5, $6)
			returning created_at`,
			t.ID, tenantID, deviceID, hash, hint, by).Scan(&t.CreatedAt)
	})
	if err != nil {
		return MailAddinToken{}, fmt.Errorf("store: issue add-in token: %w", err)
	}
	return t, nil
}

// mailAddinDevice returns the tenant's stand-in device, creating it retired.
func mailAddinDevice(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx,
		`select id from devices where machine_id = $1`, MailAddinMachineID).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	id = NewID()
	_, err = tx.Exec(ctx, `
		insert into devices (id, tenant_id, machine_id, hostname, os, agent_version,
		                     retired_at, retirement_reason)
		values ($1, $2, $3, $4, 'm365', 'outlook-addin', now(),
		        'Not an endpoint: messages checked by the DSS ONE Outlook add-in are recorded against this entry.')`,
		id, tenantID, MailAddinMachineID, MailAddinHostname)
	return id, err
}

// CurrentMailAddinToken returns the tenant's live token, or nil when none has
// been issued or the last one was revoked.
func (db *DB) CurrentMailAddinToken(ctx context.Context, tenantID uuid.UUID) (*MailAddinToken, error) {
	var t MailAddinToken
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, token_hint, device_id, created_by, created_at, last_used_at, revoked_at
			from mail_addin_tokens where revoked_at is null`).Scan(
			&t.ID, &t.Hint, &t.DeviceID, &t.CreatedBy, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: add-in token: %w", err)
	}
	return &t, nil
}

// RevokeMailAddinToken revokes the tenant's live token. Reports whether there
// was one.
func (db *DB) RevokeMailAddinToken(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID) (bool, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update mail_addin_tokens set revoked_at = now(), revoked_by = $1
			where revoked_at is null`, by)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: revoke add-in token: %w", err)
	}
	return n > 0, nil
}

// LookupMailAddinToken authenticates a token by its hash, across tenants: the
// request carries no tenant until the token names one.
func (db *DB) LookupMailAddinToken(ctx context.Context, hash []byte) (MailAddinPrincipal, error) {
	var p MailAddinPrincipal
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.id, t.tenant_id, t.device_id
			from mail_addin_tokens t
			join tenants ten on ten.id = t.tenant_id
			where t.token_hash = $1 and t.revoked_at is null and ten.deleted_at is null`,
			hash).Scan(&p.TokenID, &p.TenantID, &p.DeviceID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return MailAddinPrincipal{}, ErrNoMailAddinToken
	}
	if err != nil {
		return MailAddinPrincipal{}, fmt.Errorf("store: lookup add-in token: %w", err)
	}
	return p, nil
}

// TouchMailAddinToken records use. Best-effort, like TouchServiceAccountToken:
// what lets an administrator see the add-in is still checking mail.
func (db *DB) TouchMailAddinToken(ctx context.Context, tenantID, tokenID uuid.UUID, at time.Time) {
	_ = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update mail_addin_tokens set last_used_at = $2 where id = $1`, tokenID, at)
		return err
	})
}
