package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OAuth 2.0 client-credentials clients (0535). The token endpoint and the
// rules are in internal/server/api/oauth.go; this file is rows.

// ErrOAuthClientInvalid is every reason a client_id and secret do not
// authenticate: unknown, revoked, wrong secret, a disabled account. One
// error so the endpoint cannot be used as an oracle.
var ErrOAuthClientInvalid = errors.New("store: invalid client")

// ErrOAuthClientNotFound is a client id that is not this workspace's.
var ErrOAuthClientNotFound = errors.New("store: oauth client not found")

// OAuthClient is one registered client.
type OAuthClient struct {
	TenantID           uuid.UUID  `json:"-"`
	ID                 uuid.UUID  `json:"id"`
	ClientID           string     `json:"client_id"`
	Name               string     `json:"name"`
	ServiceAccountID   uuid.UUID  `json:"service_account_id"`
	Role               string     `json:"role"`
	Scopes             []string   `json:"scopes"`
	TokenTTLSeconds    int        `json:"token_ttl_seconds"`
	PreviousValidUntil *time.Time `json:"previous_secret_valid_until,omitempty"`
	CreatedBy          *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	RotatedAt          *time.Time `json:"rotated_at,omitempty"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	LastTokenAt        *time.Time `json:"last_token_at,omitempty"`
	// LiveTokens is how many access tokens it minted are still valid.
	LiveTokens int `json:"live_tokens"`
}

const oauthCols = `c.tenant_id, c.id, c.client_id, c.name, c.service_account_id, coalesce(u.role, ''),
	c.scopes, c.token_ttl_seconds, c.previous_valid_until, c.created_by, c.created_at,
	c.rotated_at, c.revoked_at, c.last_token_at,
	(select count(*) from service_account_tokens t where t.tenant_id = c.tenant_id
	   and t.oauth_client_id = c.id and t.revoked_at is null and t.expires_at > now())`

const oauthFrom = ` from oauth_clients c left join users u on u.tenant_id = c.tenant_id and u.id = c.service_account_id`

func scanOAuth(row pgx.Row) (OAuthClient, error) {
	var c OAuthClient
	err := row.Scan(&c.TenantID, &c.ID, &c.ClientID, &c.Name, &c.ServiceAccountID, &c.Role,
		&c.Scopes, &c.TokenTTLSeconds, &c.PreviousValidUntil, &c.CreatedBy, &c.CreatedAt,
		&c.RotatedAt, &c.RevokedAt, &c.LastTokenAt, &c.LiveTokens)
	return c, err
}

// CreateOAuthClientTx registers a client in the caller's transaction.
func (db *DB) CreateOAuthClientTx(ctx context.Context, tx pgx.Tx, c OAuthClient, secretHash []byte) (OAuthClient, error) {
	c.ID = NewID()
	err := tx.QueryRow(ctx, `
		insert into oauth_clients (tenant_id, id, client_id, name, service_account_id, scopes,
		                           secret_hash, token_ttl_seconds, created_by)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning created_at`,
		c.TenantID, c.ID, c.ClientID, c.Name, c.ServiceAccountID, c.Scopes, secretHash,
		c.TokenTTLSeconds, c.CreatedBy).Scan(&c.CreatedAt)
	if err != nil {
		return OAuthClient{}, fmt.Errorf("store: create oauth client: %w", err)
	}
	return c, nil
}

// ListOAuthClients is the workspace's clients, newest first.
func (db *DB) ListOAuthClients(ctx context.Context, tenantID uuid.UUID) ([]OAuthClient, error) {
	out := []OAuthClient{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+oauthCols+oauthFrom+` order by c.created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanOAuth(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// GetOAuthClient reads one client by its row id.
func (db *DB) GetOAuthClient(ctx context.Context, tenantID, id uuid.UUID) (OAuthClient, error) {
	var c OAuthClient
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanOAuth(tx.QueryRow(ctx, `select `+oauthCols+oauthFrom+` where c.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return OAuthClient{}, ErrOAuthClientNotFound
	}
	return c, err
}

// RotateOAuthClientSecretTx replaces the secret, keeping the old one valid
// until graceUntil (nil: not at all).
func (db *DB) RotateOAuthClientSecretTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, newHash []byte, graceUntil *time.Time, now time.Time) error {
	tag, err := tx.Exec(ctx, `
		update oauth_clients set
		    previous_secret_hash = case when $3::timestamptz is null then null else secret_hash end,
		    previous_valid_until = $3, secret_hash = $2, rotated_at = $4
		where id = $1 and revoked_at is null`, id, newHash, graceUntil, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrOAuthClientNotFound
	}
	return nil
}

// RevokeOAuthClientTx ends a client and every live access token it minted.
// Returns how many tokens were ended.
func (db *DB) RevokeOAuthClientTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (int, error) {
	tag, err := tx.Exec(ctx, `update oauth_clients set revoked_at = $2 where id = $1 and revoked_at is null`, id, now)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrOAuthClientNotFound
	}
	tag, err = tx.Exec(ctx, `
		update service_account_tokens set revoked_at = $2
		where oauth_client_id = $1 and revoked_at is null`, id, now)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// AuthenticateOAuthClient checks a client_id and secret hash, system-wide
// (the token endpoint does not yet know the tenant: resolving the client is
// what establishes it, the same reasoning LookupServiceAccountToken gives).
// The current secret, or the previous one inside its grace window.
func (db *DB) AuthenticateOAuthClient(ctx context.Context, clientID string, secretHash []byte, now time.Time) (OAuthClient, error) {
	var (
		c        OAuthClient
		cur      []byte
		prev     []byte
		disabled bool
	)
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select c.tenant_id, c.id, c.client_id, c.name, c.service_account_id, u.role, c.scopes,
			       c.token_ttl_seconds, c.secret_hash, c.previous_secret_hash, c.previous_valid_until,
			       u.disabled or not u.is_service_account or ten.deleted_at is not null
			from oauth_clients c
			join users u on u.tenant_id = c.tenant_id and u.id = c.service_account_id
			join tenants ten on ten.id = c.tenant_id
			where c.client_id = $1 and c.revoked_at is null`, clientID,
		).Scan(&c.TenantID, &c.ID, &c.ClientID, &c.Name, &c.ServiceAccountID, &c.Role, &c.Scopes,
			&c.TokenTTLSeconds, &cur, &prev, &c.PreviousValidUntil, &disabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return OAuthClient{}, ErrOAuthClientInvalid
	}
	if err != nil {
		return OAuthClient{}, fmt.Errorf("store: authenticate oauth client: %w", err)
	}
	ok := subtle.ConstantTimeCompare(cur, secretHash) == 1
	if !ok && prev != nil && c.PreviousValidUntil != nil && now.Before(*c.PreviousValidUntil) {
		ok = subtle.ConstantTimeCompare(prev, secretHash) == 1
	}
	if !ok || disabled {
		return OAuthClient{}, ErrOAuthClientInvalid
	}
	return c, nil
}

// MintOAuthAccessTokenTx stores an access token minted for a client: a
// service-account token on the client's account, tagged with the client,
// scoped to what was granted, expiring at expiresAt.
func (db *DB) MintOAuthAccessTokenTx(ctx context.Context, tx pgx.Tx, c OAuthClient, hash []byte, prefix string, scopes []string, expiresAt, now time.Time) (uuid.UUID, error) {
	id := NewID()
	if _, err := tx.Exec(ctx, `
		insert into service_account_tokens
		    (id, tenant_id, user_id, token_hash, label, prefix, scopes, expires_at, created_by, oauth_client_id)
		values ($1, $2, $3, $4, $5, $6, $7, $8, null, $9)`,
		id, c.TenantID, c.ServiceAccountID, hash, "oauth:"+c.ClientID, prefix, scopes, expiresAt, c.ID); err != nil {
		return uuid.Nil, fmt.Errorf("store: mint oauth access token: %w", err)
	}
	_, err := tx.Exec(ctx, `update oauth_clients set last_token_at = $2 where id = $1`, c.ID, now)
	return id, err
}
