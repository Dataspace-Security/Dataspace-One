package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrTokenNotUsable is returned when an enrollment token does not exist, has
// expired, has been revoked, or is out of uses.
//
// One error for all four on purpose: telling an unauthenticated caller which of
// them applied turns the enrollment endpoint into an oracle for probing token
// validity.
var ErrTokenNotUsable = errors.New("store: enrollment token is not usable")

// --- Tenant issuing CAs ---------------------------------------------------

type TenantCA struct {
	ID          uuid.UUID
	TenantID    uuid.UUID
	CommonName  string
	Certificate []byte // DER
	PrivateKey  []byte // sealed
	Fingerprint []byte
	NotBefore   time.Time
	NotAfter    time.Time
	RetiredAt   *time.Time
}

const caColumns = `id, tenant_id, common_name, certificate, private_key,
                   fingerprint, not_before, not_after, retired_at`

func scanCA(row pgx.Row) (TenantCA, error) {
	var ca TenantCA
	err := row.Scan(&ca.ID, &ca.TenantID, &ca.CommonName, &ca.Certificate,
		&ca.PrivateKey, &ca.Fingerprint, &ca.NotBefore, &ca.NotAfter, &ca.RetiredAt)
	return ca, err
}

// InsertCA stores a newly generated issuing CA.
//
// System-scoped: dlp_app has no SELECT on tenant_cas at all, so a compromised
// request handler cannot read a signing key even for its own tenant.
func (db *DB) InsertCA(ctx context.Context, ca TenantCA) (TenantCA, error) {
	if ca.ID == uuid.Nil {
		ca.ID = NewID()
	}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_cas (id, tenant_id, common_name, certificate,
			                        private_key, fingerprint, not_before, not_after)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`,
			ca.ID, ca.TenantID, ca.CommonName, ca.Certificate,
			ca.PrivateKey, ca.Fingerprint, ca.NotBefore, ca.NotAfter)
		return err
	})
	if err != nil {
		return TenantCA{}, fmt.Errorf("store: insert ca: %w", err)
	}
	return ca, nil
}

// ActiveCA returns a tenant's current issuing CA, or pgx.ErrNoRows.
func (db *DB) ActiveCA(ctx context.Context, tenantID uuid.UUID) (TenantCA, error) {
	var ca TenantCA
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ca, err = scanCA(tx.QueryRow(ctx,
			`select `+caColumns+` from tenant_cas
			 where tenant_id = $1 and retired_at is null`, tenantID))
		return err
	})
	return ca, err
}

// TrustedCAs returns every CA that may still have unexpired device
// certificates under it -- retired ones included, because a retired CA must
// stay in the trust pool until its last certificate expires or the whole fleet
// is locked out mid-rotation.
func (db *DB) TrustedCAs(ctx context.Context, now time.Time) ([]TenantCA, error) {
	var out []TenantCA
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select `+caColumns+` from tenant_cas where not_after > $1`, now)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			ca, err := scanCA(rows)
			if err != nil {
				return err
			}
			out = append(out, ca)
		}
		return rows.Err()
	})
	return out, err
}

// CAByFingerprint maps a verified trust anchor back to its tenant. This is the
// only thing that decides which tenant an authenticated agent belongs to.
func (db *DB) CAByFingerprint(ctx context.Context, fingerprint []byte) (TenantCA, error) {
	var ca TenantCA
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ca, err = scanCA(tx.QueryRow(ctx,
			`select `+caColumns+` from tenant_cas where fingerprint = $1`, fingerprint))
		return err
	})
	return ca, err
}

// --- Enrollment tokens ----------------------------------------------------

type EnrollmentToken struct {
	ID             uuid.UUID
	TenantID       uuid.UUID
	DeviceGroupID  *uuid.UUID
	DeviceGroupIDs []uuid.UUID
	Site           string
	Label          string
	MaxUses        int
	Uses           int
	ExpiresAt      time.Time
	RevokedAt      *time.Time
	CreatedBy      *uuid.UUID
	CreatedAt      time.Time
}

// Usable reports whether a token would be accepted right now. For display only:
// redemption re-checks the same conditions inside a single atomic statement.
func (t EnrollmentToken) Usable(now time.Time) bool {
	return t.RevokedAt == nil && now.Before(t.ExpiresAt) &&
		(t.MaxUses == 0 || t.Uses < t.MaxUses)
}

// CreateEnrollmentToken stores the hash of an already-generated token.
//
// The plaintext never reaches this package: the caller generates it, shows it
// to the operator once, and passes only the hash.
func (db *DB) CreateEnrollmentToken(ctx context.Context, t EnrollmentToken, hash []byte) (EnrollmentToken, error) {
	t.ID = NewID()
	if t.DeviceGroupIDs == nil {
		t.DeviceGroupIDs = []uuid.UUID{}
	}
	if t.DeviceGroupID == nil && len(t.DeviceGroupIDs) > 0 {
		g := t.DeviceGroupIDs[0]
		t.DeviceGroupID = &g
	}
	err := db.InTenant(ctx, t.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into enrollment_tokens
			    (id, tenant_id, device_group_id, device_group_ids, site, token_hash, label, max_uses, expires_at, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			returning created_at`,
			t.ID, t.TenantID, t.DeviceGroupID, t.DeviceGroupIDs, t.Site, hash, t.Label, t.MaxUses, t.ExpiresAt, t.CreatedBy,
		).Scan(&t.CreatedAt)
	})
	if err != nil {
		return EnrollmentToken{}, fmt.Errorf("store: create enrollment token: %w", err)
	}
	return t, nil
}

// Redemption is what a successfully redeemed token grants.
type Redemption struct {
	TokenID        uuid.UUID
	TenantID       uuid.UUID
	DeviceGroupID  *uuid.UUID
	DeviceGroupIDs []uuid.UUID
	Site           string
}

// RedeemEnrollmentToken consumes one use of a token.
//
// System-scoped because an enrolling agent does not yet know its tenant -- the
// token is what establishes it.
//
// The whole check-and-consume is one UPDATE. Reading the token, deciding it is
// usable, and then incrementing would let two simultaneous enrolments both pass
// the check and take a fleet past its licensed seat count, or take a
// single-use token twice.
func (db *DB) RedeemEnrollmentToken(ctx context.Context, hash []byte, now time.Time) (Redemption, error) {
	var r Redemption
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update enrollment_tokens
			set uses = uses + 1
			where token_hash = $1
			  and revoked_at is null
			  and expires_at > $2
			  and (max_uses = 0 or uses < max_uses)
			returning id, tenant_id, device_group_id, device_group_ids, site`,
			hash, now,
		).Scan(&r.TokenID, &r.TenantID, &r.DeviceGroupID, &r.DeviceGroupIDs, &r.Site)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Redemption{}, ErrTokenNotUsable
	}
	if err != nil {
		return Redemption{}, fmt.Errorf("store: redeem enrollment token: %w", err)
	}
	return r, nil
}

func (db *DB) ListEnrollmentTokens(ctx context.Context, tenantID uuid.UUID) ([]EnrollmentToken, error) {
	var out []EnrollmentToken
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, device_group_id, device_group_ids, site, label, max_uses, uses,
			       expires_at, revoked_at, created_by, created_at
			from enrollment_tokens
			order by created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var t EnrollmentToken
			if err := rows.Scan(&t.ID, &t.TenantID, &t.DeviceGroupID, &t.DeviceGroupIDs, &t.Site, &t.Label,
				&t.MaxUses, &t.Uses, &t.ExpiresAt, &t.RevokedAt, &t.CreatedBy,
				&t.CreatedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// ApplyDevicePatchScope records token-level site and group assignments on
// patch_endpoints when an endpoint enrolls with a scoped token (E1, G-58).
func (db *DB) ApplyDevicePatchScope(ctx context.Context, tenantID, deviceID uuid.UUID, hostname, osName, osVer, agentVer, site string, groupIDs []uuid.UUID) {
	if site == "" && len(groupIDs) == 0 {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_ = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		groups := make([]string, 0, len(groupIDs))
		for _, gid := range groupIDs {
			var name string
			if err := tx.QueryRow(ctx, `select name from device_groups where id = $1`, gid).Scan(&name); err == nil && name != "" {
				groups = append(groups, name)
			} else {
				groups = append(groups, gid.String())
			}
		}
		groupsJSON, _ := json.Marshal(groups)
		_, err := tx.Exec(ctx, `
			insert into patch_endpoints (
				id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash
			)
			values ($1,$2,$3,$4,$5,$6,0,'',$7,$8,$9,$10,$9,'')
			on conflict (tenant_id, endpoint_id) do update set
				site = case when $8 <> '' then $8 else patch_endpoints.site end,
				groups = case when $7 <> '[]' then $7 else patch_endpoints.groups end`,
			NewID(), tenantID, deviceID.String(), hostname, osName, osVer, string(groupsJSON), site, now, agentVer)
		return err
	})
}

// EnrollmentTokenSweep is one token the sweeper closed.
type EnrollmentTokenSweep struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Uses     int
	// Reason is "expired" or "exhausted". An expired token that was never
	// redeemed is still "expired"; the audit detail records uses so an
	// operator can see it was unused.
	Reason string
}

// SweepEnrollmentTokens revokes tokens that can no longer enroll and writes
// one audit row per token in the same transaction as the revoke.
//
// A token is closed when it is past expires_at, or when a finite use cap is
// already spent. Unused tokens that are still inside their window are left
// alone: a golden-image token is unused until imaging day, and only an
// operator revoke should take that away. Safe on every replica: the update
// matches revoked_at is null, so a second pass finds nothing.
func (db *DB) SweepEnrollmentTokens(ctx context.Context, now time.Time) (int, error) {
	var due []EnrollmentTokenSweep
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, uses,
			       case when expires_at <= $1 then 'expired' else 'exhausted' end
			from enrollment_tokens
			where revoked_at is null
			  and (expires_at <= $1 or (max_uses > 0 and uses >= max_uses))`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s EnrollmentTokenSweep
			if err := rows.Scan(&s.ID, &s.TenantID, &s.Uses, &s.Reason); err != nil {
				return err
			}
			due = append(due, s)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, fmt.Errorf("store: sweep enrollment tokens: %w", err)
	}
	n := 0
	for _, s := range due {
		closed := false
		err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				update enrollment_tokens set revoked_at = $2
				where id = $1 and revoked_at is null
				  and (expires_at <= $2 or (max_uses > 0 and uses >= max_uses))`,
				s.ID, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil
			}
			detail, err := json.Marshal(map[string]any{
				"reason": s.Reason, "uses": s.Uses,
			})
			if err != nil {
				return err
			}
			if _, err := db.AppendAuditTx(ctx, tx, AuditEntry{
				TenantID: s.TenantID, ActorEmail: "system",
				Action: "enrollment_token.expire", TargetType: "enrollment_token",
				TargetID: s.ID.String(), Detail: detail, OccurredAt: now,
			}); err != nil {
				return err
			}
			closed = true
			return nil
		})
		if err != nil {
			return n, fmt.Errorf("store: sweep enrollment tokens: %w", err)
		}
		if closed {
			n++
		}
	}
	return n, nil
}

// RevokeEnrollmentToken takes a token out of use immediately.
func (db *DB) RevokeEnrollmentToken(ctx context.Context, tenantID, tokenID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update enrollment_tokens set revoked_at = $2
			where id = $1 and revoked_at is null`, tokenID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// --- Device certificates --------------------------------------------------

type DeviceCertificate struct {
	ID           uuid.UUID
	TenantID     uuid.UUID
	DeviceID     uuid.UUID
	CAID         uuid.UUID
	SerialNumber string
	Fingerprint  []byte
	NotBefore    time.Time
	NotAfter     time.Time
	IssuedAt     time.Time
	RevokedAt    *time.Time
}

// InsertDeviceCertificate records an issued certificate and supersedes the
// device's previous ones in the same transaction.
//
// Recording is not bookkeeping: authentication requires a matching, unrevoked
// row, so a certificate that was signed but never recorded does not work. That
// makes a partial failure fail closed.
func (db *DB) InsertDeviceCertificate(ctx context.Context, c DeviceCertificate, supersede bool) (DeviceCertificate, error) {
	c.ID = NewID()
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if supersede {
			if _, err := tx.Exec(ctx, `
				update device_certificates
				set revoked_at = now(), revocation_reason = 'superseded'
				where tenant_id = $1 and device_id = $2 and revoked_at is null`,
				c.TenantID, c.DeviceID); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `
			insert into device_certificates
			    (id, tenant_id, device_id, ca_id, serial_number, fingerprint, not_before, not_after)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			returning issued_at`,
			c.ID, c.TenantID, c.DeviceID, c.CAID, c.SerialNumber,
			c.Fingerprint, c.NotBefore, c.NotAfter,
		).Scan(&c.IssuedAt)
	})
	if err != nil {
		return DeviceCertificate{}, fmt.Errorf("store: insert device certificate: %w", err)
	}
	return c, nil
}

// ErrRecoveryBasisRevoked means the certificate a recovery was asked for on the
// strength of was revoked, replaced or never recorded by the time the new one
// was to be written.
var ErrRecoveryBasisRevoked = errors.New("store: the certificate being recovered is no longer live")

// InsertRecoveredCertificate records a certificate issued by recovery, and only
// if the certificate it replaces is still unrevoked at that moment.
//
// It does not revoke that certificate. Recovery is answered over a network that
// may drop the answer, and the device must then be able to ask again with the
// key it still has; revoking on issue would lock it out for good. The old
// certificate is already useless for authenticating -- it has expired -- and the
// device's first renewal, which supersedes everything the device holds,
// retires it for recovery too.
//
// The check and the insert share a transaction with the old row locked, so an
// administrator revoking the device cannot slip between them and leave a live
// certificate behind a revocation: either the revocation commits first and this
// refuses, or this commits first and the revocation covers the new certificate.
func (db *DB) InsertRecoveredCertificate(ctx context.Context, c DeviceCertificate, previousFingerprint []byte) (DeviceCertificate, error) {
	c.ID = NewID()
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var revoked bool
		if err := tx.QueryRow(ctx, `
			select revoked_at is not null
			from device_certificates
			where tenant_id = $1 and device_id = $2 and fingerprint = $3
			for update`,
			c.TenantID, c.DeviceID, previousFingerprint).Scan(&revoked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrRecoveryBasisRevoked
			}
			return err
		}
		if revoked {
			return ErrRecoveryBasisRevoked
		}
		return tx.QueryRow(ctx, `
			insert into device_certificates
			    (id, tenant_id, device_id, ca_id, serial_number, fingerprint, not_before, not_after)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			returning issued_at`,
			c.ID, c.TenantID, c.DeviceID, c.CAID, c.SerialNumber,
			c.Fingerprint, c.NotBefore, c.NotAfter,
		).Scan(&c.IssuedAt)
	})
	if err != nil {
		if errors.Is(err, ErrRecoveryBasisRevoked) {
			return DeviceCertificate{}, err
		}
		return DeviceCertificate{}, fmt.Errorf("store: insert recovered certificate: %w", err)
	}
	return c, nil
}

// DeviceCertByFingerprint looks up a certificate within a tenant.
//
// Tenant-scoped deliberately, even though the fingerprint is globally unique:
// the tenant argument comes from the verified chain, so a certificate presented
// against the wrong tenant's CA finds nothing here rather than being found and
// then checked.
func (db *DB) DeviceCertByFingerprint(ctx context.Context, tenantID uuid.UUID, fingerprint []byte) (DeviceCertificate, error) {
	var c DeviceCertificate
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, device_id, ca_id, serial_number, fingerprint,
			       not_before, not_after, issued_at, revoked_at
			from device_certificates
			where fingerprint = $1`, fingerprint,
		).Scan(&c.ID, &c.TenantID, &c.DeviceID, &c.CAID, &c.SerialNumber,
			&c.Fingerprint, &c.NotBefore, &c.NotAfter, &c.IssuedAt, &c.RevokedAt)
	})
	return c, err
}

// RevokeDeviceCertificates revokes every live certificate for one device, for
// decommissioning or after a suspected key compromise.
func (db *DB) RevokeDeviceCertificates(ctx context.Context, tenantID, deviceID uuid.UUID, reason string) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update device_certificates
			set revoked_at = now(), revocation_reason = $3
			where tenant_id = $1 and device_id = $2 and revoked_at is null`,
			tenantID, deviceID, reason)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	return n, err
}
