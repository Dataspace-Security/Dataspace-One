package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PrivacySettings is the tenant's employee-privacy configuration: whether a
// block or warn message links to a coaching note, and whether lists show a
// pseudonym in place of the user until a case is opened. No row is the
// defaults: coaching on, pseudonyms off.
type PrivacySettings struct {
	CoachingEnabled   bool       `json:"coaching_enabled"`
	PseudonymiseUsers bool       `json:"pseudonymise_users"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

// PrivacySettings returns the tenant's settings, or the defaults.
func (db *DB) PrivacySettings(ctx context.Context, tenantID uuid.UUID) (PrivacySettings, error) {
	s := PrivacySettings{CoachingEnabled: true}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `
			select coaching_enabled, pseudonymise_users, updated_at
			from tenant_privacy_settings where tenant_id = $1`, tenantID,
		).Scan(&s.CoachingEnabled, &s.PseudonymiseUsers, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			s.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return PrivacySettings{}, fmt.Errorf("store: privacy settings: %w", err)
	}
	return s, nil
}

// PseudonymSettings returns whether the tenant pseudonymises users and its
// sealed pseudonym key (nil if none was ever made). Separate from
// PrivacySettings so the key never rides a struct that is written to JSON.
func (db *DB) PseudonymSettings(ctx context.Context, tenantID uuid.UUID) (on bool, sealedKey []byte, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select pseudonymise_users, pseudonym_key
			from tenant_privacy_settings where tenant_id = $1`, tenantID,
		).Scan(&on, &sealedKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return false, nil, fmt.Errorf("store: pseudonym settings: %w", err)
	}
	return on, sealedKey, nil
}

// SetPrivacySettings stores both switches. sealedKey is stored only if the
// tenant has no key yet: a key, once made, is kept for good, so a pseudonym
// means the same person next year as it does today. Pass nil to leave the
// key as it is.
func (db *DB) SetPrivacySettings(ctx context.Context, tenantID uuid.UUID, s PrivacySettings, sealedKey []byte, by *uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_privacy_settings
				(tenant_id, coaching_enabled, pseudonymise_users, pseudonym_key, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id) do update
			set coaching_enabled = excluded.coaching_enabled,
			    pseudonymise_users = excluded.pseudonymise_users,
			    pseudonym_key = coalesce(tenant_privacy_settings.pseudonym_key, excluded.pseudonym_key),
			    updated_by = excluded.updated_by,
			    updated_at = excluded.updated_at`,
			tenantID, s.CoachingEnabled, s.PseudonymiseUsers, sealedKey, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set privacy settings: %w", err)
	}
	return nil
}

// CoachingOverride is a tenant's own wording for one coaching note. An
// empty language keeps the shipped text for that language.
type CoachingOverride struct {
	Topic     string    `json:"topic"`
	TextEN    string    `json:"text_en"`
	TextHI    string    `json:"text_hi"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CoachingOverrides lists the tenant's overrides by topic.
func (db *DB) CoachingOverrides(ctx context.Context, tenantID uuid.UUID) ([]CoachingOverride, error) {
	out := []CoachingOverride{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select topic, text_en, text_hi, updated_at
			from coaching_overrides where tenant_id = $1 order by topic`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o CoachingOverride
			if err := rows.Scan(&o.Topic, &o.TextEN, &o.TextHI, &o.UpdatedAt); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: coaching overrides: %w", err)
	}
	return out, nil
}

// SetCoachingOverride stores the tenant's wording for one topic, or removes
// the override when both languages are empty. The caller validates the
// topic and the text (internal/server/api).
func (db *DB) SetCoachingOverride(ctx context.Context, tenantID uuid.UUID, topic, en, hi string, by *uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if en == "" && hi == "" {
			_, err := tx.Exec(ctx, `delete from coaching_overrides where tenant_id = $1 and topic = $2`, tenantID, topic)
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into coaching_overrides (tenant_id, topic, text_en, text_hi, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id, topic) do update
			set text_en = excluded.text_en, text_hi = excluded.text_hi,
			    updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, topic, en, hi, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set coaching override: %w", err)
	}
	return nil
}

// RevealIncidentIdentity records that an analyst opened a case and so may
// see its user's real name. Idempotent: the first reveal's time and analyst
// stand. Returns the incident's user_ref and whether this call was the one
// that revealed it; ErrIncidentNotFound for an incident not in the tenant.
func (db *DB) RevealIncidentIdentity(ctx context.Context, tenantID, incidentID, by uuid.UUID, now time.Time) (userRef string, first bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var revealedBefore *time.Time
		err := tx.QueryRow(ctx, `
			select coalesce(user_ref, ''), identity_revealed_at
			from incidents where id = $1 for update`, incidentID,
		).Scan(&userRef, &revealedBefore)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrIncidentNotFound
		}
		if err != nil {
			return err
		}
		if revealedBefore != nil {
			return nil
		}
		first = true
		_, err = tx.Exec(ctx, `
			update incidents set identity_revealed_at = $2, identity_revealed_by = $3
			where id = $1`, incidentID, now, by)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrIncidentNotFound) {
			return "", false, err
		}
		return "", false, fmt.Errorf("store: reveal incident identity: %w", err)
	}
	return userRef, first, nil
}

// RevealedIncidents reports which of the given incidents have had their
// user revealed.
func (db *DB) RevealedIncidents(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from incidents
			where id = any($1) and identity_revealed_at is not null`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out[id] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: revealed incidents: %w", err)
	}
	return out, nil
}
