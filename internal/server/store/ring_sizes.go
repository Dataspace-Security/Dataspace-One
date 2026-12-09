package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RingSizes are a tenant's cumulative ring percentages (0415): canary holds
// the first Canary% of the fleet, early up to Early%, broad up to Broad%,
// general the rest.
type RingSizes struct {
	Canary float64 `json:"canary_pct"`
	Early  float64 `json:"early_pct"`
	Broad  float64 `json:"broad_pct"`
}

// DefaultRingSizes are the sizes ringCutoffs has always had.
var DefaultRingSizes = RingSizes{Canary: 1, Early: 10, Broad: 50}

// Validate checks the sizes increase and leave a general ring.
func (r RingSizes) Validate() error {
	if r.Canary < 0.1 || r.Canary >= r.Early || r.Early >= r.Broad || r.Broad >= 100 {
		return errors.New("store: ring sizes must rise: canary at least 0.1%, then early, then broad, below 100%")
	}
	return nil
}

// RingPosition is a device's stable place in the fleet, in [0, 1).
func RingPosition(deviceID uuid.UUID) float64 {
	sum := sha256.Sum256(append([]byte("dlp-rollout-ring:"), deviceID[:]...))
	n := binary.BigEndian.Uint64(sum[:8]) >> 12
	return float64(n) / float64(uint64(1)<<52)
}

// RingForSizes is RingFor with a tenant's sizes.
func RingForSizes(deviceID uuid.UUID, r RingSizes) int16 {
	p := RingPosition(deviceID) * 100
	switch {
	case p < r.Canary:
		return RingCanary
	case p < r.Early:
		return RingEarly
	case p < r.Broad:
		return RingBroad
	}
	return RingGeneral
}

// ringSizesTx reads a tenant's sizes inside a transaction, the defaults when
// it has set none.
func ringSizesTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) RingSizes {
	r := DefaultRingSizes
	if err := tx.QueryRow(ctx, `
		select canary_pct::float8, early_pct::float8, broad_pct::float8
		from tenant_ring_sizes where tenant_id = $1`, tenantID).Scan(&r.Canary, &r.Early, &r.Broad); err != nil {
		return DefaultRingSizes
	}
	return r
}

// RingSizesOf reads a tenant's ring sizes.
func (db *DB) RingSizesOf(ctx context.Context, tenantID uuid.UUID) (RingSizes, error) {
	r := DefaultRingSizes
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r = ringSizesTx(ctx, tx, tenantID)
		return nil
	})
	return r, err
}

// SetRingSizes stores a tenant's sizes and re-derives the ring of every
// device not pinned to one, in the same transaction, so the shares the
// promoter reasons about are true from the moment it commits. Returns how
// many devices moved.
func (db *DB) SetRingSizes(ctx context.Context, tenantID uuid.UUID, r RingSizes, by string, now time.Time) (int, error) {
	if err := r.Validate(); err != nil {
		return 0, err
	}
	moved := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into tenant_ring_sizes (tenant_id, canary_pct, early_pct, broad_pct, updated_at, updated_by)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id) do update
			set canary_pct = excluded.canary_pct, early_pct = excluded.early_pct, broad_pct = excluded.broad_pct,
			    updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			tenantID, r.Canary, r.Early, r.Broad, now, by); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select id, rollout_ring from devices where tenant_id = $1 and not ring_pinned and retired_at is null`, tenantID)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		var rings []int16
		for rows.Next() {
			var id uuid.UUID
			var ring int16
			if err := rows.Scan(&id, &ring); err != nil {
				rows.Close()
				return err
			}
			if want := RingForSizes(id, r); want != ring {
				ids = append(ids, id)
				rings = append(rings, want)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, `
			update devices d set rollout_ring = u.ring
			from unnest($1::uuid[], $2::smallint[]) as u(id, ring)
			where d.id = u.id and not d.ring_pinned`, ids, rings)
		moved = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: ring sizes: %w", err)
	}
	return moved, nil
}
