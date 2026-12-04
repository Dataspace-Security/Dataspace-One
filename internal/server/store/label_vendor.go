package store

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LabelVendorMap maps a vendor sensitivity-label id to a built-in rank name.
type LabelVendorMap struct {
	Vendor        string `json:"vendor"`
	VendorLabelID string `json:"vendor_label_id"`
	RankName      string `json:"rank_name"`
}

// PutLabelVendorMap upserts one mapping.
func (db *DB) PutLabelVendorMap(ctx context.Context, tenantID uuid.UUID, row LabelVendorMap) error {
	vendor := strings.ToLower(strings.TrimSpace(row.Vendor))
	id := strings.TrimSpace(row.VendorLabelID)
	rank := strings.ToUpper(strings.TrimSpace(row.RankName))
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into label_vendor_map (tenant_id, vendor, vendor_label_id, rank_name)
			values ($1, $2, $3, $4)
			on conflict (tenant_id, vendor, vendor_label_id) do update set
				rank_name = excluded.rank_name`,
			tenantID, vendor, id, rank)
		return err
	})
}

// ListLabelVendorMaps returns every mapping for the tenant.
func (db *DB) ListLabelVendorMaps(ctx context.Context, tenantID uuid.UUID) ([]LabelVendorMap, error) {
	var out []LabelVendorMap
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select vendor, vendor_label_id, rank_name
			from label_vendor_map order by vendor, vendor_label_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r LabelVendorMap
			if err := rows.Scan(&r.Vendor, &r.VendorLabelID, &r.RankName); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteLabelVendorMap removes one mapping.
func (db *DB) DeleteLabelVendorMap(ctx context.Context, tenantID uuid.UUID, vendor, vendorLabelID string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			delete from label_vendor_map
			where vendor = $1 and vendor_label_id = $2`,
			strings.ToLower(strings.TrimSpace(vendor)), strings.TrimSpace(vendorLabelID))
		return err
	})
}

// LookupLabelVendorRank returns the mapped rank name, or empty when unknown.
func (db *DB) LookupLabelVendorRank(ctx context.Context, tenantID uuid.UUID, vendor, vendorLabelID string) (string, error) {
	var rank string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select rank_name from label_vendor_map
			where vendor = $1 and vendor_label_id = $2`,
			strings.ToLower(strings.TrimSpace(vendor)), strings.TrimSpace(vendorLabelID)).Scan(&rank)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return rank, err
}
