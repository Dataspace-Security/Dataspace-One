package store

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IncidentRelated returns, for the single-incident read (G6), the other
// incidents about the same person or on the same device -- newest first, at
// most limit -- and how many other incidents the same person has in total.
// Scoped by RLS like every tenant read; the person is compared as recorded,
// before any pseudonymising, which the caller applies to what it shows.
func (db *DB) IncidentRelated(ctx context.Context, tenantID uuid.UUID, inc Incident, limit int) ([]uuid.UUID, int, error) {
	if limit <= 0 || limit > 20 {
		limit = 3
	}
	var ids []uuid.UUID
	var samePerson int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from incidents
			where id <> $1
			  and (($2::text <> '' and user_ref = $2) or ($3::uuid is not null and device_id = $3))
			order by last_seen desc, id desc
			limit $4`, inc.ID, inc.UserRef, inc.DeviceID, limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if inc.UserRef == "" {
			return nil
		}
		return tx.QueryRow(ctx,
			`select count(*) from incidents where id <> $1 and user_ref = $2`,
			inc.ID, inc.UserRef).Scan(&samePerson)
	})
	return ids, samePerson, err
}

// IncidentSummary is what the queue's "What happened" sentence is built from:
// the incident's highest-scoring event (the newest among equals) -- its file,
// what was found in it, where it went and on which account kind.
type IncidentSummary struct {
	Operation          string          `json:"operation"`
	ObjectPath         string          `json:"object_path,omitempty"`
	ObjectSize         int64           `json:"object_size,omitempty"`
	Label              string          `json:"label,omitempty"`
	Matches            json.RawMessage `json:"matches"`
	DestinationKind    string          `json:"destination_kind,omitempty"`
	DestinationDetail  string          `json:"destination_detail,omitempty"`
	DestinationAccount string          `json:"destination_account,omitempty"`
	Verdict            string          `json:"verdict"`
	Enforced           bool            `json:"enforced"`
}

// IncidentSummaries reads one summary per incident, for a page of the queue,
// in one statement.
func (db *DB) IncidentSummaries(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]IncidentSummary, error) {
	out := make(map[uuid.UUID]IncidentSummary, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct on (incident_id)
			       incident_id, operation, coalesce(object_path, ''), coalesce(object_size, 0),
			       coalesce(label, ''), matches, coalesce(destination_kind, ''),
			       coalesce(destination_detail, ''), coalesce(destination_account, ''),
			       verdict, enforced
			from events
			where incident_id = any($1)
			order by incident_id, risk_score desc, occurred_at desc`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var s IncidentSummary
			if err := rows.Scan(&id, &s.Operation, &s.ObjectPath, &s.ObjectSize, &s.Label, &s.Matches,
				&s.DestinationKind, &s.DestinationDetail, &s.DestinationAccount,
				&s.Verdict, &s.Enforced); err != nil {
				return err
			}
			out[id] = s
		}
		return rows.Err()
	})
	return out, err
}
