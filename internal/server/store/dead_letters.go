package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Dead-letter store (0414).

const (
	// DeadLetterRetention is how long a refused event is kept.
	DeadLetterRetention = 30 * 24 * time.Hour
	// MaxDeadLettersPerTenant bounds the store per tenant; oldest go first.
	MaxDeadLettersPerTenant = 10000
	// MaxDeadLetterBytes bounds one stored event.
	MaxDeadLetterBytes = 64 << 10
)

// ErrDeadLetterNotFound is an id this tenant does not have.
var ErrDeadLetterNotFound = errors.New("store: dead letter not found")

// DeadLetter is one refused event.
type DeadLetter struct {
	ID           uuid.UUID       `json:"id"`
	DeviceID     uuid.UUID       `json:"device_id"`
	EventID      string          `json:"event_id"`
	ReasonCode   string          `json:"reason_code"`
	Message      string          `json:"message"`
	Raw          json.RawMessage `json:"raw,omitempty"`
	ReceivedAt   time.Time       `json:"received_at"`
	ReplayCount  int             `json:"replay_count"`
	LastReplayAt *time.Time      `json:"last_replay_at,omitempty"`
}

// AddDeadLetters keeps refused events, then trims the tenant to its bound.
// Raw is replaced by a stub when it is larger than MaxDeadLetterBytes: the
// reason is still kept, and the event is marked as not replayable.
func (db *DB) AddDeadLetters(ctx context.Context, tenantID uuid.UUID, rows []DeadLetter, now time.Time) error {
	if len(rows) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, r := range rows {
			raw := r.Raw
			if len(raw) > MaxDeadLetterBytes || !json.Valid(raw) || !utf8.Valid(raw) {
				raw = json.RawMessage(`{"truncated":true}`)
			}
			msg := r.Message
			if len(msg) > 1000 {
				msg = msg[:1000]
			}
			ev := r.EventID
			if len(ev) > 200 {
				ev = ev[:200]
			}
			if _, err := tx.Exec(ctx, `
				insert into dead_letter_events (id, tenant_id, device_id, event_id, reason_code, message, raw, received_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8)`,
				NewID(), tenantID, r.DeviceID, ev, r.ReasonCode, msg, string(raw), now); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			delete from dead_letter_events where id in (
			    select id from dead_letter_events where tenant_id = $1
			    order by received_at desc offset $2)`, tenantID, MaxDeadLettersPerTenant)
		return err
	})
}

// ListDeadLetters lists the newest refused events, without their payloads,
// and counts them by reason.
func (db *DB) ListDeadLetters(ctx context.Context, tenantID uuid.UUID, reason string, limit int) ([]DeadLetter, map[string]int, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var out []DeadLetter
	counts := map[string]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, device_id, event_id, reason_code, message, received_at, replay_count, last_replay_at
			from dead_letter_events
			where ($1 = '' or reason_code = $1)
			order by received_at desc limit $2`, reason, limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d DeadLetter
			if err := rows.Scan(&d.ID, &d.DeviceID, &d.EventID, &d.ReasonCode, &d.Message, &d.ReceivedAt,
				&d.ReplayCount, &d.LastReplayAt); err != nil {
				rows.Close()
				return err
			}
			out = append(out, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		crows, err := tx.Query(ctx, `select reason_code, count(*) from dead_letter_events group by reason_code`)
		if err != nil {
			return err
		}
		defer crows.Close()
		for crows.Next() {
			var code string
			var n int
			if err := crows.Scan(&code, &n); err != nil {
				return err
			}
			counts[code] = n
		}
		return crows.Err()
	})
	return out, counts, err
}

// GetDeadLetter reads one refused event with its payload.
func (db *DB) GetDeadLetter(ctx context.Context, tenantID, id uuid.UUID) (DeadLetter, error) {
	var d DeadLetter
	var raw string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		defer func() { d.Raw = json.RawMessage(raw) }()
		return tx.QueryRow(ctx, `
			select id, device_id, event_id, reason_code, message, raw, received_at, replay_count, last_replay_at
			from dead_letter_events where id = $1`, id).
			Scan(&d.ID, &d.DeviceID, &d.EventID, &d.ReasonCode, &d.Message, &raw, &d.ReceivedAt,
				&d.ReplayCount, &d.LastReplayAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrDeadLetterNotFound
	}
	return d, err
}

// NoteDeadLetterReplay records a replay that was refused again.
func (db *DB) NoteDeadLetterReplay(ctx context.Context, tenantID, id uuid.UUID, code, message string, now time.Time) error {
	if len(message) > 1000 {
		message = message[:1000]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update dead_letter_events
			set replay_count = replay_count + 1, last_replay_at = $2, reason_code = $3, message = $4
			where id = $1`, id, now, code, message)
		return err
	})
}

// DeleteDeadLetter removes one (replayed, or not wanted).
func (db *DB) DeleteDeadLetter(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from dead_letter_events where id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrDeadLetterNotFound
		}
		return err
	})
}

// PurgeDeadLetters removes refused events older than the retention, across
// tenants. Returns how many went.
func (db *DB) PurgeDeadLetters(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from dead_letter_events where received_at < $1`, now.Add(-DeadLetterRetention))
		n = tag.RowsAffected()
		return err
	})
	return n, err
}
