package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoTranscript means this event has no kept prompt or response text.
var ErrNoTranscript = errors.New("store: no transcript")

// AITranscript reports whether this workspace keeps AI prompt and response text.
func (db *DB) AITranscript(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var on bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select ai_transcript from tenants where id = $1`, tenantID).Scan(&on)
	})
	return on, err
}

// SetAITranscript turns keeping that text on or off. Turning it off deletes
// every kept transcript for the tenant in the same transaction: opt-out must
// not leave prompt bodies behind (N1).
func (db *DB) SetAITranscript(ctx context.Context, tenantID uuid.UUID, on bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update tenants set ai_transcript = $2 where id = $1`, tenantID, on); err != nil {
			return err
		}
		if on {
			return nil
		}
		_, err := tx.Exec(ctx, `delete from ai_transcripts where tenant_id = $1`, tenantID)
		return err
	})
}

func keepTranscript(ctx context.Context, tx pgx.Tx, tenantID, eventID uuid.UUID, ev IncomingEvent) error {
	if ev.Transcript == "" || len(ev.Transcript) > 4096 {
		return nil
	}
	if ev.Channel != "ai_prompt" && ev.Channel != "ai_response" {
		return nil
	}
	var on bool
	if err := tx.QueryRow(ctx, `select ai_transcript from tenants where id = $1`, tenantID).Scan(&on); err != nil {
		return err
	}
	if !on {
		return nil
	}
	_, err := tx.Exec(ctx, `
		insert into ai_transcripts (tenant_id, event_id, body) values ($1, $2, $3)
		on conflict do nothing`, tenantID, eventID, ev.Transcript)
	return err
}

// EventTranscript returns the kept text. ErrNoTranscript when there is none.
func (db *DB) EventTranscript(ctx context.Context, tenantID, eventID uuid.UUID) (string, error) {
	var body string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select body from ai_transcripts where tenant_id = $1 and event_id = $2`,
			tenantID, eventID).Scan(&body)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoTranscript
		}
		return err
	})
	return body, err
}

// deleteTranscriptsForEvents removes kept AI text for the given event row ids
// (events.id). Called inside the same transaction that deletes those events so
// prompt bodies cannot outlive the row they belong to.
func deleteTranscriptsForEvents(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, eventIDs []uuid.UUID) error {
	if len(eventIDs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		delete from ai_transcripts
		where tenant_id = $1 and event_id = any($2)`, tenantID, eventIDs)
	return err
}

// PurgeOrphanAITranscripts deletes kept text whose event row is gone from both
// events and events_archive (partition drops leave orphans). Bounded by limit.
func (db *DB) PurgeOrphanAITranscripts(ctx context.Context, tenantID uuid.UUID, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select t.event_id from ai_transcripts t
				where t.tenant_id = $1
				  and not exists (
					select 1 from events e
					where e.tenant_id = t.tenant_id and e.id = t.event_id)
				  and not exists (
					select 1 from events_archive e
					where e.tenant_id = t.tenant_id and e.id = t.event_id)
				limit $2
			)
			delete from ai_transcripts
			where tenant_id = $1 and event_id in (select event_id from doomed)`,
			tenantID, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge orphan ai transcripts: %w", err)
	}
	return n, nil
}
