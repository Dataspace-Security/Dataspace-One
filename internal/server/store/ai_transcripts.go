package store

import (
	"context"
	"errors"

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

// SetAITranscript turns keeping that text on or off. Text already kept stays.
func (db *DB) SetAITranscript(ctx context.Context, tenantID uuid.UUID, on bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update tenants set ai_transcript = $2 where id = $1`, tenantID, on)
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
