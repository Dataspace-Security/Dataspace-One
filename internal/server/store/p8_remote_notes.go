package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RemoteSessionNote is one saved technician note on a remote session
// (gaps-p8, GB8).
type RemoteSessionNote struct {
	ID          uuid.UUID `json:"id"`
	SessionID   uuid.UUID `json:"session_id"`
	AuthorEmail string    `json:"author_email"`
	Body        string    `json:"body"`
	CreatedAt   time.Time `json:"created_at"`
}

// RemoteNoteMax is the longest note, in characters.
const RemoteNoteMax = 2000

// AddRemoteSessionNoteTx saves a note inside the caller's tenant transaction,
// so the audit row can commit with it.
func AddRemoteSessionNoteTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID uuid.UUID,
	authorID *uuid.UUID, authorEmail, body string, now time.Time) (RemoteSessionNote, error) {
	n := RemoteSessionNote{ID: NewID(), SessionID: sessionID, AuthorEmail: authorEmail,
		Body: body, CreatedAt: now.UTC().Truncate(time.Microsecond)}
	if _, err := tx.Exec(ctx, `
		insert into remote_session_notes (id, tenant_id, session_id, author_id, author_email, body, created_at)
		values ($1, $2, $3, $4, $5, $6, $7)`,
		n.ID, tenantID, sessionID, authorID, authorEmail, body, n.CreatedAt); err != nil {
		return RemoteSessionNote{}, fmt.Errorf("store: add remote session note: %w", err)
	}
	return n, nil
}

// RemoteSessionNotes lists a session's notes, oldest first.
func (db *DB) RemoteSessionNotes(ctx context.Context, tenantID, sessionID uuid.UUID) ([]RemoteSessionNote, error) {
	out := []RemoteSessionNote{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, session_id, author_email, body, created_at
			from remote_session_notes where session_id = $1
			order by created_at, id`, sessionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n RemoteSessionNote
			if err := rows.Scan(&n.ID, &n.SessionID, &n.AuthorEmail, &n.Body, &n.CreatedAt); err != nil {
				return err
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: remote session notes: %w", err)
	}
	return out, nil
}
