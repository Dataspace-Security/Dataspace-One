package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The event stream (0536): consumers and the outbox they read. See the
// migration for why a position is (transaction id, sequence) and why a read
// stops at the oldest running transaction.

// StreamRetention is how long outbox rows are kept.
const StreamRetention = 7 * 24 * time.Hour

// Stream kinds.
var StreamKinds = []string{"event", "incident", "audit"}

// Errors the API maps to statuses.
var (
	ErrStreamConsumerNotFound = errors.New("store: stream consumer not found")
	ErrStreamConsumerExists   = errors.New("store: a stream consumer with that name already exists")
	ErrStreamCursor           = errors.New("store: malformed stream cursor")
	ErrStreamCursorAhead      = errors.New("store: that cursor is past anything delivered")
)

// StreamCursor is a position in the outbox.
type StreamCursor struct {
	XID uint64
	Seq int64
}

func (c StreamCursor) String() string {
	return strconv.FormatUint(c.XID, 10) + "-" + strconv.FormatInt(c.Seq, 10)
}

// Less orders two cursors.
func (c StreamCursor) Less(o StreamCursor) bool {
	return c.XID < o.XID || (c.XID == o.XID && c.Seq < o.Seq)
}

// ParseStreamCursor reads "xid-seq".
func ParseStreamCursor(s string) (StreamCursor, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok {
		return StreamCursor{}, ErrStreamCursor
	}
	x, err1 := strconv.ParseUint(a, 10, 64)
	n, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || n < 0 {
		return StreamCursor{}, ErrStreamCursor
	}
	return StreamCursor{XID: x, Seq: n}, nil
}

// StreamConsumer is one consumer.
type StreamConsumer struct {
	TenantID     uuid.UUID  `json:"-"`
	ID           uuid.UUID  `json:"id"`
	Name         string     `json:"name"`
	Kinds        []string   `json:"kinds"`
	Mode         string     `json:"mode"`
	PushURL      string     `json:"push_url,omitempty"`
	SecretSealed []byte     `json:"-"`
	Enabled      bool       `json:"enabled"`
	Cursor       string     `json:"cursor"`
	Delivered    int64      `json:"delivered"`
	LastOKAt     *time.Time `json:"last_ok_at,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	LastErrorAt  *time.Time `json:"last_error_at,omitempty"`
	Failures     int        `json:"failures"`
	CreatedAt    time.Time  `json:"created_at"`
	// Pending is how many readable rows are past the cursor (capped at
	// 10,001 so the count stays cheap); filled by the list call.
	Pending int `json:"pending"`
}

const streamConsumerCols = `tenant_id, id, name, kinds, mode, push_url, secret_sealed, enabled,
	cursor_xid::text, cursor_seq, delivered, last_ok_at, last_error, last_error_at, failures, created_at`

func scanStreamConsumer(row pgx.Row) (StreamConsumer, error) {
	var (
		c   StreamConsumer
		xid string
		seq int64
	)
	err := row.Scan(&c.TenantID, &c.ID, &c.Name, &c.Kinds, &c.Mode, &c.PushURL, &c.SecretSealed,
		&c.Enabled, &xid, &seq, &c.Delivered, &c.LastOKAt, &c.LastError, &c.LastErrorAt, &c.Failures, &c.CreatedAt)
	if err != nil {
		return StreamConsumer{}, err
	}
	c.Cursor = xid + "-" + strconv.FormatInt(seq, 10)
	return c, nil
}

// CreateStreamConsumerTx adds a consumer whose cursor starts at "now": the
// oldest transaction still running, so nothing committed from here on is
// missed and nothing from before is replayed.
func (db *DB) CreateStreamConsumerTx(ctx context.Context, tx pgx.Tx, c StreamConsumer, by uuid.UUID) (StreamConsumer, error) {
	c.ID = NewID()
	row := tx.QueryRow(ctx, `
		insert into stream_consumers (tenant_id, id, name, kinds, mode, push_url, secret_sealed,
		                              cursor_xid, cursor_seq, created_by)
		values ($1, $2, $3, $4, $5, $6, $7, pg_snapshot_xmin(pg_current_snapshot()), 0, $8)
		returning `+streamConsumerCols,
		c.TenantID, c.ID, c.Name, c.Kinds, c.Mode, c.PushURL, c.SecretSealed, by)
	out, err := scanStreamConsumer(row)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return StreamConsumer{}, ErrStreamConsumerExists
	}
	return out, err
}

// ListStreamConsumers is the workspace's consumers with their backlog.
func (db *DB) ListStreamConsumers(ctx context.Context, tenantID uuid.UUID) ([]StreamConsumer, error) {
	out := []StreamConsumer{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+streamConsumerCols+` from stream_consumers order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanStreamConsumer(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			cur, _ := ParseStreamCursor(out[i].Cursor)
			if err := tx.QueryRow(ctx, `
				select count(*) from (
				    select 1 from stream_outbox
				    where kind = any($1) and (xid, seq) > ($2::text::xid8, $3)
				      and xid < pg_snapshot_xmin(pg_current_snapshot())
				    limit 10001) p`, out[i].Kinds, strconv.FormatUint(cur.XID, 10), cur.Seq,
			).Scan(&out[i].Pending); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// GetStreamConsumer reads one consumer.
func (db *DB) GetStreamConsumer(ctx context.Context, tenantID, id uuid.UUID) (StreamConsumer, error) {
	var c StreamConsumer
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanStreamConsumer(tx.QueryRow(ctx, `select `+streamConsumerCols+` from stream_consumers where id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return StreamConsumer{}, ErrStreamConsumerNotFound
	}
	return c, err
}

// DeleteStreamConsumerTx removes a consumer.
func (db *DB) DeleteStreamConsumerTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (StreamConsumer, error) {
	c, err := scanStreamConsumer(tx.QueryRow(ctx, `delete from stream_consumers where id = $1 returning `+streamConsumerCols, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return StreamConsumer{}, ErrStreamConsumerNotFound
	}
	return c, err
}

// SetStreamConsumerEnabledTx pauses or resumes a consumer.
func (db *DB) SetStreamConsumerEnabledTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, enabled bool) error {
	tag, err := tx.Exec(ctx, `update stream_consumers set enabled = $2, failures = 0, next_push_at = null where id = $1`, id, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStreamConsumerNotFound
	}
	return nil
}

// StreamRecord is one outbox row as delivered.
type StreamRecord struct {
	Cursor  string          `json:"cursor"`
	Kind    string          `json:"kind"`
	ID      uuid.UUID       `json:"id"`
	At      time.Time       `json:"at"`
	Payload json.RawMessage `json:"data"`
}

// ReadStream is up to limit readable rows of kinds after from: rows whose
// transaction is older than every transaction still running, so a later
// read can never find a row that belongs before one already returned.
func (db *DB) ReadStream(ctx context.Context, tenantID uuid.UUID, kinds []string, from StreamCursor, limit int) ([]StreamRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	out := []StreamRecord{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select xid::text, seq, kind, ref_id, created_at, payload::text
			from stream_outbox
			where kind = any($1) and (xid, seq) > ($2::text::xid8, $3)
			  and xid < pg_snapshot_xmin(pg_current_snapshot())
			order by xid, seq
			limit $4`, kinds, strconv.FormatUint(from.XID, 10), from.Seq, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				r       StreamRecord
				xid     string
				seq     int64
				payload string
			)
			if err := rows.Scan(&xid, &seq, &r.Kind, &r.ID, &r.At, &payload); err != nil {
				return err
			}
			r.Cursor = xid + "-" + strconv.FormatInt(seq, 10)
			r.Payload = json.RawMessage(payload)
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: read stream: %w", err)
	}
	return out, nil
}

// AckStream moves a consumer's cursor forward to to, counting delivered
// records. It never moves a cursor back (an old acknowledgement arriving
// late is ignored), and refuses a cursor past the readable horizon, which
// no delivery could have produced.
func (db *DB) AckStream(ctx context.Context, tenantID, id uuid.UUID, to StreamCursor, delivered int, now time.Time) (string, error) {
	var cur string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var ahead bool
		if err := tx.QueryRow(ctx, `select $1::text::xid8 >= pg_snapshot_xmin(pg_current_snapshot())`,
			strconv.FormatUint(to.XID, 10)).Scan(&ahead); err != nil {
			return err
		}
		if ahead {
			return ErrStreamCursorAhead
		}
		var xid string
		var seq int64
		err := tx.QueryRow(ctx, `
			update stream_consumers set
			    -- Both read the row's old cursor, so they agree.
			    cursor_xid = case when (cursor_xid, cursor_seq) < ($2::text::xid8, $3::bigint)
			                      then $2::text::xid8 else cursor_xid end,
			    cursor_seq = case when (cursor_xid, cursor_seq) < ($2::text::xid8, $3::bigint)
			                      then $3::bigint else cursor_seq end,
			    delivered = delivered + $4, last_ok_at = $5, failures = 0, last_error = '',
			    next_push_at = null
			where id = $1
			returning cursor_xid::text, cursor_seq`,
			id, strconv.FormatUint(to.XID, 10), to.Seq, delivered, now).Scan(&xid, &seq)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStreamConsumerNotFound
		}
		cur = xid + "-" + strconv.FormatInt(seq, 10)
		return err
	})
	return cur, err
}

// NoteStreamPushFailure records a failed push and when to try again.
func (db *DB) NoteStreamPushFailure(ctx context.Context, tenantID, id uuid.UUID, msg string, next, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update stream_consumers set last_error = left($2, 500), last_error_at = $3,
			    failures = failures + 1, next_push_at = $4
			where id = $1`, id, msg, now, next)
		return err
	})
}

// DuePushConsumers is every enabled push consumer whose next attempt is due,
// across workspaces (the pusher serves them all).
func (db *DB) DuePushConsumers(ctx context.Context, now time.Time, limit int) ([]StreamConsumer, error) {
	var out []StreamConsumer
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+streamConsumerCols+` from stream_consumers
			where mode = 'push' and enabled and (next_push_at is null or next_push_at <= $1)
			order by coalesce(next_push_at, created_at) limit $2`, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanStreamConsumer(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// PruneStream deletes outbox rows older than the retention window.
func (db *DB) PruneStream(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from stream_outbox where created_at < $1`, now.Add(-StreamRetention))
		n = tag.RowsAffected()
		return err
	})
	return n, err
}
