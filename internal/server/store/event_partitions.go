package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// eventPartitionLockKey is the advisory-lock key that serialises event
// partition maintenance across replicas. Any fixed value works; this one is the
// ASCII of "EVTPARTS" so it is recognisable in pg_locks and cannot collide with
// the per-tenant keys audit.go derives with hashtextextended.
const eventPartitionLockKey int64 = 0x4556545041525453

// isEventsPartitionName reports whether name has the shape of an events
// partition -- events_p<YYYYMM> or events_legacy -- the same shape 0076's
// events_drop_partition refuses anything else for. Keeping the Go-side check
// and the SQL-side check on one rule means the Go side can only ever short-
// circuit a name the SQL function would accept, never one it would refuse.
var isEventsPartitionName = regexp.MustCompile(`^events_(p[0-9]{6}|legacy)$`).MatchString

// ErrPartitionMaintenanceBusy is returned by DropEventPartition when another
// replica holds the maintenance lock. The caller retries on its next pass.
var ErrPartitionMaintenanceBusy = errors.New("store: event partition maintenance is running on another replica")

// ErrPartitionProtected is returned by DropEventPartition when the partition
// still holds an event no purge may take: one of a tenant under a legal hold,
// or one behind an open incident (retention.go, "What no purge may take").
// Nothing was dropped; the row-wise purge deals with the rest of it.
//
// The refusal is the plain drop's last word, and it stays that one: archiving
// is opt-in through DropEventPartitionArchiving, which moves the protected rows
// out instead.
var ErrPartitionProtected = errors.New("store: event partition holds events under a legal hold or behind an open incident")

// EventPartition describes one partition of the events table.
type EventPartition struct {
	Name string
	// From is the inclusive lower bound, nil for the legacy partition, which
	// starts at MINVALUE.
	From *time.Time
	// To is the exclusive upper bound.
	To     time.Time
	Legacy bool
}

// ListEventPartitions returns every partition of events, oldest first.
//
// The bounds are read back out of pg_get_expr's text ("FOR VALUES FROM (...) TO
// ('2025-02-01 00:00:00+00')") because the catalog stores them as a node tree;
// the offset in that text makes the cast independent of the session TimeZone.
func (db *DB) ListEventPartitions(ctx context.Context) ([]EventPartition, error) {
	var out []EventPartition
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select c.relname,
			       substring(pg_get_expr(c.relpartbound, c.oid) from 'FROM \(''([^'']+)''\)')::timestamptz,
			       substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz
			from pg_inherits i
			join pg_class c on c.oid = i.inhrelid
			where i.inhparent = 'public.events'::regclass
			order by 3`)
		if err != nil {
			return fmt.Errorf("list event partitions: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var p EventPartition
			if err := rows.Scan(&p.Name, &p.From, &p.To); err != nil {
				return fmt.Errorf("scan event partition: %w", err)
			}
			p.Legacy = p.Name == "events_legacy"
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// withEventPartitionLock runs fn inside a system transaction that holds the
// partition-maintenance advisory lock. When another replica holds it, fn is not
// run and acquired is false: the caller skips this pass, because the other
// replica is doing the same work and the next pass will see its result.
//
// Transaction-scoped (pg_try_advisory_xact_lock) so the lock cannot outlive a
// crashed worker or leak onto a pooled connection.
func (db *DB) withEventPartitionLock(ctx context.Context, fn func(context.Context, pgx.Tx) error) (acquired bool, err error) {
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select pg_try_advisory_xact_lock($1)`,
			eventPartitionLockKey).Scan(&acquired); err != nil {
			return fmt.Errorf("lock event partitions: %w", err)
		}
		if !acquired {
			return nil
		}
		return fn(ctx, tx)
	})
	return acquired, err
}

// EnsureEventPartitions creates the partitions for the current month and
// monthsAhead months after it, and returns how many it created. Safe to call
// from every replica and repeatedly: it takes the maintenance lock and skips the
// pass (0, nil) when another replica holds it.
func (db *DB) EnsureEventPartitions(ctx context.Context, monthsAhead int) (int, error) {
	var created int
	_, err := db.withEventPartitionLock(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select events_ensure_partitions($1)`, monthsAhead).Scan(&created); err != nil {
			return fmt.Errorf("ensure event partitions: %w", err)
		}
		return nil
	})
	return created, err
}

// EnsurePastEventPartitions creates the partitions for the monthsBehind months
// before the current one that do not have one, and returns how many it created.
// A late event -- from a laptop that was off the network -- is dated in a month
// that ingest accepts but that retention may long since have dropped, and with
// no default partition it would fail to insert. Months already covered by
// events_legacy are skipped. Safe from every replica, like EnsureEventPartitions.
func (db *DB) EnsurePastEventPartitions(ctx context.Context, monthsBehind int) (int, error) {
	var created int
	_, err := db.withEventPartitionLock(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select events_ensure_past_partitions($1)`, monthsBehind).Scan(&created); err != nil {
			return fmt.Errorf("ensure past event partitions: %w", err)
		}
		return nil
	})
	return created, err
}

// DropEventPartition drops one events partition by name. The SQL function
// refuses any name that is not an events partition, so a bad caller cannot turn
// this into a general DROP TABLE. ErrPartitionMaintenanceBusy means another
// replica holds the lock.
//
// Idempotent: a partition that is already gone (another replica dropped it
// between this caller's listing and its turn at the lock) is success, not an
// error. The check runs under the advisory lock, so it cannot race with another
// drop. A lock_timeout inside the SQL function (SQLSTATE 55P03: a long query
// holds the partition) is reported as ErrPartitionMaintenanceBusy too, because
// the right response is the same: try again on the next pass.
func (db *DB) DropEventPartition(ctx context.Context, name string) error {
	acquired, err := db.withEventPartitionLock(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// The idempotency short-circuit ("already gone, another replica dropped
		// it") must only wave a WELL-FORMED events partition name through.
		// Gating on the same shape the SQL function enforces keeps a caller
		// naming users/events/tenants -- or an injection like
		// "events_legacy; drop table users" -- on the refusal path, where the
		// function raises, rather than silently returning success.
		if isEventsPartitionName(name) {
			var exists bool
			if err := tx.QueryRow(ctx, `
				select exists (
					select 1
					from pg_inherits i
					join pg_class c on c.oid = i.inhrelid
					where i.inhparent = 'public.events'::regclass
					  and c.relnamespace = 'public'::regnamespace
					  and c.relname = $1)`, name).Scan(&exists); err != nil {
				return fmt.Errorf("check event partition %s: %w", name, err)
			}
			if !exists {
				return nil
			}
			// The last word before the DROP, in the same transaction and
			// under the maintenance lock: a partition holding a held or
			// open-case event is never dropped, whatever the caller's own
			// check (EventPartitionHasLiveRows) concluded. The
			// partition is read through the parent between its own bounds
			// (the application roles have no grant on a partition itself),
			// so the planner prunes the scan to exactly that partition.
			var lo *time.Time
			var hi time.Time
			if err := tx.QueryRow(ctx, `
				select substring(pg_get_expr(c.relpartbound, c.oid) from 'FROM \(''([^'']+)''\)')::timestamptz,
				       substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz
				from pg_class c
				where c.relnamespace = 'public'::regnamespace and c.relname = $1`, name,
			).Scan(&lo, &hi); err != nil {
				return fmt.Errorf("read bounds of event partition %s: %w", name, err)
			}
			var protected bool
			if err := tx.QueryRow(ctx, `
				select exists (
					select 1 from events e
					where e.occurred_at < $1
					  and ($2::timestamptz is null or e.occurred_at >= $2)
					  and `+eventIsProtected+`)`, hi, lo,
			).Scan(&protected); err != nil {
				return fmt.Errorf("check event partition %s for held events: %w", name, err)
			}
			if protected {
				return ErrPartitionProtected
			}
		}
		if _, err := tx.Exec(ctx, `select events_drop_partition($1)`, name); err != nil {
			return fmt.Errorf("drop event partition %s: %w", name, err)
		}
		return nil
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return ErrPartitionMaintenanceBusy
	}
	if err != nil {
		return err
	}
	if !acquired {
		return ErrPartitionMaintenanceBusy
	}
	return nil
}

// DropEventPartitionArchiving is DropEventPartition with an archive step in
// between: when the partition still holds protected rows -- one of a tenant
// under a legal hold, or one behind an open incident, the same eventIsProtected
// the plain drop's refusal runs (retention.go, "What no purge may take") -- it
// moves exactly those rows into events_archive (0133), and only then drops the
// partition. The unprotected rows leave with the partition drop itself, which
// the caller's liveness check (EventPartitionHasUnprotectedLiveRows) said are
// all past their tenants' windows. The plain drop keeps refusing on protected
// rows; archiving is this opt-in step, and it is what makes retention free the
// space a hold or an open case was pinning.
//
// One transaction, under the maintenance lock: the move and the DROP TABLE are
// all-or-nothing, so a crash never loses protected events and never moves one
// twice -- the archive's own primary key would refuse a second insert of a
// row that is already there. The move itself is one statement,
//
// 	with moved as (delete from events where <protected> returning *)
// 	insert into events_archive select * from moved
//
// so the delete and the insert see the same rows: the returned row count is
// the number of rows deleted and archived together, and a row ingest commits
// between a two-statement insert and delete is neither the hole a plain drop
// has nor one this one will add. Returns how many protected rows it moved --
// zero when the partition held none, which is the plain drop wearing the
// archive's name.
//
// The protected re-check runs at the same place the plain drop's does: under
// the maintenance lock, in the transaction that drops. A hold or an open case
// that arrived between the caller's liveness check and the move is archived,
// not dropped.
//
// Idempotent and lock-safe exactly like the plain drop: a partition that is
// already gone (another replica dropped it) is (0, nil), a well-formed name
// that was never made is (0, nil), and a lock_timeout or a busy lock is
// ErrPartitionMaintenanceBusy, the caller's "try again next pass". A name that
// is not an events partition name is left for events_drop_partition to refuse,
// where the plain drop leaves it too.
func (db *DB) DropEventPartitionArchiving(ctx context.Context, name string) (int64, error) {
	var archived int64
	acquired, err := db.withEventPartitionLock(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// The idempotency short-circuit ("already gone, another replica dropped
		// it") must only wave a WELL-FORMED events partition name through, for
		// the same reason as in DropEventPartition: a caller naming
		// users/tenants -- or an injection like "events_legacy; drop table
		// users" -- must reach the SQL function's refusal, not a silent (0, nil).
		if isEventsPartitionName(name) {
			var exists bool
			if err := tx.QueryRow(ctx, `
				select exists (
					select 1
					from pg_inherits i
					join pg_class c on c.oid = i.inhrelid
					where i.inhparent = 'public.events'::regclass
					  and c.relnamespace = 'public'::regnamespace
					  and c.relname = $1)`, name).Scan(&exists); err != nil {
				return fmt.Errorf("check event partition %s: %w", name, err)
			}
			if !exists {
				return nil
			}
			// The bounds read through the parent, so the planner prunes the
			// scan to exactly this partition, as in the plain drop.
			var lo *time.Time
			var hi time.Time
			if err := tx.QueryRow(ctx, `
				select substring(pg_get_expr(c.relpartbound, c.oid) from 'FROM \(''([^'']+)''\)')::timestamptz,
				       substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz
				from pg_class c
				where c.relnamespace = 'public'::regnamespace and c.relname = $1`, name,
			).Scan(&lo, &hi); err != nil {
				return fmt.Errorf("read bounds of event partition %s: %w", name, err)
			}
			// The archive's columns mirror events' one for one (0133), so the
			// position-based select is the whole row: RETURNING * and
			// INSERT ... SELECT * line up.
			tag, err := tx.Exec(ctx, `
				with moved as (
					delete from events e
					where e.occurred_at < $1
					  and ($2::timestamptz is null or e.occurred_at >= $2)
					  and `+eventIsProtected+`
					returning e.*
				)
				insert into events_archive
				select * from moved`, hi, lo)
			if err != nil {
				return fmt.Errorf("archive protected events in %s: %w", name, err)
			}
			archived = tag.RowsAffected()
		}
		if _, err := tx.Exec(ctx, `select events_drop_partition($1)`, name); err != nil {
			return fmt.Errorf("drop event partition %s: %w", name, err)
		}
		return nil
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return 0, ErrPartitionMaintenanceBusy
	}
	if err != nil {
		return 0, err
	}
	if !acquired {
		return 0, ErrPartitionMaintenanceBusy
	}
	return archived, nil
}

// partition p and the planner's row estimate for it (pg_class.reltuples, which
// is -1 for a never-analysed table and is reported as 0). Called before a drop
// so the audit entries can say whose data left and roughly how much; the
// estimate is deliberately not a count(*), which would read the whole partition
// that is about to be thrown away.
func (db *DB) EventPartitionContents(ctx context.Context, p EventPartition) (tenants []uuid.UUID, estimatedRows int64, err error) {
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select coalesce(max(greatest(c.reltuples, 0))::bigint, 0)
			from pg_class c
			where c.relnamespace = 'public'::regnamespace and c.relname = $1`,
			p.Name).Scan(&estimatedRows); err != nil {
			return fmt.Errorf("estimate event partition %s: %w", p.Name, err)
		}
		rows, err := tx.Query(ctx, `
			select distinct tenant_id
			from events
			where occurred_at < $1
			  and ($2::timestamptz is null or occurred_at >= $2)`, p.To, p.From)
		if err != nil {
			return fmt.Errorf("list tenants in event partition %s: %w", p.Name, err)
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan tenant in event partition %s: %w", p.Name, err)
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	return tenants, estimatedRows, err
}

// EventPartitionHasLiveRows reports whether partition p still holds any event
// that retention requires keeping: one for a tenant whose cutoff is at or before
// the event's time, or for a tenant not listed at all (an unknown tenant counts
// as keep, so a tenant missing from the caller's snapshot never loses data), or
// one no purge may take whatever its age -- a tenant's under a legal hold, or
// one behind an open incident (retention.go, "What no purge may take").
//
// tenants and cutoffs are parallel: cutoffs[i] is the instant before which
// tenants[i]'s events have expired. The occurred_at bounds are the partition's
// own, so the planner prunes the scan to exactly that partition.
func (db *DB) EventPartitionHasLiveRows(ctx context.Context, p EventPartition, tenants []uuid.UUID, cutoffs []time.Time) (bool, error) {
	if len(tenants) != len(cutoffs) {
		return false, errors.New("store: tenants and cutoffs must have the same length")
	}
	// Passed as text and cast in SQL: it keeps the array encoding independent of
	// how the driver represents a slice of 16-byte arrays.
	ids := make([]string, len(tenants))
	for i, t := range tenants {
		ids[i] = t.String()
	}

	var live bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (
				select 1
				from events e
				left join unnest($1::text[], $2::timestamptz[]) w(t, c)
				       on w.t::uuid = e.tenant_id
				where e.occurred_at < $3
				  and ($4::timestamptz is null or e.occurred_at >= $4)
				  and (w.t is null or e.occurred_at >= w.c or `+eventIsProtected+`))`,
			ids, cutoffs, p.To, p.From).Scan(&live)
	})
	if err != nil {
		return false, fmt.Errorf("check event partition %s: %w", p.Name, err)
	}
	return live, nil
}

// EventPartitionHasUnprotectedLiveRows reports whether partition p holds any
// event retention must keep in the live table, as opposed to archiving: a row
// still inside its tenant's window, or one of a tenant not listed at all (an
// unknown tenant counts as keep, as in EventPartitionHasLiveRows, so a tenant
// missing from the caller's snapshot never loses data). It is the keep/drop
// decision for the archiving drop (DropEventPartitionArchiving):
//
//   - true  -> the partition keeps a row the row-wise sweep still owns, so it
//     must not be dropped at all; the row-wise purge takes the expired rows out
//     one at a time, as it always has.
//   - false -> every row of a tenant the snapshot knows is either protected
//     (a hold or an open case) or already past its window. The partition is
//     safe to drop: the archiving drop moves the protected rows to
//     events_archive, and the rest leave with the DROP -- a protected row of a
//     known tenant no longer pins the month; the archive keeps it. (A row of
//     an unknown tenant still keeps the partition whatever its protection,
//     for the reason above.)
//
// It is EventPartitionHasLiveRows with one clause changed: the
//
//	w.t is null or e.occurred_at >= w.c or <protected>
//
// becomes
//
//	w.t is null or (e.occurred_at >= w.c and not <protected>)
//
// so that a protected row of a KNOWN tenant no longer blocks the drop (the
// archive has somewhere to put it), while a row of an unknown tenant still
// keeps the partition whatever its protection -- the snapshot does not know
// that tenant's windows, and the archiving drop's move predicate would then
// be decided without them.
func (db *DB) EventPartitionHasUnprotectedLiveRows(ctx context.Context, p EventPartition, tenants []uuid.UUID, cutoffs []time.Time) (bool, error) {
	if len(tenants) != len(cutoffs) {
		return false, errors.New("store: tenants and cutoffs must have the same length")
	}
	ids := make([]string, len(tenants))
	for i, t := range tenants {
		ids[i] = t.String()
	}

	var live bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (
				select 1
				from events e
				left join unnest($1::text[], $2::timestamptz[]) w(t, c)
				       on w.t::uuid = e.tenant_id
			where e.occurred_at < $3
			  and ($4::timestamptz is null or e.occurred_at >= $4)
			  and (w.t is null
					or (e.occurred_at >= w.c and not (`+eventIsProtected+`))))`,
			ids, cutoffs, p.To, p.From).Scan(&live)
	})
	if err != nil {
		return false, fmt.Errorf("check event partition %s: %w", p.Name, err)
	}
	return live, nil
}
