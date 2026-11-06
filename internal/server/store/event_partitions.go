package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// eventPartitionLockKey is the advisory-lock key that serialises event
// partition maintenance across replicas. Any fixed value works; this one is the
// ASCII of "EVTPARTS" so it is recognisable in pg_locks and cannot collide with
// the per-tenant keys audit.go derives with hashtextextended.
const eventPartitionLockKey int64 = 0x4556545041525453

// ErrPartitionMaintenanceBusy is returned by DropEventPartition when another
// replica holds the maintenance lock. The caller retries on its next pass.
var ErrPartitionMaintenanceBusy = errors.New("store: event partition maintenance is running on another replica")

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

// DropEventPartition drops one events partition by name. The SQL function
// refuses any name that is not an events partition, so a bad caller cannot turn
// this into a general DROP TABLE. ErrPartitionMaintenanceBusy means another
// replica holds the lock.
func (db *DB) DropEventPartition(ctx context.Context, name string) error {
	acquired, err := db.withEventPartitionLock(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select events_drop_partition($1)`, name); err != nil {
			return fmt.Errorf("drop event partition %s: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !acquired {
		return ErrPartitionMaintenanceBusy
	}
	return nil
}

// EventPartitionHasLiveRows reports whether partition p still holds any event
// that retention requires keeping: one for a tenant whose cutoff is at or before
// the event's time, or for a tenant not listed at all (an unknown tenant counts
// as keep, so a tenant missing from the caller's snapshot never loses data).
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
				  and (w.t is null or e.occurred_at >= w.c))`,
			ids, cutoffs, p.To, p.From).Scan(&live)
	})
	if err != nil {
		return false, fmt.Errorf("check event partition %s: %w", p.Name, err)
	}
	return live, nil
}
