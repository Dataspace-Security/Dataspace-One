package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Server-side paging, totals and folding of the event list (GA12).
//
// The console's event list was a keyset cursor and nothing else: no total,
// so no "Showing 1-8 of 61 groups · 218 events", no "Page 1 of 3", and the
// band counted only the rows a browser happened to have loaded. Repeats were
// folded client-side over the loaded page, so a burst that straddled a page
// boundary showed as two groups with two wrong counts.
//
// Here the fold happens over every event the filters match, the totals are
// over that same set, and the page is an offset into the folded groups. An
// offset rather than a cursor because the footer's "Last page" button needs
// one; the console stops polling once it is off page one, so rows arriving at
// the head cannot shuffle a page somebody is reading.

// RepeatWindow is how close two identical events must be to fold into one
// group: "the same file to the same place on the same device within an
// hour", the burst the incident model itself is built on. Gap-based (each
// event within an hour of the previous one), so the rule does not depend on
// which clock-hour boundary a time zone puts in the middle of a burst.
const RepeatWindow = time.Hour

// MaxOccurrences bounds the per-group occurrence list a page carries. The
// count is always exact; the list behind "show each" stops here and says so.
const MaxOccurrences = 50

// EventOccurrence is one event inside a folded group: enough for the "show
// each" list and the incident timeline's occurrences, nothing more.
type EventOccurrence struct {
	ID         uuid.UUID `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	Operation  string    `json:"operation"`
	Verdict    string    `json:"verdict"`
	Enforced   bool      `json:"enforced"`
	ObjectSize int64     `json:"object_size,omitempty"`
}

// EventGroup is a run of repeats: the same device, channel, file,
// destination and outcome, each within RepeatWindow of the last. Rep is the
// newest event of the run. With folding off every event is its own group.
type EventGroup struct {
	Rep         Event
	Count       int
	First       time.Time
	Last        time.Time
	Occurrences []EventOccurrence
}

// EventCounts is the filtered set summarised: how many events, how many a
// policy blocked or would have (block, quarantine), how many warned or asked
// for a reason (warn, justify), how many carry a reason the person gave, and
// the split by channel.
type EventCounts struct {
	Events  int `json:"events"`
	Blocked int `json:"blocked"`
	// BlockedEnforced is how many of Blocked a device actually stopped; the
	// rest were recorded by a device that only monitors ("would have been").
	BlockedEnforced int            `json:"blocked_enforced"`
	Warned          int            `json:"warned"`
	Justified       int            `json:"justified"`
	ByChannel       map[string]int `json:"by_channel"`
}

// EventGroupPage is one page of folded groups with the totals behind it.
type EventGroupPage struct {
	Groups      []EventGroup
	TotalGroups int
	Counts      EventCounts
}

// eventGroupsCTE folds the filtered events into groups. A new group starts
// whenever an event is more than RepeatWindow after the previous one with
// the same key ($20 seconds), or for every event when folding is off ($19).
const eventGroupsCTE = `
	with f as (
		select id, device_id, channel, coalesce(object_path, '') as p,
		       coalesce(destination_kind, '') as dk, coalesce(destination_detail, '') as dd,
		       verdict, enforced, occurred_at, operation, coalesce(object_size, 0) as sz
		from events
		where ` + eventFilterSQL + `
	), k as (
		select f.*,
		       case when $19::bool
		             and lag(occurred_at) over w >= occurred_at - make_interval(secs => $20::int)
		            then 0 else 1 end as brk
		from f
		window w as (partition by device_id, channel, p, dk, dd, verdict, enforced
		             order by occurred_at, id)
	), g as (
		select k.*,
		       sum(brk) over (partition by device_id, channel, p, dk, dd, verdict, enforced
		                      order by occurred_at, id rows unbounded preceding) as gn
		from k
	), r as (
		select g.*,
		       row_number() over (partition by device_id, channel, p, dk, dd, verdict, enforced, gn
		                          order by occurred_at desc, id desc) as rn
		from g
	), agg as (
		select max(id::text) filter (where rn = 1)::uuid as rep_id,
		       count(*) as n, min(occurred_at) as first_at, max(occurred_at) as last_at,
		       coalesce(jsonb_agg(jsonb_build_object(
		           'id', id, 'occurred_at', occurred_at, 'operation', operation,
		           'verdict', verdict, 'enforced', enforced, 'object_size', sz)
		         order by occurred_at desc, id desc) filter (where rn <= $21), '[]'::jsonb) as occ
		from r
		group by device_id, channel, p, dk, dd, verdict, enforced, gn
	)`

// ListEventGroups returns one page of the filtered events, folded when fold
// is true, newest group first, with the totals over the whole filtered set.
// f.Limit is the page size (EventPageSize) and offset the number of groups
// to skip; f.Before is ignored -- this read pages by offset.
func (db *DB) ListEventGroups(ctx context.Context, tenantID uuid.UUID, f EventFilter, fold bool, offset int) (EventGroupPage, error) {
	limit := EventPageSize(f.Limit)
	if offset < 0 {
		offset = 0
	}
	f.Before = nil
	args := append(eventFilterArgs(f, limit), fold, int(RepeatWindow/time.Second), MaxOccurrences, offset)

	var page EventGroupPage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		counts, err := eventCountsTx(ctx, tx, f)
		if err != nil {
			return err
		}
		page.Counts = counts
		if counts.Events == 0 {
			return nil
		}
		if !fold {
			page.TotalGroups = counts.Events
		} else if err := tx.QueryRow(ctx, eventGroupsCTE+` select count(*) from agg where $14::int >= 0`,
			args[:21]...).Scan(&page.TotalGroups); err != nil {
			return fmt.Errorf("count event groups: %w", err)
		}

		rows, err := tx.Query(ctx, eventGroupsCTE+`
			select rep_id, n, first_at, last_at, occ from agg
			order by last_at desc, rep_id desc
			limit $14 offset $22`, args...)
		if err != nil {
			return fmt.Errorf("list event groups: %w", err)
		}
		var ids []uuid.UUID
		for rows.Next() {
			var g EventGroup
			var occ []byte
			var repID uuid.UUID
			if err := rows.Scan(&repID, &g.Count, &g.First, &g.Last, &occ); err != nil {
				rows.Close()
				return err
			}
			if err := json.Unmarshal(occ, &g.Occurrences); err != nil {
				rows.Close()
				return fmt.Errorf("decode occurrences: %w", err)
			}
			g.Rep.ID = repID
			ids = append(ids, repID)
			page.Groups = append(page.Groups, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		reps, err := eventsByIDTx(ctx, tx, ids)
		if err != nil {
			return err
		}
		for i := range page.Groups {
			if e, ok := reps[page.Groups[i].Rep.ID]; ok {
				page.Groups[i].Rep = e
			}
		}
		return nil
	})
	return page, err
}

// CountEvents summarises the filtered events without listing them.
func (db *DB) CountEvents(ctx context.Context, tenantID uuid.UUID, f EventFilter) (EventCounts, error) {
	var out EventCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = eventCountsTx(ctx, tx, f)
		return err
	})
	return out, err
}

func eventCountsTx(ctx context.Context, tx pgx.Tx, f EventFilter) (EventCounts, error) {
	f.Before = nil
	out := EventCounts{ByChannel: map[string]int{}}
	rows, err := tx.Query(ctx, `
		select channel, count(*),
		       count(*) filter (where verdict in ('block', 'quarantine')),
		       count(*) filter (where verdict in ('block', 'quarantine') and enforced),
		       count(*) filter (where verdict in ('warn', 'justify')),
		       count(*) filter (where coalesce(justification, '') <> '')
		from events
		where `+eventFilterSQL+`
		  and $14::int >= 0 -- the shared argument list's limit, unused here
		group by channel`, eventFilterArgs(f, 0)...)
	if err != nil {
		return out, fmt.Errorf("count events: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ch string
		var n, blocked, enforced, warned, justified int
		if err := rows.Scan(&ch, &n, &blocked, &enforced, &warned, &justified); err != nil {
			return out, err
		}
		out.ByChannel[ch] = n
		out.Events += n
		out.Blocked += blocked
		out.BlockedEnforced += enforced
		out.Warned += warned
		out.Justified += justified
	}
	return out, rows.Err()
}

// eventsByIDTx reads whole event rows by id, in the caller's tenant.
func eventsByIDTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]Event, error) {
	out := make(map[uuid.UUID]Event, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `select `+eventColumns+` from events where id = any($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("read events by id: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out[e.ID] = e
	}
	return out, rows.Err()
}

// StreamEvents calls fn for every event the filter matches, newest first, in
// pages of batch, for the CSV export. It stops at max rows (max <= 0 means
// no bound) and returns how many it passed to fn. Paged by occurred_at so a
// long export never holds one enormous result set in memory.
func (db *DB) StreamEvents(ctx context.Context, tenantID uuid.UUID, f EventFilter, max int, fn func([]Event) error) (int, error) {
	const batch = 500
	sent := 0
	f.Before = nil
	for {
		f.Limit = batch
		if max > 0 && max-sent < batch {
			f.Limit = max - sent
		}
		page, err := db.ListEvents(ctx, tenantID, f)
		if err != nil {
			return sent, err
		}
		if len(page) == 0 {
			return sent, nil
		}
		// Events sharing the boundary timestamp would be skipped by a strict
		// "before" cursor; keep them in this batch and move past them.
		last := page[len(page)-1].OccurredAt
		if len(page) == f.Limit {
			extra, err := db.ListEvents(ctx, tenantID, eventsAt(f, last))
			if err != nil {
				return sent, err
			}
			seen := make(map[uuid.UUID]bool, len(page))
			for _, e := range page {
				seen[e.ID] = true
			}
			for _, e := range extra {
				if !seen[e.ID] {
					page = append(page, e)
				}
			}
		}
		if err := fn(page); err != nil {
			return sent, err
		}
		sent += len(page)
		if len(page) < f.Limit || (max > 0 && sent >= max) {
			return sent, nil
		}
		f.Before = &last
	}
}

// eventsAt narrows f to the events at exactly t.
func eventsAt(f EventFilter, t time.Time) EventFilter {
	at := t
	f.Since, f.Until, f.Before, f.Limit = &at, &at, nil, 500
	return f
}
