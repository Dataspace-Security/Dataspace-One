package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What removable media is actually in use across a tenant's estate.
//
// The event list can already be filtered to a vendor, and has been able to since
// 0025. That answers "show me everything that went to devices from this vendor"
// -- a question you can only ask once you know the vendor exists. Nothing could
// answer the question that comes first, which is what an operator has before
// they have anything else: what is out there?
//
// Without it, writing a removable-media policy means scrolling an event list and
// reading four-digit vendor ids off individual rows until you believe you have
// seen them all. That is the position every DLP deployment starts from, and
// "discover, then control" is the order the work actually happens in -- so the
// discovery half is worth building before the enforcement half it feeds.

// VendorUsage is one USB vendor's footprint in the estate.
type VendorUsage struct {
	// VID is four lowercase hex digits. No vendor *name*: see the note on
	// RemovableEstate.
	VID string
	// Events is how many times data went to a device from this vendor.
	Events int64
	// Endpoints is how many of the tenant's machines it was plugged into. The
	// number that separates "one person's work stick" from "these are all over
	// the branch network", which the event count on its own cannot.
	Endpoints int
	// Products is how many distinct product ids were seen under this vendor --
	// roughly, how many models.
	Products int
	// LastSeen is the most recent event.
	LastSeen time.Time
}

// RemovableEstate is the whole picture, including the part with no identity.
//
// There are deliberately no vendor names here, only ids. Mapping 0781 to a
// manufacturer needs a sourced table -- the USB-IF list, whose licensing has to
// be settled before it goes in a commercial product -- and a guessed name is
// worse than a hex id: it is a plausible, wrong manufacturer sitting in the
// evidence for an incident. docs/ROADMAP.md records this as open.
type RemovableEstate struct {
	// Vendors is every identified vendor, busiest first.
	Vendors []VendorUsage
	// Unidentified is removable-media activity where the device reported no
	// vendor at all.
	//
	// Reported as a peer of the vendor list rather than left out of it, and it
	// is the row most worth looking at. A summary showing seven known vendors
	// and silently omitting four hundred events from devices that identify as
	// nothing describes a tidier estate than the one that exists -- and the
	// cheap controllers that report no identity are exactly the ones nobody
	// bought through procurement.
	Unidentified VendorUsage
}

// RemovableEstateSince rolls up removable-media destinations for one tenant.
//
// Everything at or after `since`; a zero time means all of it.
//
// The vendor half is served by events_destination_vendor_idx from 0025, which
// leads on (tenant_id, destination_vid) and is partial on destination_vid not
// null -- the same index the per-vendor filter uses, asked a different question.
func (db *DB) RemovableEstateSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (RemovableEstate, error) {
	var out RemovableEstate

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select destination_vid,
			       count(*),
			       count(distinct device_id),
			       count(distinct destination_pid),
			       max(occurred_at)
			from events
			where destination_vid is not null
			  and ($1::timestamptz is null or occurred_at >= $1)
			group by destination_vid
			order by count(*) desc, destination_vid`,
			nullableTime(since))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v VendorUsage
			if err := rows.Scan(&v.VID, &v.Events, &v.Endpoints, &v.Products,
				&v.LastSeen); err != nil {
				return err
			}
			out.Vendors = append(out.Vendors, v)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// The anonymous half. Scoped to removable specifically: a browser upload
		// has no vendor either, and counting it here would turn a number about
		// USB sticks into a number about everything.
		var last *time.Time
		if err := tx.QueryRow(ctx, `
			select count(*), count(distinct device_id), max(occurred_at)
			from events
			where destination_kind = 'removable'
			  and destination_vid is null
			  and ($1::timestamptz is null or occurred_at >= $1)`,
			nullableTime(since),
		).Scan(&out.Unidentified.Events, &out.Unidentified.Endpoints, &last); err != nil {
			return err
		}
		if last != nil {
			out.Unidentified.LastSeen = *last
		}
		return nil
	})
	if err != nil {
		return RemovableEstate{}, fmt.Errorf("store: removable estate: %w", err)
	}
	return out, nil
}

// nullableTime turns the zero time into a SQL null, so "all of it" and "since a
// date" are the same query rather than two.
func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
