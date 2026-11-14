package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The vendor filter has an index behind it, and this is the test that keeps it
// that way.
//
// 0025 created events_destination_vendor_idx for one question -- "everything
// that went to devices from this vendor" -- and for two units nothing asked it.
// Now that something does, the failure mode worth guarding is not a wrong answer
// but a silently slow one: wrapping the column in lower(), or collating it, or
// searching it with a substring, all keep the query correct and all stop the
// index being usable. On a fleet's worth of events that is a sequential scan on
// the busiest read in the product, and nothing about the result would say so.
//
// Enough rows are seeded that a sequential scan is what the planner would
// otherwise pick, so this asserts a real preference rather than a coincidence of
// an empty table.
func TestTheVendorFilterUsesItsIndex(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "vendoridx")
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-bank")

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "MACHINE-1",
		Hostname: "laptop-1", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	// Mostly events with no vendor at all, which is what a real fleet looks
	// like: the partial index carries the minority and skips the rest.
	at := time.Now().Add(-48 * time.Hour)
	for i := 0; i < 600; i++ {
		ev := store.IncomingEvent{
			EventID: fmt.Sprintf("bulk-%d", i), DeviceID: device.ID,
			OccurredAt: at.Add(time.Duration(i) * time.Second),
			Channel:    "browser_upload", Operation: "upload", Verdict: "log",
			Matches:         json.RawMessage(`{}`),
			DestinationKind: "personal", DestinationDetail: "mail.google.com",
		}
		if i%100 == 0 {
			ev.Channel, ev.DestinationKind = "usb", "removable"
			ev.DestinationVID, ev.DestinationPID = "0781", "5583"
			ev.DestinationDetail = fmt.Sprintf("SERIAL-%d", i)
		}
		if _, err := env.DB.IngestEvent(ctx, tenant.ID, ev, nil); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	// The forward-month partitions 0076 created hold no rows, and the planner
	// sequential-scans a small partition: the choice is made per partition, so
	// seeding only events_legacy leaves every other partition a free seq scan
	// and the assertion "none is sequential" can never hold. Seed every
	// non-legacy partition at fleet scale -- enough rows that a sequential
	// scan is what the planner would pick without the index -- with the same
	// shape as the legacy seed: mostly events with no vendor at all, and a
	// small vendor-carrying minority the partial index should carry.
	const perPartition = 1200
	parts, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatalf("list partitions: %v", err)
	}
	for pi, p := range parts {
		if p.Legacy {
			continue
		}
		at := p.From.Add(p.To.Sub(*p.From) / 2)
		for i := 0; i < perPartition; i++ {
			ev := store.IncomingEvent{
				EventID: fmt.Sprintf("part%d-%d", pi, i), DeviceID: device.ID,
				OccurredAt: at.Add(time.Duration(i) * time.Second),
				Channel:    "browser_upload", Operation: "upload", Verdict: "log",
				Matches:         json.RawMessage(`{}`),
				DestinationKind: "personal", DestinationDetail: "mail.google.com",
			}
			if i%100 == 0 {
				ev.Channel, ev.DestinationKind = "usb", "removable"
				ev.DestinationVID, ev.DestinationPID = "0781", "5583"
				ev.DestinationDetail = fmt.Sprintf("SERIAL-%d-%d", pi, i)
			}
			if _, err := env.DB.IngestEvent(ctx, tenant.ID, ev, nil); err != nil {
				t.Fatalf("seed %s %d: %v", p.Name, i, err)
			}
		}
	}

	conn := env.AdminConn(t)
	if _, err := conn.Exec(ctx, `analyze events`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	rows, err := conn.Query(ctx, `
		explain (costs off)
		select id from events
		where tenant_id = $1 and destination_vid = $2
		order by occurred_at desc
		limit 100`, tenant.ID, "0781")
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()

	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line)
		plan.WriteString("\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Both halves matter, and asserting only the first is not enough.
	//
	// The index is partial -- `where destination_vid is not null` -- so Postgres
	// can pick it merely as "the rows that have a vendor" and then apply the
	// real comparison as a filter on top. That happens if the column is wrapped
	// in lower(), which is the most likely well-meant regression here, and it
	// still names the index in the plan. Mutation testing found exactly that:
	// the first version of this assertion passed with lower() in place.
	//
	// What actually keeps this fast on a fleet's worth of events is the
	// comparison being an index condition rather than a filter, so that is what
	// is asserted.
	got := plan.String()
	// events is partitioned (0076), so the plan names each partition's own index
	// -- auto-generated for new months, "_legacy"-suffixed for the attached
	// table -- and the parent's index name no longer appears. What matters is
	// unchanged: every partition is read through an index, none sequentially.
	if !strings.Contains(got, "Index Scan") && !strings.Contains(got, "Index Only Scan") {
		t.Fatalf("the vendor filter does not use an index on any events partition; "+
			"on a real fleet this is a sequential scan on the busiest read in the "+
			"product and the results look identical:\n%s", got)
	}
	if strings.Contains(got, "Seq Scan on events") {
		t.Fatalf("the vendor filter sequentially scans an events partition:\n%s", got)
	}
	if !strings.Contains(got, "Index Cond:") ||
		!strings.Contains(got, "destination_vid = ") {
		t.Fatalf("the vendor comparison is a filter rather than an index condition, "+
			"so every row with any vendor is read and discarded:\n%s", got)
	}
}
