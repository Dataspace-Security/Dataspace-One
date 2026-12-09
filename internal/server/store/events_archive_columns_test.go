package store_test

import (
	"context"
	"slices"
	"testing"
)

// The partition sweep archives with `insert into events_archive select *`,
// so the two tables must have the same columns in the same order. A new
// events column without its archive twin breaks every archiving drop.
func TestEventsArchiveMirrorsEventsColumns(t *testing.T) {
	conn := adminConn(t)
	cols := func(table string) []string {
		rows, err := conn.Query(context.Background(), `
			select column_name from information_schema.columns
			where table_schema = 'public' and table_name = $1 order by ordinal_position`, table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	ev, arch := cols("events"), cols("events_archive")
	if len(ev) == 0 || !slices.Equal(ev, arch) {
		t.Fatalf("events and events_archive differ:\nevents:  %v\narchive: %v", ev, arch)
	}
}
