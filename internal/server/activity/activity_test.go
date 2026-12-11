package activity

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func fsStore(t *testing.T) objstore.Store {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func list(t *testing.T, st objstore.Store, prefix string) []objstore.ObjectInfo {
	t.Helper()
	res, err := st.List(context.Background(), prefix, objstore.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Objects
}

// One upload spanning two UTC days lands as one object per day, under the
// device's prefix, and reads back record for record.
func TestArchivePutSplitsByDay(t *testing.T) {
	st := fsStore(t)
	a := NewArchive(st, "node/1", nil)
	tenant, device := uuid.New(), uuid.New()
	d1 := time.Date(2026, 12, 10, 23, 59, 0, 0, time.UTC)
	d2 := d1.Add(2 * time.Minute)
	recs := []protocol.Activity{
		{ActivityID: "a", Channel: "usb", OccurredAt: d1},
		{ActivityID: "b", Channel: "usb", OccurredAt: d2},
		{ActivityID: "c", Channel: "print", OccurredAt: d2},
	}
	if err := a.Put(context.Background(), tenant, device, recs); err != nil {
		t.Fatal(err)
	}
	first := list(t, st, DevicePrefix(tenant, device, d1))
	second := list(t, st, DevicePrefix(tenant, device, d2))
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("objects per day: %d, %d", len(first), len(second))
	}
	rc, _, err := st.Get(context.Background(), second[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	zr, err := gzip.NewReader(rc)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var r protocol.Activity
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ActivityID)
	}
	if len(ids) != 2 || ids[0] != "b" || ids[1] != "c" {
		t.Fatalf("second day holds %v", ids)
	}
}

type refuse struct{}

func (refuse) Check(context.Context, uuid.UUID) error { return errors.New("pinned elsewhere") }

func TestArchiveRefusesPinnedTenant(t *testing.T) {
	st := fsStore(t)
	tenant := uuid.New()
	err := NewArchive(st, "n", refuse{}).Put(context.Background(), tenant, uuid.New(),
		[]protocol.Activity{{ActivityID: "a", Channel: "usb", OccurredAt: time.Now()}})
	if err == nil {
		t.Fatal("a pinned tenant's activity was written")
	}
	if n := len(list(t, st, TenantPrefix(tenant))); n != 0 {
		t.Fatalf("%d objects written", n)
	}
}

// The sweep removes whole days before today minus activity_days, keeps the
// boundary day, leaves other tenants alone, audits, and treats zero as unset.
func TestSweeperDeletesOnlyExpiredDays(t *testing.T) {
	st := fsStore(t)
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tenant, other, device := uuid.New(), uuid.New(), uuid.New()
	a := NewArchive(st, "n", nil)
	put := func(tn uuid.UUID, at time.Time) {
		if err := a.Put(context.Background(), tn, device,
			[]protocol.Activity{{ActivityID: uuid.NewString(), Channel: "usb", OccurredAt: at}}); err != nil {
			t.Fatal(err)
		}
	}
	old := now.AddDate(0, 0, -400)
	edge := now.AddDate(0, 0, -365) // the cutoff day itself is kept
	put(tenant, old)
	put(tenant, edge)
	put(tenant, now)
	put(other, old)

	var audits []store.AuditEntry
	sw := NewSweeper(st, func() time.Time { return now }, nil, func(_ context.Context, e store.AuditEntry) error {
		audits = append(audits, e)
		return nil
	})
	if err := sw.Tenant(context.Background(), tenant, store.RetentionSettings{ActivityDays: 0}); err != nil {
		t.Fatal(err)
	}
	if len(list(t, st, DayPrefix(tenant, old))) == 0 {
		t.Fatal("activity_days 0 deleted data")
	}
	if err := sw.Tenant(context.Background(), tenant, store.RetentionSettings{ActivityDays: 365}); err != nil {
		t.Fatal(err)
	}
	if n := len(list(t, st, DayPrefix(tenant, old))); n != 0 {
		t.Fatalf("expired day kept %d objects", n)
	}
	for _, d := range []time.Time{edge, now} {
		if len(list(t, st, DayPrefix(tenant, d))) != 1 {
			t.Fatalf("day %s was swept", d.Format("2006-01-02"))
		}
	}
	if len(list(t, st, DayPrefix(other, old))) != 1 {
		t.Fatal("another tenant's archive was swept")
	}
	if len(audits) != 1 || audits[0].Action != "retention.activity_swept" || audits[0].TenantID != tenant {
		t.Fatalf("audits: %+v", audits)
	}
}
