package lake

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Shared helpers for the lake tests. Every test runs against objstore.NewFS in
// t.TempDir(), so nothing needs a network or a container.

func newFS(t *testing.T) objstore.Store {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	return st
}

func rec(tenant uuid.UUID, at time.Time) Record {
	return Record{
		TenantID:   tenant,
		DeviceID:   uuid.New(),
		EventID:    uuid.NewString(),
		OccurredAt: at,
		ReceivedAt: at,
		Channel:    "usb",
		Verdict:    "allow",
	}
}

// listAll returns every object key under a prefix.
func listAll(t *testing.T, st objstore.Store, prefix string) []objstore.ObjectInfo {
	t.Helper()
	var out []objstore.ObjectInfo
	token := ""
	for {
		res, err := st.List(context.Background(), prefix, objstore.ListOptions{Token: token})
		if err != nil {
			t.Fatalf("List %s: %v", prefix, err)
		}
		out = append(out, res.Objects...)
		if res.NextToken == "" {
			return out
		}
		token = res.NextToken
	}
}

// putObject writes records as one gzip NDJSON object, the way the sink does.
func putObject(t *testing.T, st objstore.Store, key string, recs ...Record) {
	t.Helper()
	body, _, err := encode(entriesOf(recs))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := st.Put(context.Background(), key, bytes.NewReader(body), objstore.PutOptions{ContentType: ContentType}); err != nil {
		t.Fatalf("Put: %v", err)
	}
}

func entriesOf(recs []Record) []entry {
	out := make([]entry, len(recs))
	for i, r := range recs {
		out[i] = entry{rec: r, size: r.approxSize()}
	}
	return out
}

// queryAll pages through a query and returns every record.
func queryAll(t *testing.T, src Source, tenant uuid.UUID, q Query) []Record {
	t.Helper()
	var out []Record
	for {
		next, err := src.Query(context.Background(), tenant, q, func(r Record) error {
			out = append(out, r)
			return nil
		})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if next == "" {
			return out
		}
		q.Cursor = next
	}
}

var base = time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC)

func window() (time.Time, time.Time) {
	return base.Add(-2 * time.Hour), base.Add(2 * time.Hour)
}

// ---- format ----

func TestKeyLayoutAndRoundTrip(t *testing.T) {
	tenant := uuid.New()
	// 01:10 at +05:30 is 19:40 the previous day in UTC: the key must use UTC.
	local := time.Date(2025, 3, 6, 1, 10, 0, 0, time.FixedZone("IST", 5*3600+1800))
	key := Key(tenant, local, "node/one:1")

	wantPrefix := "lake/v1/tenant=" + tenant.String() + "/dt=2025-03-05/hh=19/node-one-1-"
	if !strings.HasPrefix(key, wantPrefix) || !strings.HasSuffix(key, ".ndjson.gz") {
		t.Fatalf("key %q does not have prefix %q and suffix .ndjson.gz", key, wantPrefix)
	}
	if err := objstore.ValidateKey(key); err != nil {
		t.Errorf("key is not a valid object key: %v", err)
	}

	day, ok := ParseDay(tenant, key)
	if !ok || !day.Equal(time.Date(2025, 3, 5, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("ParseDay = %v, %v", day, ok)
	}
	if got, ok := ParseTenant(key); !ok || got != tenant {
		t.Errorf("ParseTenant = %v, %v", got, ok)
	}
	// Another tenant's key must not parse as this tenant's.
	if _, ok := ParseDay(uuid.New(), key); ok {
		t.Error("ParseDay accepted a key belonging to a different tenant")
	}
	if _, ok := ParseDay(tenant, "lake/v1/tenant="+tenant.String()+"/dt=garbage/"); ok {
		t.Error("ParseDay accepted an unparseable day")
	}
}

func TestRecordHasNoEvidenceField(t *testing.T) {
	// Evidence must not be representable in the lake at all.
	body, err := json.Marshal(rec(uuid.New(), base))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "evidence") {
		t.Errorf("a lake record mentions evidence: %s", body)
	}
}

// An Outlook add-in event that only claims a mailbox must land in the lake
// with the mailbox under its own key and no actor_user: the cold copy is a
// search tier, and one that repopulated the address as the user would put
// the forgery back into every query an analyst runs against it.
func TestTheUnverifiedMailboxStaysItsOwnField(t *testing.T) {
	tenant := uuid.New()
	ev := store.IncomingEvent{
		EventID:           "addin-only",
		DeviceID:          uuid.New(),
		OccurredAt:        base,
		Channel:           "email",
		Operation:         "send",
		UnverifiedMailbox: "josef.k@example.com",
		Verdict:           "block",
	}
	r := FromIncoming(tenant, ev, base)

	if r.ActorUser != "" {
		t.Errorf("FromIncoming filled actor_user from the claim: %q", r.ActorUser)
	}
	if r.UnverifiedMailbox != "josef.k@example.com" {
		t.Errorf("the claimed mailbox did not reach the record: %+v", r)
	}

	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"unverified_mailbox":"josef.k@example.com"`) {
		t.Errorf("the stored line lost the claim:\n%s", body)
	}
	if strings.Contains(string(body), `"actor_user"`) {
		t.Errorf("an empty actor_user was emitted or the claim folded into it:\n%s", body)
	}

	// And back through the reader, so a renamed field would fail here too.
	back := Record{}
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatal(err)
	}
	if back.UnverifiedMailbox != "josef.k@example.com" || back.ActorUser != "" {
		t.Errorf("the round-tripped record = %+v", back)
	}
}

// ---- sink ----

func TestFlushBySize(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	sink := NewSink(st, "n1", Options{FlushBytes: 1})

	if err := sink.Append(tenant, rec(tenant, base)); err != nil {
		t.Fatal(err)
	}
	sink.FlushDue(context.Background())

	objs := listAll(t, st, HourPrefix(tenant, base))
	if len(objs) != 1 {
		t.Fatalf("got %d objects under the hour prefix, want 1", len(objs))
	}
	got := queryAll(t, NewObjectScanner(st), tenant, Query{From: base.Add(-time.Hour), To: base.Add(time.Hour)})
	if len(got) != 1 {
		t.Errorf("read back %d records, want 1", len(got))
	}
}

func TestNothingFlushesBeforeSizeOrAge(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	clock := base
	sink := NewSink(st, "n1", Options{FlushBytes: 1 << 20, FlushAge: 30 * time.Second, Now: func() time.Time { return clock }})

	_ = sink.Append(tenant, rec(tenant, base))
	sink.FlushDue(context.Background())
	if n := len(listAll(t, st, TenantPrefix(tenant))); n != 0 {
		t.Fatalf("flushed %d objects before size or age was reached", n)
	}

	clock = clock.Add(31 * time.Second)
	sink.FlushDue(context.Background())
	if n := len(listAll(t, st, TenantPrefix(tenant))); n != 1 {
		t.Fatalf("got %d objects after FlushAge, want 1", n)
	}
}

func TestGroupsByTenantAndHour(t *testing.T) {
	st := newFS(t)
	a, b := uuid.New(), uuid.New()
	sink := NewSink(st, "n1", Options{})

	_ = sink.Append(a, rec(a, base))
	_ = sink.Append(a, rec(a, base.Add(time.Hour))) // next hour
	_ = sink.Append(b, rec(b, base))
	sink.Flush(context.Background())

	if n := len(listAll(t, st, TenantPrefix(a))); n != 2 {
		t.Errorf("tenant A has %d objects, want 2 (two hours)", n)
	}
	if n := len(listAll(t, st, TenantPrefix(b))); n != 1 {
		t.Errorf("tenant B has %d objects, want 1", n)
	}
}

func TestShutdownDrainsTheBuffer(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	sink := NewSink(st, "n1", Options{})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sink.Run(ctx); close(done) }()

	_ = sink.Append(tenant, rec(tenant, base))
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if n := len(listAll(t, st, TenantPrefix(tenant))); n != 1 {
		t.Fatalf("shutdown wrote %d objects, want 1", n)
	}
	if err := sink.Append(tenant, rec(tenant, base)); !errors.Is(err, ErrLakeClosed) {
		t.Errorf("Append after shutdown = %v, want ErrLakeClosed", err)
	}
}

func TestBackpressureRefusesPastTheBufferCap(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	one := rec(tenant, base).approxSize()
	sink := NewSink(st, "n1", Options{MaxBufferBytes: one + one/2})

	if err := sink.Append(tenant, rec(tenant, base)); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if err := sink.Append(tenant, rec(tenant, base)); !errors.Is(err, ErrLakeBackpressure) {
		t.Errorf("second append = %v, want ErrLakeBackpressure", err)
	}
	err := sink.AppendDurable(context.Background(), tenant, []Record{rec(tenant, base)})
	if !errors.Is(err, ErrLakeBackpressure) {
		t.Errorf("AppendDurable past the cap = %v, want ErrLakeBackpressure", err)
	}
}

func TestAppendDurableWaitsForTheWrite(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	sink := NewSink(st, "n1", Options{Linger: 20 * time.Millisecond})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sink.Run(ctx)

	if err := sink.AppendDurable(ctx, tenant, []Record{rec(tenant, base), rec(tenant, base)}); err != nil {
		t.Fatalf("AppendDurable: %v", err)
	}
	// It returned, so the object must already exist: that is the contract.
	objs := listAll(t, st, TenantPrefix(tenant))
	if len(objs) != 1 {
		t.Fatalf("got %d objects when AppendDurable returned, want 1 (group commit)", len(objs))
	}
	got := queryAll(t, NewObjectScanner(st), tenant, Query{From: base.Add(-time.Hour), To: base.Add(time.Hour)})
	if len(got) != 2 {
		t.Errorf("read back %d records, want 2", len(got))
	}
}

// flaky fails Put while failing is set, like an object store that is down.
type flaky struct {
	objstore.Store
	failing atomic.Bool
}

func (f *flaky) Put(ctx context.Context, key string, r io.Reader, opts objstore.PutOptions) error {
	if f.failing.Load() {
		return errors.New("object store is down")
	}
	return f.Store.Put(ctx, key, r, opts)
}

func TestFailedFlushKeepsBestEffortRecordsForTheNextFlush(t *testing.T) {
	st := &flaky{Store: newFS(t)}
	st.failing.Store(true)
	tenant := uuid.New()
	sink := NewSink(st, "n1", Options{MaxAttempts: 2, RetryBackoff: time.Millisecond})

	_ = sink.Append(tenant, rec(tenant, base))
	sink.Flush(context.Background())
	if n := len(listAll(t, st.Store, TenantPrefix(tenant))); n != 0 {
		t.Fatalf("wrote %d objects while the store was down", n)
	}

	st.failing.Store(false)
	sink.Flush(context.Background())
	if n := len(listAll(t, st.Store, TenantPrefix(tenant))); n != 1 {
		t.Fatalf("got %d objects after recovery, want 1: the record should have been kept", n)
	}
}

func TestDurableAppendFailsWhenTheStoreIsDown(t *testing.T) {
	st := &flaky{Store: newFS(t)}
	st.failing.Store(true)
	tenant := uuid.New()
	sink := NewSink(st, "n1", Options{Linger: 10 * time.Millisecond, MaxAttempts: 1})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sink.Run(ctx)

	err := sink.AppendDurable(ctx, tenant, []Record{rec(tenant, base)})
	if err == nil {
		t.Fatal("AppendDurable reported success while the store was down: the batch would be acknowledged and lost")
	}

	// The agent retries; once the store is back the retry succeeds, and the
	// failed attempt left nothing behind to be written twice.
	st.failing.Store(false)
	if err := sink.AppendDurable(ctx, tenant, []Record{rec(tenant, base)}); err != nil {
		t.Fatalf("retry after recovery: %v", err)
	}
	got := queryAll(t, NewObjectScanner(st.Store), tenant, Query{From: base.Add(-time.Hour), To: base.Add(time.Hour)})
	if len(got) != 1 {
		t.Errorf("got %d records, want 1 (the failed attempt must not be written later)", len(got))
	}
}

// ---- reader ----

func TestQueryNeverReturnsAnotherTenantsRecords(t *testing.T) {
	st := newFS(t)
	a, b := uuid.New(), uuid.New()
	scan := NewObjectScanner(st)
	from, to := window()

	// Both tenants written normally, plus one of B's lines planted inside A's
	// own object, which is what a bug or a hostile writer could produce.
	putObject(t, st, Key(a, base, "n"), rec(a, base), rec(b, base), rec(a, base.Add(time.Minute)))
	putObject(t, st, Key(b, base, "n"), rec(b, base))

	got := queryAll(t, scan, a, Query{From: from, To: to})
	if len(got) != 2 {
		t.Fatalf("tenant A got %d records, want its own 2", len(got))
	}
	for _, r := range got {
		if r.TenantID != a {
			t.Fatalf("tenant A was handed a record of tenant %s", r.TenantID)
		}
	}
	if got := queryAll(t, scan, b, Query{From: from, To: to}); len(got) != 1 || got[0].TenantID != b {
		t.Errorf("tenant B got %d records, want its own 1", len(got))
	}
}

func TestQueryRefusesAnotherTenantsCursor(t *testing.T) {
	st := newFS(t)
	a, b := uuid.New(), uuid.New()
	scan := NewObjectScanner(st)
	from, to := window()

	putObject(t, st, Key(b, base, "n"), rec(b, base), rec(b, base), rec(b, base))
	var bCursor string
	next, err := scan.Query(context.Background(), b, Query{From: from, To: to, Limit: 1}, func(Record) error { return nil })
	if err != nil || next == "" {
		t.Fatalf("setup: cursor %q, err %v", next, err)
	}
	bCursor = next

	_, err = scan.Query(context.Background(), a, Query{From: from, To: to, Cursor: bCursor}, func(Record) error { return nil })
	if !errors.Is(err, ErrBadCursor) {
		t.Errorf("tenant A used tenant B's cursor: err = %v, want ErrBadCursor", err)
	}
	_, err = scan.Query(context.Background(), a, Query{From: from, To: to, Cursor: "not-base64!"}, func(Record) error { return nil })
	if !errors.Is(err, ErrBadCursor) {
		t.Errorf("garbage cursor: err = %v, want ErrBadCursor", err)
	}
	// A cursor inside the tenant prefix that the store would refuse ("..") is
	// the caller's mistake, not a store failure: it must surface as
	// ErrBadCursor, which the API maps to a 400, not a 500 at read time.
	forged := base64.RawURLEncoding.EncodeToString([]byte(TenantPrefix(a) + ".."))
	_, err = scan.Query(context.Background(), a, Query{From: from, To: to, Cursor: forged}, func(Record) error { return nil })
	if !errors.Is(err, ErrBadCursor) {
		t.Errorf("forged .. cursor: err = %v, want ErrBadCursor", err)
	}
}

func TestQueryLimitsAndRangeCaps(t *testing.T) {
	scan := NewObjectScanner(newFS(t))
	tenant := uuid.New()
	noop := func(Record) error { return nil }

	cases := []struct {
		name string
		q    Query
		want error
	}{
		{"range over 31 days", Query{From: base, To: base.Add(31*24*time.Hour + time.Second)}, ErrRangeTooLarge},
		{"inverted range", Query{From: base, To: base.Add(-time.Hour)}, ErrBadRange},
		{"empty range", Query{From: base, To: base}, ErrBadRange},
		{"limit over 10000", Query{From: base, To: base.Add(time.Hour), Limit: MaxLimit + 1}, ErrLimitTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scan.Query(context.Background(), tenant, tc.q, noop); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// Exactly 31 days and exactly 10000 are allowed.
	if _, err := scan.Query(context.Background(), tenant,
		Query{From: base, To: base.Add(MaxRange), Limit: MaxLimit}, noop); err != nil {
		t.Errorf("the limits themselves were refused: %v", err)
	}
}

func TestQueryPagesWithACursor(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	scan := NewObjectScanner(st)
	from, to := window()

	// Five records across two objects in one hour and one in the next.
	putObject(t, st, Key(tenant, base, "a"), rec(tenant, base), rec(tenant, base), rec(tenant, base))
	putObject(t, st, Key(tenant, base, "b"), rec(tenant, base), rec(tenant, base))
	putObject(t, st, Key(tenant, base.Add(time.Hour), "a"), rec(tenant, base.Add(time.Hour)))

	seen := map[string]bool{}
	q := Query{From: from, To: to, Limit: 2}
	pages := 0
	for {
		var page []Record
		next, err := scan.Query(context.Background(), tenant, q, func(r Record) error {
			page = append(page, r)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) > 2 {
			t.Fatalf("page of %d records exceeds the limit of 2", len(page))
		}
		for _, r := range page {
			if seen[r.EventID] {
				t.Fatalf("record %s returned on two pages", r.EventID)
			}
			seen[r.EventID] = true
		}
		pages++
		if next == "" {
			break
		}
		q.Cursor = next
		if pages > 10 {
			t.Fatal("paging did not terminate")
		}
	}
	if len(seen) != 6 {
		t.Errorf("paged through %d records, want 6", len(seen))
	}
	if pages != 3 {
		t.Errorf("took %d pages for 6 records at limit 2, want 3", pages)
	}
}

func TestQueryFiltersAndTimeBounds(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	scan := NewObjectScanner(st)
	dev := uuid.New()

	usbBlock := rec(tenant, base)
	usbBlock.Verdict = "block"
	usbBlock.DeviceID = dev
	email := rec(tenant, base)
	email.Channel = "email"
	// Same hour object but outside the half-open range.
	late := rec(tenant, base.Add(20*time.Minute))
	putObject(t, st, Key(tenant, base, "n"), usbBlock, email, late)

	from, to := base.Add(-time.Minute), base.Add(10*time.Minute)
	if got := queryAll(t, scan, tenant, Query{From: from, To: to}); len(got) != 2 {
		t.Errorf("time bounds: got %d records, want 2 (the late one is outside)", len(got))
	}
	if got := queryAll(t, scan, tenant, Query{From: from, To: to, Channel: "email"}); len(got) != 1 {
		t.Errorf("channel filter: got %d, want 1", len(got))
	}
	if got := queryAll(t, scan, tenant, Query{From: from, To: to, Verdict: "block"}); len(got) != 1 {
		t.Errorf("verdict filter: got %d, want 1", len(got))
	}
	if got := queryAll(t, scan, tenant, Query{From: from, To: to, DeviceID: dev}); len(got) != 1 {
		t.Errorf("device filter: got %d, want 1", len(got))
	}
	// 'to' is exclusive.
	if got := queryAll(t, scan, tenant, Query{From: from, To: late.OccurredAt}); len(got) != 2 {
		t.Errorf("exclusive upper bound: got %d, want 2", len(got))
	}
}

func TestCorruptObjectsReturnAnErrorNotAPanic(t *testing.T) {
	tenant := uuid.New()
	from, to := window()

	t.Run("not gzip", func(t *testing.T) {
		st := newFS(t)
		if err := st.Put(context.Background(), Key(tenant, base, "n"), strings.NewReader("this is not gzip"), objstore.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err := NewObjectScanner(st).Query(context.Background(), tenant, Query{From: from, To: to}, func(Record) error { return nil })
		if err == nil {
			t.Error("no error for a non-gzip object")
		}
	})

	t.Run("truncated gzip", func(t *testing.T) {
		st := newFS(t)
		body, _, err := encode(entriesOf([]Record{rec(tenant, base), rec(tenant, base)}))
		if err != nil {
			t.Fatal(err)
		}
		cut := body[:len(body)/2]
		if err := st.Put(context.Background(), Key(tenant, base, "n"), bytes.NewReader(cut), objstore.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err = NewObjectScanner(st).Query(context.Background(), tenant, Query{From: from, To: to}, func(Record) error { return nil })
		if err == nil {
			t.Error("no error for a truncated object")
		}
	})

	t.Run("bad json line", func(t *testing.T) {
		st := newFS(t)
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte("{not json}\n"))
		_ = zw.Close()
		if err := st.Put(context.Background(), Key(tenant, base, "n"), &buf, objstore.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err := NewObjectScanner(st).Query(context.Background(), tenant, Query{From: from, To: to}, func(Record) error { return nil })
		if err == nil {
			t.Error("no error for a malformed line")
		}
	})
}

func TestEmitErrorAbortsTheQuery(t *testing.T) {
	st := newFS(t)
	tenant := uuid.New()
	putObject(t, st, Key(tenant, base, "n"), rec(tenant, base))
	from, to := window()

	boom := errors.New("client went away")
	_, err := NewObjectScanner(st).Query(context.Background(), tenant, Query{From: from, To: to},
		func(Record) error { return boom })
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the emit error", err)
	}
}

// ---- retention ----

func TestSweeperDeletesWholeDaysOlderThanTheWindow(t *testing.T) {
	st := newFS(t)
	a, b := uuid.New(), uuid.New()
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }

	for _, n := range []int{0, 10, 364, 366, 500} {
		putObject(t, st, Key(a, day(n), "n"), rec(a, day(n)))
	}
	putObject(t, st, Key(b, day(500), "n"), rec(b, day(500))) // another tenant's old object

	var audits []store.AuditEntry
	sw := NewSweeper(st, func() time.Time { return now }, nil, nil,
		func(_ context.Context, e store.AuditEntry) error { audits = append(audits, e); return nil })

	if err := sw.Tenant(context.Background(), a, store.RetentionSettings{LakeDays: 365}); err != nil {
		t.Fatal(err)
	}

	left := listAll(t, st, TenantPrefix(a))
	if len(left) != 3 {
		t.Fatalf("tenant A has %d objects left, want 3 (days 0, 10 and 364)", len(left))
	}
	if n := len(listAll(t, st, TenantPrefix(b))); n != 1 {
		t.Errorf("tenant B has %d objects, want its 1 untouched", n)
	}
	if len(audits) != 1 || audits[0].Action != "retention.lake_swept" || audits[0].TenantID != a {
		t.Fatalf("audit entries = %+v, want one retention.lake_swept for tenant A", audits)
	}
	var detail map[string]any
	if err := json.Unmarshal(audits[0].Detail, &detail); err != nil || detail["objects"] != float64(2) {
		t.Errorf("audit detail %s: want objects=2 (err %v)", audits[0].Detail, err)
	}

	// Nothing left to delete: no second audit entry.
	if err := sw.Tenant(context.Background(), a, store.RetentionSettings{LakeDays: 365}); err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 {
		t.Errorf("a sweep that deleted nothing was audited (%d entries)", len(audits))
	}
}

func TestSweeperHonoursAShorterPlanCappedWindow(t *testing.T) {
	st := newFS(t)
	a := uuid.New()
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, n := range []int{1, 10, 40} {
		putObject(t, st, Key(a, now.AddDate(0, 0, -n), "n"), rec(a, now))
	}
	sw := NewSweeper(st, func() time.Time { return now }, nil, nil, nil)

	// retention.CapToPlan has already shortened LakeDays by the time it gets here.
	if err := sw.Tenant(context.Background(), a, store.RetentionSettings{LakeDays: 30}); err != nil {
		t.Fatal(err)
	}
	if n := len(listAll(t, st, TenantPrefix(a))); n != 2 {
		t.Errorf("%d objects left with a 30 day window, want 2", n)
	}
}

func TestSweeperTreatsAZeroWindowAsUnsetNotAsDeleteEverything(t *testing.T) {
	st := newFS(t)
	a := uuid.New()
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	putObject(t, st, Key(a, now.AddDate(-2, 0, 0), "n"), rec(a, now))

	sw := NewSweeper(st, func() time.Time { return now }, nil, nil, nil)
	if err := sw.Tenant(context.Background(), a, store.RetentionSettings{}); err != nil {
		t.Fatal(err)
	}
	if n := len(listAll(t, st, TenantPrefix(a))); n != 1 {
		t.Errorf("a zero lake window deleted data: %d objects left, want 1", n)
	}
}
