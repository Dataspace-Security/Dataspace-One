package connectors

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type workerFixture struct {
	env    *storetest.Env
	db     *store.DB
	sealer pki.Sealer
	tenant store.Tenant
	svc    *Service
}

func newWorkerFixture(t *testing.T, hosts map[string]string) *workerFixture {
	t.Helper()
	env := storetest.Start(t)
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	tenant := env.NewTenant(t, "conn-"+uuid.NewString()[:8])
	return &workerFixture{env: env, db: env.DB, sealer: sealer, tenant: tenant,
		svc: &Service{DB: env.DB, Sealer: sealer, Env: testEnv(hosts, nil)}}
}

func (f *workerFixture) connector(t *testing.T, kind string, cfg Config, secret string, remediate bool) store.Connector {
	t.Helper()
	sealed, err := f.sealer.Seal(context.Background(), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cfg)
	c, err := f.db.CreateConnector(context.Background(), store.Connector{TenantID: f.tenant.ID, Kind: kind,
		Name: kind + "-" + uuid.NewString()[:6], Config: raw, SecretSealed: sealed, Enabled: true,
		Remediate: remediate, IntervalMinutes: 60, StaleDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *workerFixture) reload(t *testing.T, id uuid.UUID) store.Connector {
	t.Helper()
	c, err := f.db.GetConnector(context.Background(), f.tenant.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A Graph connector's first sync stores the sensitive file with owner and
// exposure (and not the harmless one); the delta sync's deletion removes it.
func TestWorkerSyncsGraphIntoDiscoveryFindings(t *testing.T) {
	g := newFakeGraph(t)
	f := newWorkerFixture(t, map[string]string{"login": g.srv.URL, "graph": g.srv.URL})
	ctx := context.Background()
	c := f.connector(t, KindM365, m365Config(), "app-secret", false)

	w := NewWorker(f.svc, "replica-a")
	// The pass may also meet connectors other tests (or earlier runs on a
	// shared database) left due; this one is what is checked.
	if n, err := w.Pass(ctx); err != nil || n < 1 {
		t.Fatalf("pass synced %d: %v", n, err)
	}
	got := f.reload(t, c.ID)
	if got.Health != store.ConnectorOK || got.LastSuccessAt == nil || got.ItemsInspected != 2 || !got.NextRunAt.After(time.Now()) {
		t.Fatalf("after sync %+v", got)
	}
	findings, err := f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{ConnectorID: &c.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings %+v", findings)
	}
	r := findings[0]
	if r.ItemRef != "d-asha/i1" || r.Exposure != ExposurePublic || r.Owner != "asha@alpha.example" || !r.Stale ||
		r.ContentHash == "" || strings.Contains(string(r.Matches), "4556") {
		t.Fatalf("finding %+v", r)
	}
	if strings.Contains(string(r.Sharing), "p-anon") {
		t.Fatalf("a permission id was stored: %s", r.Sharing)
	}
	// The same finding is in the discovery inventory, marked as a
	// connector's.
	all, err := f.db.ListFindings(ctx, f.tenant.ID, store.FindingFilter{Source: "connector"})
	if err != nil || len(all) != 1 || all[0].Source != "connector" || all[0].ConnectorName != c.Name || all[0].Exposure != ExposurePublic {
		t.Fatalf("inventory %+v %v", all, err)
	}

	// Not due yet: a second pass leaves it alone.
	if _, err := w.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if again := f.reload(t, c.ID); !again.LastSyncAt.Equal(*got.LastSyncAt) {
		t.Fatalf("synced a connector that was not due")
	}
	if err := f.db.RequestConnectorSync(ctx, f.tenant.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Pass(ctx); err != nil || n < 1 {
		t.Fatalf("second pass %d %v", n, err)
	}
	findings, _ = f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{ConnectorID: &c.ID})
	if len(findings) != 0 {
		t.Fatalf("a deleted file outlived the delta: %+v", findings)
	}
}

// stubProvider fails the way a test asks.
type stubProvider struct {
	err   error
	items []Item
}

func (s *stubProvider) Test(context.Context) error { return s.err }
func (s *stubProvider) Resumable() bool            { return true }
func (s *stubProvider) Sync(_ context.Context, cur Cursor, emit func(Item) error) (Cursor, Progress, error) {
	for _, it := range s.items {
		if err := emit(it); err != nil {
			return cur, Progress{}, err
		}
	}
	if s.err != nil {
		return cur, Progress{}, s.err
	}
	return Cursor{"k": "v"}, Progress{Full: true, Complete: true}, nil
}
func (s *stubProvider) Download(_ context.Context, it Item, _ int64) ([]byte, bool, error) {
	return []byte(sensitiveSample), false, nil
}
func (s *stubProvider) Shares(context.Context, string, string) ([]Share, error) { return nil, nil }

func TestWorkerHonoursRetryAfterAndBacksOffFailures(t *testing.T) {
	f := newWorkerFixture(t, map[string]string{})
	ctx := context.Background()
	stub := &stubProvider{err: &RateLimited{After: 10 * time.Minute}}
	f.svc.NewProvider = func(string, Config, []byte, *Env) (Provider, error) { return stub, nil }
	c := f.connector(t, KindM365, m365Config(), "s", false)
	w := NewWorker(f.svc, "replica-a")

	before := time.Now()
	if _, err := w.SyncOne(ctx, f.tenant.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	got := f.reload(t, c.ID)
	if got.BackoffUntil == nil || got.BackoffUntil.Before(before.Add(9*time.Minute)) || got.BackoffUntil.After(before.Add(11*time.Minute)) {
		t.Fatalf("backoff_until %v, want about 10 minutes", got.BackoffUntil)
	}
	if got.Health != store.ConnectorDegraded || !strings.Contains(got.LastError, "rate limiting") {
		t.Fatalf("health %s error %q", got.Health, got.LastError)
	}
	// Backing off: neither listed as due nor leasable, even when asked to
	// sync now.
	_ = f.db.RequestConnectorSync(ctx, f.tenant.ID, c.ID)
	due, _ := f.db.DueConnectors(ctx, time.Now(), 500)
	for _, d := range due {
		if d.ID == c.ID {
			t.Fatal("a connector backing off was listed as due")
		}
	}
	if ran, _ := w.SyncOne(ctx, f.tenant.ID, c.ID); ran {
		t.Fatal("a connector backing off was synced")
	}

	// Plain failures back off exponentially and go to failing at three.
	stub.err = errors.New("connectors: example.test answered 500 Internal Server Error")
	for i := 1; i <= 3; i++ {
		clearBackoff(t, f, c.ID)
		if ran, err := w.SyncOne(ctx, f.tenant.ID, c.ID); err != nil || !ran {
			t.Fatalf("failure %d: ran %v err %v", i, ran, err)
		}
	}
	got = f.reload(t, c.ID)
	if got.ConsecutiveFailures != 4 || got.Health != store.ConnectorFailing || !strings.Contains(got.LastError, "500") {
		t.Fatalf("after failures %+v", got)
	}
	if want := Backoff(4); got.BackoffUntil.Sub(time.Now()) > want || got.BackoffUntil.Sub(time.Now()) < want-time.Minute {
		t.Fatalf("backoff %v, want about %v", time.Until(*got.BackoffUntil), want)
	}

	// Success resets it.
	stub.err = nil
	clearBackoff(t, f, c.ID)
	if ran, _ := w.SyncOne(ctx, f.tenant.ID, c.ID); !ran {
		t.Fatal("did not run")
	}
	got = f.reload(t, c.ID)
	if got.ConsecutiveFailures != 0 || got.Health != store.ConnectorOK || got.BackoffUntil != nil || string(got.Cursor) != `{"k": "v"}` {
		t.Fatalf("after success %+v cursor %s", got, got.Cursor)
	}
}

func clearBackoff(t *testing.T, f *workerFixture, id uuid.UUID) {
	t.Helper()
	conn := f.env.AdminConn(t)
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(),
		`update cloud_connectors set backoff_until = null, next_run_at = now() - interval '1 second' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
}

func TestBackoffDoublesAndCaps(t *testing.T) {
	if Backoff(1) != 5*time.Minute || Backoff(2) != 10*time.Minute || Backoff(3) != 20*time.Minute || Backoff(20) != 6*time.Hour {
		t.Fatalf("backoff %v %v %v %v", Backoff(1), Backoff(2), Backoff(3), Backoff(20))
	}
}

// Exactly one of many replicas gets the lease.
func TestOnlyOneReplicaLeasesAConnector(t *testing.T) {
	f := newWorkerFixture(t, map[string]string{})
	c := f.connector(t, KindM365, m365Config(), "s", false)
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, _, err := f.db.LeaseConnector(context.Background(), f.tenant.ID, c.ID, "replica-"+strconv.Itoa(i), time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("%d replicas hold the lease", winners)
	}
	// A worker on another replica skips it rather than waiting.
	stub := &stubProvider{}
	f.svc.NewProvider = func(string, Config, []byte, *Env) (Provider, error) { return stub, nil }
	if ran, err := NewWorker(f.svc, "replica-other").SyncOne(context.Background(), f.tenant.ID, c.ID); ran || err != nil {
		t.Fatalf("a leased connector was synced elsewhere: %v %v", ran, err)
	}
	// And a finish from a holder that lost the lease is dropped.
	if ok, _ := f.db.FinishConnectorSync(context.Background(), f.tenant.ID, c.ID, "replica-other", store.SyncOutcome{NextRunAt: time.Now()}); ok {
		t.Fatal("a non-holder finished the sync")
	}
}

func TestFairRoundsInterleaveTenants(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	now := time.Now()
	mk := func(t uuid.UUID, minsAgo int) store.Connector {
		return store.Connector{ID: uuid.New(), TenantID: t, NextRunAt: now.Add(-time.Duration(minsAgo) * time.Minute)}
	}
	// Tenant A has three connectors overdue longest; B one.
	due := []store.Connector{mk(a, 30), mk(a, 29), mk(a, 28), mk(b, 5)}
	rounds := FairRounds(due)
	if len(rounds) != 3 || len(rounds[0]) != 2 || rounds[0][0].TenantID != a || rounds[0][1].TenantID != b {
		t.Fatalf("rounds %+v", rounds)
	}
	for _, r := range rounds {
		seen := map[uuid.UUID]bool{}
		for _, c := range r {
			if seen[c.TenantID] {
				t.Fatal("a tenant has two connectors in one round")
			}
			seen[c.TenantID] = true
		}
	}
}

// With the remediate switch off nothing is written to the provider, from
// the schedule or the console. With it on, an auto action fires once, is
// recorded and audited.
func TestRemediationIsGatedRecordedAndAudited(t *testing.T) {
	g := newFakeGraph(t)
	f := newWorkerFixture(t, map[string]string{"login": g.srv.URL, "graph": g.srv.URL})
	ctx := context.Background()
	cfg := m365Config()
	cfg.AutoActions = []AutoAction{{Action: ActionRemovePublicLink, MinLabel: "CONFIDENTIAL", Exposure: ExposurePublic}}

	monitor := f.connector(t, KindM365, cfg, "app-secret", false)
	w := NewWorker(f.svc, "replica-a")
	if _, err := w.SyncOne(ctx, f.tenant.ID, monitor.ID); err != nil {
		t.Fatal(err)
	}
	if len(g.deleted) != 0 {
		t.Fatalf("a monitor-only connector removed %v", g.deleted)
	}
	fs, _ := f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{ConnectorID: &monitor.ID})
	if len(fs) != 1 {
		t.Fatalf("findings %v", fs)
	}
	if _, err := f.svc.Remediate(ctx, f.reload(t, monitor.ID), fs[0], ActionRemovePublicLink, Actor{}); !errors.Is(err, ErrMonitorOnly) {
		t.Fatalf("console remediation on a monitor-only connector: %v", err)
	}

	active := f.connector(t, KindM365, cfg, "app-secret", true)
	if _, err := w.SyncOne(ctx, f.tenant.ID, active.ID); err != nil {
		t.Fatal(err)
	}
	if len(g.deleted) != 1 || g.deleted[0] != "p-anon" {
		t.Fatalf("auto action removed %v", g.deleted)
	}
	acts, err := f.db.ListConnectorActions(ctx, f.tenant.ID, active.ID, 10)
	if err != nil || len(acts) != 1 || acts[0].Status != "done" || acts[0].Origin != "automatic" || acts[0].Action != ActionRemovePublicLink {
		t.Fatalf("actions %+v %v", acts, err)
	}
	entries, err := f.db.ListAuditEntries(ctx, f.tenant.ID, store.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	for _, e := range entries {
		if e.Action == "connector.remediate" {
			audited++
		}
	}
	if audited != 1 {
		t.Fatalf("%d remediation audit rows", audited)
	}

	// Console: notify_owner without a mail relay is recorded unsupported.
	fs, _ = f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{ConnectorID: &active.ID})
	rec, err := f.svc.Remediate(ctx, f.reload(t, active.ID), fs[0], ActionNotifyOwner, Actor{})
	if err != nil || rec.Status != "unsupported" {
		t.Fatalf("notify without mail: %+v %v", rec, err)
	}
	mail := &recordingMail{}
	f.svc.Mail = mail
	rec, err = f.svc.Remediate(ctx, f.reload(t, active.ID), fs[0], ActionNotifyOwner, Actor{})
	if err != nil || rec.Status != "done" || len(mail.to) != 1 || mail.to[0] != "asha@alpha.example" ||
		strings.Contains(mail.body, "4556") {
		t.Fatalf("notify: %+v %v %+v", rec, err, mail)
	}
}

type recordingMail struct {
	to   []string
	body string
}

func (m *recordingMail) Send(_ context.Context, to, _, body string) error {
	m.to = append(m.to, to)
	m.body = body
	return nil
}

func TestDuplicateAndStaleFindings(t *testing.T) {
	f := newWorkerFixture(t, map[string]string{})
	ctx := context.Background()
	old := time.Now().AddDate(-3, 0, 0)
	recent := time.Now().AddDate(0, 0, -1)
	stub := &stubProvider{items: []Item{
		{Ref: "a/1", Path: "A/copy1.csv", Size: 10, Modified: &old, Owner: "asha@alpha.example"},
		{Ref: "a/2", Path: "A/copy2.csv", Size: 10, Modified: &recent, Owner: "asha@alpha.example"},
	}}
	f.svc.NewProvider = func(string, Config, []byte, *Env) (Provider, error) { return stub, nil }
	c := f.connector(t, KindM365, m365Config(), "s", false)
	if _, err := NewWorker(f.svc, "r").SyncOne(ctx, f.tenant.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	dups, err := f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{DuplicateOnly: true})
	if err != nil || len(dups) != 2 || dups[0].Duplicates != 1 {
		t.Fatalf("duplicates %+v %v", dups, err)
	}
	stale, _ := f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{StaleOnly: true})
	if len(stale) != 1 || stale[0].ItemRef != "a/1" {
		t.Fatalf("stale %+v", stale)
	}

	// A full listing that no longer reports a/2 retires it.
	stub.items = stub.items[:1]
	clearBackoff(t, f, c.ID)
	if _, err := NewWorker(f.svc, "r").SyncOne(ctx, f.tenant.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	all, _ := f.db.ListConnectorFindings(ctx, f.tenant.ID, store.ConnectorFindingFilter{ConnectorID: &c.ID})
	if len(all) != 1 || all[0].ItemRef != "a/1" {
		t.Fatalf("after retirement %+v", all)
	}
	// Deleting the connector takes its findings with it.
	if err := f.db.DeleteConnector(ctx, f.tenant.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if all, _ := f.db.ListFindings(ctx, f.tenant.ID, store.FindingFilter{Source: "connector"}); len(all) != 0 {
		t.Fatalf("findings outlived their connector: %+v", all)
	}
}

// The database connector samples a real Postgres table, read-only, and
// reports the column that holds card numbers -- with the table's owner.
func TestPostgresSamplerClassifiesColumns(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	conn := env.AdminConn(t)
	defer conn.Close(ctx)
	schema := "conn_sample_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	stmts := []string{
		"create schema " + schema,
		"create table " + schema + ".customers (id int, name text, card text, notes text, photo bytea)",
		"insert into " + schema + ".customers values " +
			"(1, 'Asha Rao', '4556 7375 8689 9855', E'prefers email\\nnot phone', null)," +
			"(2, 'Ravi Iyer', '5425 2334 3010 9903', 'call after 5', null)," +
			"(3, 'Meena Das', '4024 0071 8364 2390', 'vip', null)",
	}
	for _, s := range stmts {
		if _, err := conn.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		c2 := env.AdminConn(t)
		defer c2.Close(context.Background())
		_, _ = c2.Exec(context.Background(), "drop schema "+schema+" cascade")
	})

	u, err := url.Parse(env.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	pw, _ := u.User.Password()
	cfg := Config{Host: u.Hostname(), Port: port, Database: strings.TrimPrefix(u.Path, "/"), Username: u.User.Username(),
		Tables: []string{schema + ".customers"}, TLS: "disable", RowCap: 2}
	if err := cfg.Validate(KindPostgres); err != nil {
		t.Fatal(err)
	}
	p, err := New(KindPostgres, cfg, []byte(pw), testEnv(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}
	items, _, prog := collect(t, p, nil)
	if !prog.Full || len(items) != 4 { // id, name, card, notes; not the bytea
		t.Fatalf("items %+v", items)
	}
	var card, notes Item
	for _, it := range items {
		if strings.HasSuffix(it.Ref, ".card") {
			card = it
		}
		if strings.HasSuffix(it.Ref, ".notes") {
			notes = it
		}
		if strings.Contains(string(it.Content), "Meena") || strings.Contains(string(it.Content), "4024") || strings.Contains(string(it.Content), "vip") {
			t.Fatalf("row cap ignored: %q", it.Content)
		}
	}
	// A value's own line breaks are kept for the patterns that span them.
	if !strings.Contains(string(notes.Content), "prefers email\nnot phone\n") {
		t.Fatalf("notes column flattened a multi-line value: %q", notes.Content)
	}
	res := Inspect(nil, card.Content, false, 1<<20)
	if card.Owner == "" || res.Label.Rank < 2 {
		t.Fatalf("card column %+v label %v", card, res.Label)
	}
	// Read-only is enforced by the session, not just promised.
	if _, err := pgxReadOnlyWrite(ctx, p.(*postgres), schema); err == nil {
		t.Fatal("the sampler's session accepted a write")
	}

	bad := cfg
	p2, _ := New(KindPostgres, bad, []byte("wrong-password"), testEnv(nil, nil))
	if err := p2.Test(ctx); err == nil || strings.Contains(err.Error(), "wrong-password") {
		t.Fatalf("wrong password: %v", err)
	}

}

func pgxReadOnlyWrite(ctx context.Context, p *postgres, schema string) (pgx.Rows, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, "insert into "+schema+".customers (id) values (99)")
	return nil, err
}
