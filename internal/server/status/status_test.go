package status

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// A healthy deployment: a built console on disk, a signer, a database that
// answers, no outbound destinations and no identity providers. Every probe
// should say ok, and the overall banner should follow.

func healthy(t *testing.T) (*Service, *storetest.Env) {
	t.Helper()
	// The sink probe reads every tenant's destinations at once, so a shared
	// database carrying other packages' failing test destinations is not
	// "healthy". A scratch database is.
	env := storetest.NewIsolatedEnv(t, "status")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(env.DB, Options{ConsoleDir: dir, SignerLoaded: true, Region: "India · ap-south-1"}), env
}

func byName(cs []Component) map[string]Component {
	m := map[string]Component{}
	for _, c := range cs {
		m[c.Name] = c
	}
	return m
}

func TestAHealthyDeploymentProbesOKOnEveryComponent(t *testing.T) {
	svc, _ := healthy(t)
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Components) != len(Components) {
		t.Fatalf("got %d components, want %d", len(snap.Components), len(Components))
	}
	for i, c := range snap.Components {
		if c.Name != Components[i] {
			t.Errorf("component %d = %q, want %q (page order)", i, c.Name, Components[i])
		}
		if c.Status != store.StatusOK {
			t.Errorf("%s = %s (%s), want ok", c.Name, c.Status, c.Note)
		}
	}
	if snap.Overall() != store.StatusOK {
		t.Errorf("overall = %s, want ok", snap.Overall())
	}
	if snap.Region != "India · ap-south-1" {
		t.Errorf("region = %q", snap.Region)
	}
}

func TestTheWorstComponentIsTheOverall(t *testing.T) {
	svc, _ := healthy(t)
	svc.opt.SignerLoaded = false
	svc.opt.Discover = func(context.Context, string) error { return errors.New("unreachable") }

	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cs := byName(snap.Components)
	if cs[BundleSigning].Status != store.StatusOutage {
		t.Errorf("bundle signing without a signer = %s, want outage", cs[BundleSigning].Status)
	}
	// No issuers configured: nothing to be unreachable yet.
	if cs[SignIn].Status != store.StatusOK {
		t.Errorf("sign-in with no issuers = %s (%s), want ok", cs[SignIn].Status, cs[SignIn].Note)
	}
	if snap.Overall() != store.StatusOutage {
		t.Errorf("overall = %s, want outage", snap.Overall())
	}
}

func TestAMissingConsoleBuildIsAnOutage(t *testing.T) {
	svc, _ := healthy(t)
	svc.opt.ConsoleDir = t.TempDir() // no index.html in it
	cs := byName(svc.Probe(context.Background()))
	if cs[Console].Status != store.StatusOutage {
		t.Errorf("console = %s, want outage", cs[Console].Status)
	}
	svc.opt.ConsoleDir = ""
	cs = byName(svc.Probe(context.Background()))
	if cs[Console].Status != store.StatusOK {
		t.Errorf("an API-only replica = %s, want ok with a note", cs[Console].Status)
	}
}

func TestSnapshotIsCachedForThirtySeconds(t *testing.T) {
	svc, _ := healthy(t)
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	svc.opt.Now = func() time.Time { return now }

	first, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	svc.opt.SignerLoaded = false
	now = now.Add(10 * time.Second)
	second, _ := svc.Snapshot(context.Background())
	if second.At != first.At {
		t.Error("a snapshot ten seconds later was re-probed")
	}
	now = now.Add(CacheTTL)
	third, _ := svc.Snapshot(context.Background())
	if third.At == first.At {
		t.Error("a snapshot past the TTL was served from cache")
	}
	if byName(third.Components)[BundleSigning].Status != store.StatusOutage {
		t.Error("the re-probe did not see the changed signer")
	}

	svc.opt.SignerLoaded = true
	svc.Invalidate()
	fourth, _ := svc.Snapshot(context.Background())
	if byName(fourth.Components)[BundleSigning].Status != store.StatusOK {
		t.Error("Invalidate did not force a re-probe")
	}
}

func TestOneSampleTickWritesTodayIntoEveryHistory(t *testing.T) {
	svc, _ := healthy(t)
	svc.SampleOnce(context.Background(), slog.New(slog.DiscardHandler), metrics.New())

	svc.Invalidate()
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range Components {
		h, ok := snap.Histories[name]
		if !ok {
			t.Errorf("%s has no history after a tick", name)
			continue
		}
		if len(h.Days) != HistoryDays {
			t.Errorf("%s history is %d days, want %d", name, len(h.Days), HistoryDays)
		}
		if h.Days[HistoryDays-1] != store.StatusOK {
			t.Errorf("%s today = %q, want ok", name, h.Days[HistoryDays-1])
		}
		if h.Samples < 1 || h.OKSamples != h.Samples {
			t.Errorf("%s samples = %d ok of %d", name, h.OKSamples, h.Samples)
		}
	}
	// The write-path probe must leave nothing behind.
	if _, ok := snap.Histories["__probe__"]; ok {
		t.Error("the rolled-back probe row was committed")
	}
}

// Govern/Admin live test N1: one workspace's unreachable identity provider
// turned the whole platform's status, and every user's banner, to "outage".
// A workspace's own IdP is its own problem; several failing together is a
// degraded platform, never an outage while email codes work.
func TestOneWorkspacesIdentityProviderIsNotAPlatformOutage(t *testing.T) {
	svc, env := healthy(t)
	ctx := context.Background()
	down := map[string]bool{}
	svc.opt.Discover = func(_ context.Context, issuer string) error {
		if down[issuer] {
			return errors.New("unreachable")
		}
		return nil
	}
	put := func(slug, issuer string) {
		t.Helper()
		tn := env.NewTenant(t, slug)
		if err := env.DB.PutOIDCConfig(ctx, store.OIDCConfig{TenantID: tn.ID, Issuer: issuer, ClientID: "c", ClientSecret: []byte("x")}); err != nil {
			t.Fatal(err)
		}
	}
	put("idp-a", "https://idp-a.example")
	put("idp-b", "https://idp-b.example")
	put("idp-c", "https://idp-c.example")

	down["https://idp-a.example"] = true
	if c := byName(svc.Probe(ctx))[SignIn]; c.Status != store.StatusOK {
		t.Errorf("one workspace's IdP down: sign-in = %s (%s), want ok", c.Status, c.Note)
	}
	down["https://idp-b.example"], down["https://idp-c.example"] = true, true
	if c := byName(svc.Probe(ctx))[SignIn]; c.Status != store.StatusDegraded {
		t.Errorf("every IdP down: sign-in = %s (%s), want degraded, never outage", c.Status, c.Note)
	}
}
