package decision_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/policy"
)

// gatedBundle is a BundleSource that also reports feature effectiveness, the
// way the real policycache does. It lets a test pin that the edm add-on is
// gated while the core decision path keeps running.
type gatedBundle struct {
	bundle   *policy.Bundle
	features map[string]map[string]bool
}

func (g gatedBundle) Bundle() *policy.Bundle { return g.bundle }

func (g gatedBundle) FeatureOn(product, feature string) bool {
	return g.features[product][feature]
}

func newGatedLoop(bundle *policy.Bundle, features map[string]map[string]bool) *decision.Loop {
	return decision.New(gatedBundle{bundle: bundle, features: features}, decision.Options{
		AgentVersion: "test",
		DeviceID:     "dev-1",
		DefaultUser:  "samiran@bank.example",
		Now:          func() time.Time { return time.Now().UTC() },
	})
}

func customersBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	b, err := edm.NewBuilder("customers", []string{"name", "account"}, 10, salt)
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Priya Sharma", "5010023456001"})
	return &policy.Bundle{
		Version: 1, DefaultVerdict: policy.Log, FailOpen: true,
		Datasets: []edm.Index{b.Build()},
	}
}

const customersCSV = "name,account\nPriya Sharma,5010023456001\nSomeone Else,9999999999999\n"

// TestEDMRunsWhenFeatureOn: with edm effective, the exact-match index runs and
// its hit reaches the event -- the paid add-on behaves exactly as before.
func TestEDMRunsWhenFeatureOn(t *testing.T) {
	l := newGatedLoop(customersBundle(t), map[string]map[string]bool{
		"dlp": {"edm": true},
	})

	path, size := writeFile(t, "export.csv", customersCSV)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Event.Datasets) != 1 || res.Event.Datasets[0].Dataset != "customers" {
		t.Fatalf("Datasets = %v, want one 'customers' hit with edm on", res.Event.Datasets)
	}
}

// TestEDMSkippedWhenFeatureOff: with edm NOT effective, index matching does not
// run (no dataset hits), but the CORE decision path still evaluates and
// produces a verdict and an event. This is the fail-open rule: gating withholds
// only the paid add-on, never the core loop.
func TestEDMSkippedWhenFeatureOff(t *testing.T) {
	l := newGatedLoop(customersBundle(t), map[string]map[string]bool{
		"dlp": {"edm": false},
	})

	path, size := writeFile(t, "export.csv", customersCSV)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Event.Datasets) != 0 {
		t.Errorf("Datasets = %v, want none with edm off (index matching must be skipped)", res.Event.Datasets)
	}
	// Core still ran: a verdict was produced and an event exists.
	if res.Verdict == "" {
		t.Error("core decision loop produced no verdict with the edm add-on off")
	}
	if res.Event.EventID == "" {
		t.Error("core decision loop produced no event with the edm add-on off")
	}
}

// TestEDMSkippedWhenFeaturesAbsent: a verified bundle that carries no feature
// map at all leaves the add-on off (fail closed for the add-on) while the core
// path keeps running.
func TestEDMSkippedWhenFeaturesAbsent(t *testing.T) {
	l := newGatedLoop(customersBundle(t), nil) // FeatureOn always false

	path, size := writeFile(t, "export.csv", customersCSV)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Event.Datasets) != 0 {
		t.Errorf("Datasets = %v, want none when no feature map is carried", res.Event.Datasets)
	}
	if res.Verdict == "" {
		t.Error("core decision loop produced no verdict when features were absent")
	}
}
