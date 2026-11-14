package billing

import "testing"

// EffectiveFeatures and the metering arithmetic are pure: no store, no
// database, no license. These pin the rules the commercial core turns on --
// assigned INTERSECT entitled, device-over-group, defaults always on and
// never metered -- and the one multiplication an invoice depends on.

func dlpEnt(allowed ...Feature) EntitlementView {
	s := make([]string, len(allowed))
	for i, f := range allowed {
		s[i] = string(f)
	}
	return NewEntitlementView(ProductDLP, s)
}

func TestEffectiveFeaturesIntersectsAssignedAndEntitled(t *testing.T) {
	const dev, grp = "dev-1", "grp-1"

	// Paid feature assigned but NOT entitled => off.
	t.Run("assigned not entitled", func(t *testing.T) {
		ent := dlpEnt() // bought nothing
		got := EffectiveFeatures(ent, []Assignment{
			{Scope: "group", TargetID: grp, Feature: FeatureSIEM, Enabled: true},
		}, KillSet{}, dev, grp)
		if got[FeatureSIEM] {
			t.Error("SIEM on without entitlement")
		}
	})

	// Entitled but NOT assigned => off.
	t.Run("entitled not assigned", func(t *testing.T) {
		ent := dlpEnt(FeatureSIEM)
		got := EffectiveFeatures(ent, nil, KillSet{}, dev, grp)
		if got[FeatureSIEM] {
			t.Error("SIEM on without an assignment")
		}
	})

	// Both => on.
	t.Run("entitled and assigned", func(t *testing.T) {
		ent := dlpEnt(FeatureSIEM)
		got := EffectiveFeatures(ent, []Assignment{
			{Scope: "group", TargetID: grp, Feature: FeatureSIEM, Enabled: true},
		}, KillSet{}, dev, grp)
		if !got[FeatureSIEM] {
			t.Error("SIEM off with both entitlement and assignment")
		}
	})
}

func TestEffectiveFeaturesDeviceOverridesGroup(t *testing.T) {
	const dev, grp = "dev-1", "grp-1"
	ent := dlpEnt(FeatureEDM)

	// Group turns EDM on; the device turns it off -> off for this device.
	off := EffectiveFeatures(ent, []Assignment{
		{Scope: "group", TargetID: grp, Feature: FeatureEDM, Enabled: true},
		{Scope: "device", TargetID: dev, Feature: FeatureEDM, Enabled: false},
	}, KillSet{}, dev, grp)
	if off[FeatureEDM] {
		t.Error("device off did not override group on")
	}

	// Order must not matter: device row first, group row second.
	off2 := EffectiveFeatures(ent, []Assignment{
		{Scope: "device", TargetID: dev, Feature: FeatureEDM, Enabled: false},
		{Scope: "group", TargetID: grp, Feature: FeatureEDM, Enabled: true},
	}, KillSet{}, dev, grp)
	if off2[FeatureEDM] {
		t.Error("device off did not override group on regardless of order")
	}

	// Group off, device on -> on (still gated by entitlement, which it has).
	on := EffectiveFeatures(ent, []Assignment{
		{Scope: "group", TargetID: grp, Feature: FeatureEDM, Enabled: false},
		{Scope: "device", TargetID: dev, Feature: FeatureEDM, Enabled: true},
	}, KillSet{}, dev, grp)
	if !on[FeatureEDM] {
		t.Error("device on did not override group off")
	}
}

// TestEffectiveFeaturesKillSwitchOverrides pins the platform kill switch as the
// final word: a killed feature is off even when entitled and assigned, and a
// killed product takes its defaults down with it.
func TestEffectiveFeaturesKillSwitchOverrides(t *testing.T) {
	const dev, grp = "dev-1", "grp-1"
	ent := dlpEnt(FeatureEDM)
	assignments := []Assignment{
		{Scope: "group", TargetID: grp, Feature: FeatureEDM, Enabled: true},
	}

	// Without a kill switch, EDM is on (entitled and assigned).
	if got := EffectiveFeatures(ent, assignments, KillSet{}, dev, grp); !got[FeatureEDM] {
		t.Fatal("precondition: EDM should be on with entitlement and assignment")
	}

	// Kill EDM specifically: off despite entitlement and assignment.
	killEDM := NewKillSet(map[Product][]Feature{ProductDLP: {FeatureEDM}})
	if got := EffectiveFeatures(ent, assignments, killEDM, dev, grp); got[FeatureEDM] {
		t.Error("EDM on even though it is killed")
	}

	// Kill the whole product with the sentinel: even the always-on default off.
	killProduct := NewKillSet(map[Product][]Feature{ProductDLP: {"*"}})
	got := EffectiveFeatures(ent, assignments, killProduct, dev, grp)
	if got[FeatureEDM] {
		t.Error("EDM on even though the whole product is killed")
	}
	if got[FeatureDLPCore] {
		t.Error("DLP core default on even though the whole product is killed")
	}
}

func TestEffectiveFeaturesDefaultsAlwaysOnNeverMetered(t *testing.T) {
	const dev, grp = "dev-1", "grp-1"
	ent := dlpEnt() // bought nothing

	got := EffectiveFeatures(ent, nil, KillSet{}, dev, grp)
	if !got[FeatureDLPCore] {
		t.Error("DLP core default is not on for a tenant that bought nothing")
	}

	// A default never appears in metering, even with endpoints counted.
	lines := MeteringLines(CataloguePrices{}, ent, map[Feature]int{FeatureDLPCore: 5})
	for _, l := range lines {
		if l.Feature == FeatureDLPCore {
			t.Error("a default feature was metered")
		}
	}
	if len(lines) != 0 {
		t.Errorf("tenant that bought nothing has %d metered lines, want 0", len(lines))
	}
}

func TestMeteringArithmetic(t *testing.T) {
	// DistinctEndpoints * UnitPaise == AmountPaise.
	line := MeteringLine(CataloguePrices{}, ProductDLP, FeatureSIEM, 12)
	if line.UnitPaise != PlaceholderPaise(FeatureSIEM) {
		t.Errorf("unit = %d, want catalogue %d", line.UnitPaise, PlaceholderPaise(FeatureSIEM))
	}
	if want := line.UnitPaise * 12; line.AmountPaise != want {
		t.Errorf("amount = %d, want %d*%d = %d", line.AmountPaise, line.UnitPaise, 12, want)
	}

	// One line per entitled paid feature, each with the same invariant.
	ent := dlpEnt(FeatureSIEM, FeatureEDM)
	lines := MeteringLines(CataloguePrices{}, ent, map[Feature]int{
		FeatureSIEM: 3,
		FeatureEDM:  7,
		// Discovery is not entitled: it must not produce a line.
		FeatureDiscovery: 100,
	})
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2 (SIEM, EDM)", len(lines))
	}
	for _, l := range lines {
		if l.AmountPaise != l.UnitPaise*int64(l.DistinctEndpoints) {
			t.Errorf("%s: amount %d != unit %d * endpoints %d",
				l.Feature, l.AmountPaise, l.UnitPaise, l.DistinctEndpoints)
		}
		if l.Feature == FeatureDiscovery {
			t.Error("unentitled feature produced a metered line")
		}
	}
}
