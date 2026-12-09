package automation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// --- cron ---------------------------------------------------------------------

func mustCron(t *testing.T, expr, tz string) Cron {
	t.Helper()
	c, err := ParseCron(expr, tz)
	if err != nil {
		t.Fatalf("ParseCron(%q, %q): %v", expr, tz, err)
	}
	return c
}

func TestCronParsesTheGrammarAndRefusesNonsense(t *testing.T) {
	good := []string{"* * * * *", "*/15 9-17 * * mon-fri", "0 0 1,15 * *", "30 2 * jan-mar sun",
		"5/20 * * * *", "0 12 * * 7", "@daily", "@hourly", "0 9 * * 1-5"}
	for _, e := range good {
		if _, err := ParseCron(e, "Europe/London"); err != nil {
			t.Errorf("%q refused: %v", e, err)
		}
	}
	bad := map[string]string{
		"* * * *":        "five fields",
		"60 * * * *":     "minute",
		"* 24 * * *":     "hour",
		"* * 0 * *":      "day of month",
		"* * * 13 *":     "month",
		"* * * * 8":      "day of week",
		"5-1 * * * *":    "backwards",
		"*/0 * * * *":    "step",
		"* * * * funday": "day of week",
	}
	for e, want := range bad {
		_, err := ParseCron(e, "UTC")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want one mentioning %q", e, err, want)
		}
	}
	if _, err := ParseCron("* * * * *", "Mars/Olympus"); err == nil {
		t.Error("an unknown zone was accepted")
	}
	if _, err := ParseCron("* * * * *", "Local"); err == nil {
		t.Error("the server's own zone was accepted")
	}
}

func TestCronMatchesInItsOwnZone(t *testing.T) {
	c := mustCron(t, "0 9 * * mon-fri", "America/New_York")
	// 09:00 in New York on Monday 2026-03-02 (EST, UTC-5) is 14:00 UTC.
	if !c.Matches(time.Date(2026, 3, 2, 14, 0, 0, 0, time.UTC)) {
		t.Error("09:00 New York did not match at 14:00 UTC")
	}
	if c.Matches(time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)) {
		t.Error("09:00 UTC matched a New York schedule")
	}
	// Saturday.
	if c.Matches(time.Date(2026, 3, 7, 14, 0, 0, 0, time.UTC)) {
		t.Error("a weekday schedule matched a Saturday")
	}
	// Both day fields restricted: either matches (the 1st, or any Friday).
	d := mustCron(t, "0 0 1 * fri", "UTC")
	if !d.Matches(time.Date(2026, 3, 6, 0, 0, 0, 0, time.UTC)) || !d.Matches(time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("day-of-month OR day-of-week was not honoured")
	}
	if d.Matches(time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)) {
		t.Error("a Tuesday the 3rd matched")
	}
	// 7 is Sunday.
	if !mustCron(t, "0 0 * * 7", "UTC").Matches(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("7 was not Sunday")
	}
}

func TestCronSpringForwardFiresAGapSlotOnceAfterTheGap(t *testing.T) {
	// Europe/London, 2026-03-29: 01:00 GMT becomes 02:00 BST. A daily
	// 01:30 never happens on the wall clock that day.
	c := mustCron(t, "30 1 * * *", "Europe/London")
	from := time.Date(2026, 3, 29, 0, 0, 0, 0, time.UTC)
	slots := c.Slots(from, from.Add(3*time.Hour))
	if len(slots) != 1 {
		t.Fatalf("slots = %v, want one", slots)
	}
	// It fires at the first real minute after the gap: 01:00 UTC (02:00 BST).
	if want := time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC); !slots[0].At.Equal(want) {
		t.Errorf("fired at %s, want %s", slots[0].At, want)
	}
	if !strings.HasPrefix(slots[0].Key, "2026-03-29T01:30 ") {
		t.Errorf("key = %q, want the wall time it names", slots[0].Key)
	}
	// The day before and after it is an ordinary 01:30.
	before := c.Slots(from.Add(-24*time.Hour), from)
	if len(before) != 1 || !before[0].At.Equal(time.Date(2026, 3, 28, 1, 30, 0, 0, time.UTC)) {
		t.Errorf("the day before: %v", before)
	}
}

func TestCronFallBackFiresARepeatedWallTimeOnce(t *testing.T) {
	// America/New_York, 2026-11-01: 02:00 EDT becomes 01:00 EST, so 01:30
	// happens at 05:30 UTC and again at 06:30 UTC.
	c := mustCron(t, "30 1 * * *", "America/New_York")
	from := time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC)
	slots := c.Slots(from, from.Add(4*time.Hour))
	if len(slots) != 1 {
		t.Fatalf("slots = %v, want one", slots)
	}
	if want := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC); !slots[0].At.Equal(want) {
		t.Errorf("fired at %s, want the first 01:30 (%s)", slots[0].At, want)
	}
	// Asked about the second 01:30 alone, the key is the same: the run key
	// makes it the run the first one already made.
	second := c.Slots(time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC), time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC))
	if len(second) != 1 || second[0].Key != slots[0].Key {
		t.Errorf("second 01:30: %v, want key %q", second, slots[0].Key)
	}
	// An hourly schedule still fires every real hour through the overlap,
	// but the repeated wall hour has one key.
	h := mustCron(t, "0 * * * *", "America/New_York")
	hs := h.Slots(from, from.Add(4*time.Hour))
	keys := map[string]bool{}
	for _, s := range hs {
		keys[s.Key] = true
	}
	if len(keys) != len(hs) {
		t.Errorf("duplicate keys in %v", hs)
	}
}

func TestCronNext(t *testing.T) {
	c := mustCron(t, "15 10 * * *", "Asia/Kolkata")
	next := c.Next(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	// 10:15 IST is 04:45 UTC.
	if want := time.Date(2026, 6, 1, 4, 45, 0, 0, time.UTC); !next.Equal(want) {
		t.Errorf("next = %s, want %s", next, want)
	}
	if !mustCron(t, "0 0 30 2 *", "UTC").Next(time.Now()).IsZero() {
		t.Error("30 February has a next run")
	}
}

// --- conditions --------------------------------------------------------------------

func conds(t *testing.T, trigger string, match string, rules ...Condition) Conditions {
	t.Helper()
	trig, _ := TriggerByName(trigger)
	c, err := checkConditions(Conditions{Match: match, Rules: rules}, trig)
	if err != nil {
		t.Fatalf("conditions: %v", err)
	}
	return c
}

func TestConditionsAreTypedAgainstTheTrigger(t *testing.T) {
	trig, _ := TriggerByName(TriggerIncidentCreated)
	refused := []Condition{
		{Field: "nonesuch", Op: OpEq, Value: "x"},
		{Field: "risk_score", Op: OpContains, Value: "8"},
		{Field: "risk_score", Op: OpGte, Value: "eighty"},
		{Field: "severity", Op: OpGte, Value: "high"},
		{Field: "severity", Op: OpIn, Value: "high"},
		{Field: "device_id", Op: OpEq, Value: "not-a-uuid"},
		{Field: "severity", Op: "matches", Value: ".*"},
	}
	for _, r := range refused {
		if _, err := checkConditions(Conditions{Rules: []Condition{r}}, trig); err == nil {
			t.Errorf("%+v was accepted", r)
		}
	}
	if _, err := checkConditions(Conditions{Match: "some"}, trig); err == nil {
		t.Error("match \"some\" accepted")
	}
}

func TestConditionsEvaluate(t *testing.T) {
	dev := uuid.New()
	fields := map[string]any{"severity": "high", "risk_score": float64(85), "channel": "usb",
		"device_id": dev.String(), "hostname": "LAPTOP-Finance-7"}

	all := conds(t, TriggerIncidentCreated, "all",
		Condition{Field: "severity", Op: OpIn, Value: []any{"high", "critical"}},
		Condition{Field: "risk_score", Op: OpGte, Value: 80.0},
		Condition{Field: "hostname", Op: OpContains, Value: "finance"},
		Condition{Field: "device_id", Op: OpEq, Value: dev.String()},
		Condition{Field: "channel", Op: OpNeq, Value: "email"},
		Condition{Field: "device_id", Op: OpExists},
	)
	if !all.Eval(fields) {
		t.Error("all-of did not hold")
	}
	fields["risk_score"] = float64(79)
	if all.Eval(fields) {
		t.Error("all-of held with one false")
	}
	anyOf := conds(t, TriggerIncidentCreated, "any",
		Condition{Field: "risk_score", Op: OpLte, Value: 10.0},
		Condition{Field: "channel", Op: OpEq, Value: "USB"},
	)
	if !anyOf.Eval(fields) {
		t.Error("any-of did not hold (eq is case-insensitive)")
	}
	// A field the event lacks never holds, not even neq.
	missing := conds(t, TriggerIncidentCreated, "all", Condition{Field: "policy_id", Op: OpNeq, Value: uuid.NewString()})
	if missing.Eval(fields) {
		t.Error("neq on a missing field held")
	}
	notExists := conds(t, TriggerIncidentCreated, "all", Condition{Field: "policy_id", Op: OpExists, Value: false})
	if !notExists.Eval(fields) {
		t.Error("exists=false on a missing field did not hold")
	}
	list := conds(t, TriggerCoverageGap, "all", Condition{Field: "gaps", Op: OpContains, Value: "extension"})
	if !list.Eval(map[string]any{"gaps": []any{"missed_checkins", "extension"}}) {
		t.Error("list contains did not hold")
	}
	if !(Conditions{}).Eval(nil) {
		t.Error("no conditions did not hold")
	}
}

// --- risk -------------------------------------------------------------------------

func TestScriptTiersMapOntoRiskLevels(t *testing.T) {
	for tier, want := range map[string]Risk{
		protocol.ScriptTierReadOnly: R2, protocol.ScriptTierChange: R3, protocol.ScriptTierHigh: R4, "galactic": R4,
	} {
		if got := ScriptTierRisk(tier); got != want {
			t.Errorf("ScriptTierRisk(%q) = %s, want %s", tier, got, want)
		}
	}
}

func TestTheRiskRulePerLevel(t *testing.T) {
	plan := "release the isolation from Devices; the SOC lead owns it"
	cases := []struct {
		name string
		in   GateInput
		want Gate
	}{
		{"R0 runs", GateInput{Risk: R0, Targets: 5}, GateRun},
		{"R1 runs", GateInput{Risk: R1, Targets: 1}, GateRun},
		{"R2 runs", GateInput{Risk: R2, Targets: 3}, GateRun},
		{"R3 asks with a gate", GateInput{Risk: R3, Targets: 2, HaveGate: true}, GateAskApproval},
		{"R3 refused without a gate", GateInput{Risk: R3, Targets: 2}, GateRefuse},
		{"R3 pre-authorised within bound", GateInput{Risk: R3, Targets: 2, Preauth: 5}, GatePreauthorised},
		{"R3 pre-authorisation exceeded asks", GateInput{Risk: R3, Targets: 6, Preauth: 5, HaveGate: true}, GateAskApproval},
		{"R3 pre-authorisation exceeded, no gate", GateInput{Risk: R3, Targets: 6, Preauth: 5}, GateRefuse},
		{"R3 approved", GateInput{Risk: R3, Targets: 2, Approved: true, ApprovedTargets: 2}, GateApproved},
		{"R4 needs a plan", GateInput{Risk: R4, Targets: 1, HaveGate: true}, GateRefuse},
		{"R4 asks even pre-authorised", GateInput{Risk: R4, Targets: 1, Preauth: 5, HaveGate: true, RecoveryPlan: plan}, GateAskApproval},
		{"R4 refused without a gate", GateInput{Risk: R4, Targets: 1, RecoveryPlan: plan}, GateRefuse},
		{"R4 approved", GateInput{Risk: R4, Targets: 1, Approved: true, ApprovedTargets: 1, RecoveryPlan: plan}, GateApproved},
		{"R4 approval for fewer targets", GateInput{Risk: R4, Targets: 3, Approved: true, ApprovedTargets: 1, RecoveryPlan: plan}, GateRefuse},
		{"unknown level", GateInput{Risk: "R9"}, GateRefuse},
	}
	for _, c := range cases {
		if got, why := Decide(c.in); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
}

func TestHardCapsShrinkWithRisk(t *testing.T) {
	prev := HardCap(R0) + 1
	for _, r := range []Risk{R0, R1, R2, R3, R4} {
		if HardCap(r) <= 0 || HardCap(r) > prev {
			t.Errorf("HardCap(%s) = %d after %d", r, HardCap(r), prev)
		}
		prev = HardCap(r)
	}
	if HardCap("R9") != 0 {
		t.Error("an unknown level has a cap")
	}
}

func TestStopRule(t *testing.T) {
	if stopReason(StopRule{MaxFailures: 2}, 10, 2, false) != "" {
		t.Error("stopped at the limit rather than past it")
	}
	if stopReason(StopRule{MaxFailures: 2}, 10, 3, false) == "" {
		t.Error("did not stop past the count")
	}
	if stopReason(StopRule{MaxFailureRatio: 0.5}, 2, 2, false) != "" {
		t.Error("the ratio applied before three attempts mid-action")
	}
	if stopReason(StopRule{MaxFailureRatio: 0.5}, 2, 2, true) == "" {
		t.Error("the ratio did not apply at the end of an action")
	}
	if stopReason(StopRule{MaxFailureRatio: 0.5}, 4, 3, false) == "" {
		t.Error("did not stop past the ratio")
	}
}

// --- the catalogue -------------------------------------------------------------------

func parse(t *testing.T, def map[string]any, lookup ScriptTierLookup) (Definition, error) {
	t.Helper()
	raw, _ := json.Marshal(def)
	return ParseDefinition(raw, lookup)
}

func TestOnlyTheCatalogueCanBeSaved(t *testing.T) {
	base := func(actions ...map[string]any) map[string]any {
		a := make([]any, len(actions))
		for i := range actions {
			a[i] = actions[i]
		}
		return map[string]any{"trigger": map[string]any{"type": TriggerIncidentCreated}, "actions": a}
	}
	refusals := map[string]map[string]any{
		"unknown action":   base(map[string]any{"type": "wipe_device", "params": map[string]any{}}),
		"unknown param":    base(map[string]any{"type": "tag", "params": map[string]any{"tag": "x", "shell": "rm -rf /"}}),
		"missing param":    base(map[string]any{"type": "assign", "params": map[string]any{}}),
		"wrong param type": base(map[string]any{"type": "assign", "params": map[string]any{"user_id": 7}}),
		"bad enum":         base(map[string]any{"type": "collect_diagnostics", "params": map[string]any{"device_source": "everyone"}}),
		"R4 without plan": base(map[string]any{"type": "isolate_device", "params": map[string]any{
			"device_source": "trigger", "duration_hours": 4, "reason": "contain a data exfiltration"}}),
		"over the hard cap": base(map[string]any{"type": "isolate_device", "max_targets": 11, "recovery_plan": "release it",
			"params": map[string]any{"device_source": "trigger", "duration_hours": 4, "reason": "contain a data exfiltration"}}),
		"risk smuggled in": base(map[string]any{"type": "tag", "risk": "R0", "params": map[string]any{"tag": "x"}, "extra": true}),
		"no actions":       base(),
		"unknown trigger":  {"trigger": map[string]any{"type": "full_moon"}, "actions": []any{map[string]any{"type": "tag"}}},
		"field the trigger lacks": {"trigger": map[string]any{"type": TriggerVulnerabilityKEV},
			"actions": []any{map[string]any{"type": "tag", "params": map[string]any{"tag": "kev"}}}},
		"cron on an event": {"trigger": map[string]any{"type": TriggerIncidentCreated, "cron": "* * * * *"},
			"actions": []any{map[string]any{"type": "tag", "params": map[string]any{"tag": "x"}}}},
		"bad cron": {"trigger": map[string]any{"type": TriggerSchedule, "cron": "every day", "timezone": "UTC"},
			"actions": []any{map[string]any{"type": "collect_diagnostics", "params": map[string]any{"device_source": "group",
				"group_ids": []any{uuid.NewString()}}}}},
	}
	for name, def := range refusals {
		if _, err := parse(t, def, nil); err == nil {
			t.Errorf("%s: saved", name)
		}
	}

	d, err := parse(t, base(
		map[string]any{"type": "tag", "params": map[string]any{"tag": "Needs-Review"}},
		map[string]any{"type": "isolate_device", "recovery_plan": "Release it from Devices.",
			"params": map[string]any{"device_source": "trigger", "duration_hours": 4.0, "reason": "contain a data exfiltration"}},
	), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Actions[0].Risk != R2 || d.Actions[0].Params["tag"] != "needs-review" || d.Actions[0].MaxTargets != 1 {
		t.Errorf("tag action normalised to %+v", d.Actions[0])
	}
	if d.Actions[1].Risk != R4 || d.Stop.MaxFailures != defaultMaxFailures {
		t.Errorf("isolate %+v, stop %+v", d.Actions[1], d.Stop)
	}
}

func TestARunScriptActionTakesItsScriptsTier(t *testing.T) {
	script := uuid.New()
	lookup := func(id uuid.UUID, version int) (int, string, error) {
		if id != script {
			t.Fatalf("looked up %s", id)
		}
		return 3, protocol.ScriptTierChange, nil
	}
	d, err := parse(t, map[string]any{
		"trigger": map[string]any{"type": TriggerSchedule, "cron": "0 3 * * *", "timezone": "Europe/Berlin"},
		"actions": []any{map[string]any{"type": "run_script", "params": map[string]any{
			"script_id": script.String(), "device_source": "group", "group_ids": []any{uuid.NewString()},
			"reason": "nightly disk clean-up on the build servers"}}},
	}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	a := d.Actions[0]
	if a.Risk != R3 || a.ScriptTier != protocol.ScriptTierChange || a.integer("version") != 3 {
		t.Errorf("run_script saved as %+v", a)
	}
	if _, err := parse(t, map[string]any{
		"trigger": map[string]any{"type": TriggerIncidentCreated},
		"actions": []any{map[string]any{"type": "run_script", "params": map[string]any{
			"script_id": script.String(), "device_source": "trigger", "reason": "collect the browser cache"}}},
	}, nil); err == nil {
		t.Error("a script action was saved without its tier")
	}
}
