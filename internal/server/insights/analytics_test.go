package insights

import (
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func kinds(fs []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range fs {
		out[f.Kind+"|"+f.SubjectID] = f
	}
	return out
}

// --- Behaviour ---------------------------------------------------------------

// steadyUser is 21 days of ordinary work: 10 events on email at 10:00 on
// weekdays, nothing at night.
func steadyUser(actor string, dev uuid.UUID) []store.ActivityRow {
	var rows []store.ActivityRow
	for d := 21; d >= 2; d-- {
		day := now.AddDate(0, 0, -d).Truncate(24 * time.Hour)
		if day.Weekday() == time.Saturday || day.Weekday() == time.Sunday {
			continue
		}
		rows = append(rows, store.ActivityRow{Actor: actor, DeviceID: dev, Hour: day.Add(10 * time.Hour),
			Channel: "email", Events: 10, Bytes: 100 << 10})
	}
	return rows
}

func TestBehaviourFlagsAVolumeSpikeAtAnUnusualHour(t *testing.T) {
	dev := uuid.New()
	rows := steadyUser("alice@corp", dev)
	// The last 24 hours: 400 USB events at 03:00.
	at := now.Truncate(24 * time.Hour).Add(3 * time.Hour)
	rows = append(rows, store.ActivityRow{Actor: "alice@corp", DeviceID: dev, Hour: at, Channel: "usb", Events: 400, Bytes: 2 << 30})
	inds := AnalyseBehaviour(BehaviourInput{Data: store.BehaviourData{Activity: rows},
		Devices: map[uuid.UUID]store.InsightDevice{dev: {ID: dev, Hostname: "lap-1", Department: "Finance"}}, Now: now})
	var vol, hours *Indicator
	for i := range inds {
		in := &inds[i]
		if in.SubjectKind != SubjectUser {
			continue
		}
		switch in.Kind {
		case KindVolume:
			vol = in
		case KindOffHours:
			hours = in
		}
	}
	if vol == nil || !strings.Contains(vol.Title, "usb") || vol.Severity != "high" {
		t.Fatalf("volume indicator = %+v (all %+v)", vol, inds)
	}
	if len(vol.Contributors) == 0 || vol.Contributors[0].Value != 400 {
		t.Fatalf("volume contributors = %+v", vol.Contributors)
	}
	if hours == nil || !strings.Contains(hours.Summary, "03:00") {
		t.Fatalf("unusual-hours indicator = %+v", hours)
	}
	// The day is part of the key, so tomorrow's spike is a new finding.
	if f := FromIndicator(*vol); f.Area != AreaBehaviour || !strings.HasSuffix(f.Key, "|2026-12-10") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestBehaviourLeavesOrdinaryDaysAndNewStartersAlone(t *testing.T) {
	dev := uuid.New()
	rows := steadyUser("bob@corp", dev)
	// An ordinary last 24 hours.
	rows = append(rows, store.ActivityRow{Actor: "bob@corp", DeviceID: dev,
		Hour: now.Truncate(24 * time.Hour).Add(10 * time.Hour), Channel: "email", Events: 11, Bytes: 110 << 10})
	// A new starter with a huge first day: no baseline yet, no indicator.
	newDev := uuid.New()
	rows = append(rows, store.ActivityRow{Actor: "new@corp", DeviceID: newDev,
		Hour: now.Add(-2 * time.Hour).Truncate(time.Hour), Channel: "usb", Events: 900})
	inds := AnalyseBehaviour(BehaviourInput{Data: store.BehaviourData{Activity: rows}, Now: now})
	if len(inds) != 0 {
		t.Fatalf("indicators on an ordinary day = %+v", inds)
	}
}

func TestBehaviourComparesWithPeersAndFindsNewDestinations(t *testing.T) {
	var rows []store.ActivityRow
	devs := map[uuid.UUID]store.InsightDevice{}
	var dests []store.FirstUse
	for i := 0; i < 6; i++ {
		dev := uuid.New()
		actor := "peer" + string(rune('a'+i)) + "@corp"
		devs[dev] = store.InsightDevice{ID: dev, Hostname: "pc", Department: "Sales"}
		rows = append(rows, steadyUser(actor, dev)...)
		today := 10
		if i == 0 {
			today = 300 // far above the five others today
		}
		rows = append(rows, store.ActivityRow{Actor: actor, DeviceID: dev,
			Hour: now.Truncate(24 * time.Hour).Add(10 * time.Hour), Channel: "email", Events: today})
		// Each has used one destination since the start; peer a used
		// eight new ones today.
		dests = append(dests, store.FirstUse{Actor: actor, DeviceID: dev, Value: "mail.corp", First: now.AddDate(0, 0, -21)})
		if i == 0 {
			for j := 0; j < 8; j++ {
				dests = append(dests, store.FirstUse{Actor: actor, DeviceID: dev,
					Value: "site" + string(rune('0'+j)) + ".example", First: now.Add(-time.Hour)})
			}
		}
	}
	inds := AnalyseBehaviour(BehaviourInput{Data: store.BehaviourData{Activity: rows, Destinations: dests}, Devices: devs, Now: now})
	var peer, dest bool
	for _, in := range inds {
		if in.SubjectKind == SubjectDevice {
			continue // peer a's own device is flagged too, which is right
		}
		if in.SubjectID != "peera@corp" {
			if in.Kind == KindPeerOutlier || in.Kind == KindNewDest {
				t.Errorf("indicator for an ordinary peer: %+v", in)
			}
			continue
		}
		switch in.Kind {
		case KindPeerOutlier:
			peer = strings.Contains(in.Title, "department Sales")
		case KindNewDest:
			dest = strings.Contains(in.Summary, "8 destinations")
		}
	}
	if !peer || !dest {
		t.Fatalf("peer %v dest %v; indicators %+v", peer, dest, inds)
	}
}

func TestBehaviourFindsASustainedLevelShift(t *testing.T) {
	dev := uuid.New()
	var rows []store.ActivityRow
	for d := 27; d >= 0; d-- {
		n := 20
		if d <= 8 {
			n = 200
		}
		rows = append(rows, store.ActivityRow{Actor: "carol@corp", DeviceID: dev,
			Hour: now.AddDate(0, 0, -d).Truncate(24 * time.Hour).Add(11 * time.Hour), Channel: "cloud", Events: n})
	}
	inds := AnalyseBehaviour(BehaviourInput{Data: store.BehaviourData{Activity: rows}, Now: now})
	found := false
	for _, in := range inds {
		if in.Kind == KindLevelShift && in.SubjectKind == SubjectUser {
			found = true
			if !strings.Contains(in.Summary, "from a median of 20 to 200") {
				t.Errorf("summary = %q", in.Summary)
			}
		}
	}
	if !found {
		t.Fatalf("no level shift in %+v", inds)
	}
}

// --- Platform ----------------------------------------------------------------

func bucket(key string, daysAgo, count, total int) store.DailyCount {
	return store.DailyCount{Key: key, Day: now.AddDate(0, 0, -daysAgo), Count: count, Total: total}
}

func TestPlatformAnomalies(t *testing.T) {
	var in PlatformInput
	in.Now = now
	for d := 1; d <= 14; d++ {
		in.Checkins = append(in.Checkins, bucket("Pune", d, 40+d%3, 0), bucket("Mumbai", d, 30, 0), bucket("Tiny", d, 2, 0))
		in.Refused = append(in.Refused, bucket("all", d, 3, 0))
		in.InstallFailures = append(in.InstallFailures, bucket("pkg-a", d, 1, 50), bucket("pkg-b", d, 0, 50))
	}
	in.Checkins = append(in.Checkins, bucket("Pune", 0, 5, 0), bucket("Mumbai", 0, 29, 0), bucket("Tiny", 0, 0, 0))
	in.Refused = append(in.Refused, bucket("all", 0, 250, 0))
	in.InstallFailures = append(in.InstallFailures, bucket("pkg-a", 0, 30, 50), bucket("pkg-b", 0, 1, 50))
	got := kinds(DetectPlatformAnomalies(in))
	if f, ok := got[KindCheckinDrop+"|Pune"]; !ok || f.Severity != "high" || !strings.Contains(f.Title, "Pune") {
		t.Fatalf("Pune drop = %+v", f)
	}
	if _, ok := got[KindCheckinDrop+"|Mumbai"]; ok {
		t.Error("an ordinary day at Mumbai was called a drop")
	}
	if _, ok := got[KindCheckinDrop+"|Tiny"]; ok {
		t.Error("a two-device site is too small to judge")
	}
	if _, ok := got[KindRefusedSpike+"|all"]; !ok {
		t.Error("no refused-events spike")
	}
	if f, ok := got[KindInstallFailure+"|pkg-a"]; !ok || !strings.Contains(f.Title, "30 of 50") {
		t.Errorf("pkg-a = %+v", f)
	}
	if _, ok := got[KindInstallFailure+"|pkg-b"]; ok {
		t.Error("one failure is not a spike")
	}
	if len(got) != 3 {
		t.Errorf("findings = %v", got)
	}
}

// --- Optimisation ------------------------------------------------------------

func TestRecommendations(t *testing.T) {
	seen := now.Add(-time.Hour)
	devID := uuid.New()
	st := patch.PatchState{
		Updates: []patch.UpdateRow{{PackageID: "p1", Deadline: "2026-11-01"}, {PackageID: "p2", Deadline: "2027-01-01"}},
	}
	for i := 0; i < 4; i++ {
		st.Devices = append(st.Devices, patch.DeviceState{EndpointID: "e" + string(rune('0'+i)), Hostname: "fin-" + string(rune('0'+i)),
			Groups: []string{"Finance"}, Missing: []string{"p1"}, RebootDeferrals: 5})
	}
	st.Devices = append(st.Devices, patch.DeviceState{EndpointID: "ok", Hostname: "ok-1", Groups: []string{"Ops"}, Missing: []string{"p2"}})
	in := OptimizeInput{Patch: st, HasPatchData: true, Now: now,
		LastInstall: map[string]time.Time{"e0": now.AddDate(0, 0, -10)},
		Relays:      []store.RelaySite{{Site: "Pune", Devices: 40}, {Site: "Delhi", Devices: 600, Relays: 1}, {Site: "Goa", Devices: 3}},
		Devices: []store.InsightDevice{{ID: devID, Hostname: "hot", CPUPercent: 40, LastSeen: &seen},
			{ID: uuid.New(), Hostname: "cool", CPUPercent: 2, LastSeen: &seen}},
	}
	got := kinds(Recommend(in))
	// e0 installed something ten days ago, so three of four are "never".
	if f, ok := got[KindSLANeverMet+"|Finance"]; !ok || f.Score != 3 {
		t.Fatalf("sla = %+v", f)
	}
	if _, ok := got[KindSLANeverMet+"|Ops"]; ok {
		t.Error("a patch not yet due is not an SLA miss")
	}
	if f, ok := got[KindRebootDeferrals+"|Finance"]; !ok || f.Draft == nil || f.Draft.RiskLevel != "R2" {
		t.Errorf("deferrals = %+v", f)
	}
	if f, ok := got[KindSiteNoRelay+"|Pune"]; !ok || f.Draft == nil || f.Draft.Action != ActionRelayAssign {
		t.Errorf("no relay = %+v", f)
	}
	if _, ok := got[KindSiteNoRelay+"|Goa"]; ok {
		t.Error("a three-device site does not need a relay")
	}
	if _, ok := got[KindRelayOverloaded+"|Delhi"]; !ok {
		t.Error("600 devices on one relay is overloaded")
	}
	if _, ok := got[KindAgentHighUsage+"|"+devID.String()]; !ok || len(got) != 5 {
		t.Errorf("recommendations = %v", got)
	}
}

// --- Data at rest ------------------------------------------------------------

func TestExposureScoreAndHygiene(t *testing.T) {
	old := now.AddDate(-2, 0, 0)
	dev := uuid.New()
	digest := strings.Repeat("ab", 32)
	fs := []store.ExposureFinding{
		{ID: uuid.New(), DeviceID: &dev, Path: `C:\Users\Public\export.csv`, Label: "HIGHLY_RESTRICTED", Owner: `CORP\gone`,
			Source: "endpoint", SHA256: digest, ModifiedAt: &old},
		{ID: uuid.New(), DeviceID: &dev, Path: "/home/a/OneDrive/copy.csv", Label: "RESTRICTED", Owner: "alice",
			Source: "endpoint", SHA256: digest},
		{ID: uuid.New(), Path: "drive://report.xlsx", Label: "CONFIDENTIAL", Exposure: "public", Source: "connector", Owner: "x@corp"},
		{ID: uuid.New(), DeviceID: &dev, Path: "/srv/www/data.csv", Label: "RESTRICTED", InternetFacing: true, Owner: "root", Source: "endpoint"},
		{ID: uuid.New(), DeviceID: &dev, Path: "/home/b/x.csv", Label: "RESTRICTED", Owner: "bob", Source: "endpoint"},
	}
	rows, sum := AnalyseExposure(fs, store.Directory{Addresses: []string{"alice@corp.example"}, Leavers: []string{"bob@corp.example"}}, now)
	by := map[string]ExposureRow{}
	for _, r := range rows {
		by[r.Path] = r
	}
	pub := by[`C:\Users\Public\export.csv`]
	// 1.0 x 0.8 x 0.3 = 24.
	if pub.Score != 24 || !pub.Stale || pub.Duplicates != 1 || pub.OwnerStatus != "orphaned" {
		t.Fatalf("public export = %+v", pub)
	}
	// 0.8 x 0.4 x 0.7 = 22.4.
	if r := by["/home/a/OneDrive/copy.csv"]; r.Score != 22 || r.OwnerStatus != "in_directory" || r.Duplicates != 1 {
		t.Fatalf("synced copy = %+v", r)
	}
	// 0.5 x 0.7 x 1.0 = 35.
	if r := by["drive://report.xlsx"]; r.Score != 35 || r.OwnerStatus != "not_checked" {
		t.Fatalf("connector = %+v", r)
	}
	if r := by["/srv/www/data.csv"]; r.Score != 24 || r.OwnerStatus != "system" {
		t.Fatalf("internet-facing = %+v", r)
	}
	if r := by["/home/b/x.csv"]; r.OwnerStatus != "leaver" {
		t.Fatalf("leaver = %+v", r)
	}
	if rows[0].Path != "drive://report.xlsx" {
		t.Errorf("highest first: %s", rows[0].Path)
	}
	if sum.Findings != 5 || sum.Stale != 1 || sum.Duplicated != 2 || sum.Orphaned != 2 || !sum.DirectoryUsed {
		t.Errorf("summary = %+v", sum)
	}
	// Without a directory an owner is not checked, never orphaned.
	rows, sum = AnalyseExposure(fs[:1], store.Directory{}, now)
	if rows[0].OwnerStatus != "not_checked" || sum.Orphaned != 0 {
		t.Errorf("no directory: %+v %+v", rows[0], sum)
	}
}

// --- Patch prioritisation and remediation ------------------------------------

func TestPrioritiseAddsExposureAndPlansTheWeek(t *testing.T) {
	web, lap := uuid.New(), uuid.New()
	rise := 0.12
	st := patch.PatchState{
		Updates: []patch.UpdateRow{
			{PackageID: "kev-pkg", Title: "Web server fix", Vendor: "Acme", KEV: []patch.KEVEntry{{CVE: "CVE-2026-0001"}},
				KEVDue: "2026-12-15", CVEs: []string{"CVE-2026-0001"}, Missing: 2, Priority: 60},
			{PackageID: "plain", Title: "Viewer update", Vendor: "Flaky", CVEs: []string{"CVE-2026-0002"}, Missing: 1, Priority: 70},
			{PackageID: "none", Title: "Installed everywhere", Missing: 0, Priority: 90},
		},
		Devices: []patch.DeviceState{
			{EndpointID: web.String(), Hostname: "web-1", Missing: []string{"kev-pkg"}},
			{EndpointID: lap.String(), Hostname: "lap-1", Missing: []string{"kev-pkg", "plain"}},
		},
	}
	devs := []store.InsightDevice{
		{ID: web, Hostname: "web-1", CloudAddresses: []string{"10.0.0.4", "203.0.113.7"}},
		{ID: lap, Hostname: "lap-1", Sensitive: 3},
	}
	rows := Prioritise(PriorityInput{Patch: st, Devices: devs, Now: now,
		EPSS:     map[string]float64{"CVE-2026-0001": rise},
		Outcomes: map[string]store.InstallOutcome{"flaky": {Installs: 10, Failures: 5}}})
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	kev := rows[0]
	// 60 + internet-facing 5 (1 of 2) + sensitive 4 (1 of 2) + trend 7 = 76.
	if kev.PackageID != "kev-pkg" || kev.Score != 76 || kev.Exposure.InternetFacing != 1 || kev.InternetFacingHosts[0] != "web-1" {
		t.Fatalf("kev row = %+v", kev)
	}
	if kev.Contributors[0].Name != "known exploited (CISA KEV)" && kev.Contributors[0].Value < 7 {
		t.Errorf("contributors = %+v", kev.Contributors)
	}
	flaky := rows[1]
	// 70 + sensitive 8 (its one device holds restricted data) - deployment
	// risk 2.5 (half of ten installs failed) = 75.5, rounded to 76.
	if flaky.Score != 76 || flaky.Context.DeployRisk != 2.5 || flaky.Context.FailureRate != 0.5 {
		t.Fatalf("flaky = %+v", flaky.Context)
	}
	plan := Plan(rows, now)
	if plan.Week != "2026-W50" || len(plan.Items) != 2 || plan.Items[0].Row.PackageID != "kev-pkg" {
		t.Fatalf("plan = %+v", plan)
	}
	if !strings.HasPrefix(plan.Items[0].Approach, "Emergency") || !strings.HasPrefix(plan.Items[1].Approach, "Start with the pilot ring") {
		t.Fatalf("approaches = %q / %q", plan.Items[0].Approach, plan.Items[1].Approach)
	}

	byID := map[uuid.UUID]store.InsightDevice{web: devs[0], lap: devs[1]}
	grant := store.ActiveGrant{ID: uuid.New(), DeviceID: lap, PolicyName: "USB block", Channel: "usb", ExpiresAt: now.Add(24 * time.Hour)}
	props := ProposeRemediations(RemediationInput{Priorities: rows, Devices: byID,
		USB: map[uuid.UUID]int{lap: 4, web: 1}, Grants: []store.ActiveGrant{grant, {ID: uuid.New(), DeviceID: web, Channel: "usb"}}})
	if len(props) != 2 {
		t.Fatalf("proposals = %+v", props)
	}
	if props[0].Action != ActionEmergencyRing || props[0].RiskLevel != "R3" || props[0].DedupeKey != "kev_internet_facing|kev-pkg" {
		t.Errorf("kev proposal = %+v", props[0])
	}
	if props[1].Action != ActionRevokeException || props[1].TargetID != grant.ID.String() || props[1].RecoveryPlan == "" {
		t.Errorf("usb proposal = %+v", props[1])
	}
	if !NeedsApproval("R3") || !NeedsApproval("R4") || NeedsApproval("R2") || ActionRisk("unknown") != "R4" {
		t.Error("approval levels")
	}
}

func TestPublicAddress(t *testing.T) {
	for addr, want := range map[string]bool{"203.0.113.7": true, "8.8.8.8": true, "10.1.2.3": false,
		"192.168.0.1": false, "127.0.0.1": false, "fe80::1": false, "not-an-ip": false, "": false, "2001:4860::8888": true} {
		if got := PublicAddress(addr); got != want {
			t.Errorf("PublicAddress(%q) = %v", addr, got)
		}
	}
}

func TestDraftProposalIsNeverLessGuardedThanItsAction(t *testing.T) {
	f := store.InsightFinding{ID: uuid.New(), Title: "x", SubjectLabel: "Pune"}
	p := DraftProposal(f, Draft{Action: ActionRelayAssign, RiskLevel: "R1", Title: "relay"})
	if p.RiskLevel != "R3" || p.Rule != RuleOptimization {
		t.Fatalf("draft = %+v", p)
	}
	p = DraftProposal(f, Draft{Action: ActionMaintenanceWin, RiskLevel: "R4", Title: "window"})
	if p.RiskLevel != "R4" {
		t.Fatalf("a draft may ask for more care: %+v", p)
	}
}

// --- Executive ---------------------------------------------------------------

func TestExecutiveTrendsAndForecast(t *testing.T) {
	pct := func(v float64) *float64 { return &v }
	var pc []store.PatchComplianceDay
	for i := 0; i < 20; i++ {
		pc = append(pc, store.PatchComplianceDay{Day: now.AddDate(0, 0, i-20), Percent: pct(70 + float64(i))})
	}
	var weeks []store.DailyCount
	for i := 0; i < 6; i++ {
		weeks = append(weeks, store.DailyCount{Day: now.AddDate(0, 0, 7*(i-6)), Count: 2 * i})
	}
	st := &patch.PatchState{Devices: []patch.DeviceState{
		{Groups: []string{"A"}, State: patch.DeviceCompliant}, {Groups: []string{"A"}, State: patch.DeviceMissing},
		{Groups: []string{"B"}, State: patch.DeviceCompliant},
	}}
	ex := BuildExecutive(ExecInput{From: now.AddDate(0, 0, -90), To: now, Patch: pc, SLAWeeks: weeks, PatchState: st,
		Controls: []store.ComplianceSnapshot{{TakenOn: now.AddDate(0, 0, -1), Total: 10, Satisfied: 7}, {TakenOn: now.AddDate(0, 0, -2), Total: 10, Satisfied: 6}}})
	// 89 today rising 1 a day: 95 in 6 days.
	if ex.DaysToTarget == nil || *ex.DaysToTarget != 6 || ex.PatchComplianceTrend.Direction != "rising" || !ex.PatchComplianceTrend.Reliable {
		t.Fatalf("patch trend = %+v days %v", ex.PatchComplianceTrend, ex.DaysToTarget)
	}
	if len(ex.SLAForecast) != 4 || ex.SLAForecast[0].Expected != 12 || ex.SLATrend.Direction != "rising" {
		t.Fatalf("sla forecast = %+v %+v", ex.SLAForecast, ex.SLATrend)
	}
	if len(ex.Controls) != 2 || ex.Controls[0].Percent != 60 {
		t.Fatalf("controls sorted oldest first = %+v", ex.Controls)
	}
	if len(ex.Groups) != 2 || ex.Groups[0].Group != "A" || ex.Groups[0].Percent != 50 {
		t.Fatalf("groups, worst first = %+v", ex.Groups)
	}
	if !strings.Contains(ForecastNote(Trend{Line: Line{R2: 0.1}}), "direction, not a number") {
		t.Error("an unreliable line must say so")
	}
}
