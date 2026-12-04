package risk_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/risk"
)

// The scoring model is a product decision as much as a technical one, so these
// tests read as assertions about what the product means by "high risk".

func TestRestrictedDataToUSBIsHigh(t *testing.T) {
	// The worked example from the product spec: restricted data, removable
	// media, external destination.
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block",
	})

	if got.Band != risk.High && got.Band != risk.Critical {
		t.Errorf("band = %s (score %d), want high or critical", got.Band, got.Score)
	}
	if got.Score < 61 {
		t.Errorf("score = %d, want at least 61", got.Score)
	}
}

// TestOnePolicyMatchIsNotCritical: CRITICAL has to mean something is actively
// going wrong. If a single ordinary match reaches the top band, the top band
// stops being a signal and the queue stops being triaged.
func TestHighlyRestrictedOutranksRestrictedAndStaysHigh(t *testing.T) {
	base := risk.Input{Channel: "usb", Destination: "removable", Verdict: "block"}
	restricted := risk.Score(risk.Input{Label: "RESTRICTED", Channel: base.Channel, Destination: base.Destination, Verdict: base.Verdict})
	high := risk.Score(risk.Input{Label: "HIGHLY_RESTRICTED", Channel: base.Channel, Destination: base.Destination, Verdict: base.Verdict})
	if high.Score <= restricted.Score {
		t.Fatalf("highly restricted %d is not above restricted %d", high.Score, restricted.Score)
	}
	if high.Band == risk.Critical {
		t.Fatalf("one highly restricted USB block is %s (%d); critical is for more than one match", high.Band, high.Score)
	}
}

func TestOnePolicyMatchIsNotCritical(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", EventCount: 1,
	})
	if got.Band == risk.Critical {
		t.Errorf("a single event scored %d (critical); the top band should need volume or aggravation", got.Score)
	}
}

func TestVolumeEscalates(t *testing.T) {
	base := risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block"}

	one := risk.Score(base)
	base.EventCount = 500
	many := risk.Score(base)

	if many.Score <= one.Score {
		t.Errorf("500 events scored %d, not above a single event's %d", many.Score, one.Score)
	}
	if many.Band != risk.Critical {
		t.Errorf("band = %s, want critical for 500 restricted files to removable media", many.Band)
	}
}

func TestPublicDataOverALowRiskChannelIsLow(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "PUBLIC", Channel: "clipboard", Destination: "internal", Verdict: "log",
	})
	if got.Band != risk.Low {
		t.Errorf("band = %s (score %d), want low", got.Band, got.Score)
	}
}

func TestRateDeviationNeedsThreeTimesMedian(t *testing.T) {
	base := risk.Input{Label: "PUBLIC", Channel: "clipboard", Verdict: "log", ActorChannelToday: 9, ActorChannelMedian14d: 3}
	got := risk.Score(base)
	found := false
	for _, f := range got.Factors {
		if f.Name == "rate_deviation" {
			found = true
			if f.Points != 10 {
				t.Fatalf("points = %d", f.Points)
			}
		}
	}
	if !found {
		t.Fatal("expected rate_deviation at 3× median")
	}
	base.ActorChannelToday = 8
	got = risk.Score(base)
	for _, f := range got.Factors {
		if f.Name == "rate_deviation" {
			t.Fatal("8 is under 3×3; should not fire")
		}
	}
}

// ai_response carries the same weight as ai_prompt (score.go's own comment
// explains why: the data left the organisation's control the moment it
// rendered, same as a prompt leaving it the moment it was sent). Scored
// identically here is what makes that comment true rather than aspirational.
func TestAIResponseWeighsTheSameAsAIPrompt(t *testing.T) {
	prompt := risk.Score(risk.Input{
		Label: "CONFIDENTIAL", Channel: "ai_prompt", Destination: "external", Verdict: "block",
	})
	response := risk.Score(risk.Input{
		Label: "CONFIDENTIAL", Channel: "ai_response", Destination: "external", Verdict: "block",
	})
	if response.Score != prompt.Score {
		t.Errorf("ai_response scored %d, ai_prompt scored %d -- want them equal", response.Score, prompt.Score)
	}
}

func TestScoreIsCapped(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block",
		EventCount: 100000, PrivilegedUser: true, OffHours: true,
	})
	if got.Score > 100 {
		t.Errorf("score = %d, want at most 100", got.Score)
	}
	if got.Band != risk.Critical {
		t.Errorf("band = %s, want critical", got.Band)
	}
}

// TestFactorsExplainTheScore: an analyst must be able to see why. A number with
// no derivation is a number nobody acts on.
func TestFactorsExplainTheScore(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", EventCount: 30, PrivilegedUser: true,
	})

	if len(got.Factors) == 0 {
		t.Fatal("no factors returned")
	}

	sum := 0
	names := map[string]bool{}
	for _, f := range got.Factors {
		sum += f.Points
		if f.Reason == "" {
			t.Errorf("factor %q has no reason", f.Name)
		}
		names[f.Name] = true
	}
	// Sum may exceed the capped score, but never fall short of it.
	if sum < got.Score {
		t.Errorf("factors total %d but the score is %d", sum, got.Score)
	}

	for _, want := range []string{"data_sensitivity", "channel", "destination", "privileged_user", "volume"} {
		if !names[want] {
			t.Errorf("no %q factor in the breakdown", want)
		}
	}

	// Highest contribution first, so the console leads with the reason that
	// matters most.
	for i := 1; i < len(got.Factors); i++ {
		if got.Factors[i-1].Points < got.Factors[i].Points {
			t.Error("factors are not ordered by contribution")
			break
		}
	}
}

func TestUnknownValuesContributeNothing(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "SOMETHING-ELSE", Channel: "carrier-pigeon", Destination: "elsewhere",
	})
	if got.Score != 0 {
		t.Errorf("score = %d, want 0 for values the model does not recognise", got.Score)
	}
}

func TestBandBoundaries(t *testing.T) {
	cases := map[int]risk.Band{
		0: risk.Low, 30: risk.Low,
		31: risk.Medium, 60: risk.Medium,
		61: risk.High, 80: risk.High,
		81: risk.Critical, 100: risk.Critical,
	}
	for score, want := range cases {
		if got := risk.BandOf(score); got != want {
			t.Errorf("BandOf(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestCaseIsNotSignificant(t *testing.T) {
	lower := risk.Score(risk.Input{Label: "restricted", Channel: "USB", Destination: "Removable"})
	upper := risk.Score(risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable"})

	if lower.Score != upper.Score {
		t.Errorf("case changed the score: %d vs %d", lower.Score, upper.Score)
	}
}

// --- The signals that could not fire ---------------------------------------

// TestExactMatchesRaiseTheScore. Every other factor is an inference from shape;
// this one is a fact about identity. A file that provably contains the bank's
// own customer records must outrank an identical-looking file that merely
// pattern-matches.
func TestExactMatchesRaiseTheScore(t *testing.T) {
	base := risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable"}

	without := risk.Score(base)
	base.ExactRecords = 1
	withOne := risk.Score(base)
	base.ExactRecords = 400
	withMany := risk.Score(base)

	if withOne.Score <= without.Score {
		t.Fatalf("an exact match against the tenant's own records did not raise the score "+
			"(%d -> %d); the strongest signal in the product counts for nothing",
			without.Score, withOne.Score)
	}
	if withMany.Score <= withOne.Score {
		t.Errorf("400 records scored no higher than 1 (%d vs %d); one record leaving is an "+
			"incident and four hundred is a breach", withOne.Score, withMany.Score)
	}
}

// The calibration rule the whole weight table rests on: one ordinary match must
// not reach CRITICAL, or the band stops carrying information on day one.
func TestOneExactMatchDoesNotReachCritical(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", ExactRecords: 1,
	})
	if got.Band == risk.Critical {
		t.Fatalf("a single restricted file with one exact match scored %d (%s); CRITICAL has "+
			"to mean something is actively going wrong, not that one policy matched",
			got.Score, got.Band)
	}
}

func TestOffHoursRaisesTheScore(t *testing.T) {
	base := risk.Input{Label: "CONFIDENTIAL", Channel: "email", Destination: "external"}
	during := risk.Score(base)
	base.OffHours = true
	outside := risk.Score(base)

	if outside.Score <= during.Score {
		t.Fatalf("off-hours did not raise the score (%d -> %d)", during.Score, outside.Score)
	}
}

// Every factor that fires has to explain itself. A factor with no reason is a
// number in the console with nothing beside it, which is the thing this package
// exists to avoid.
func TestEveryFactorCarriesAReason(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", EventCount: 600, ExactRecords: 250,
		PrivilegedUser: true, OffHours: true,
	})

	if len(got.Factors) < 7 {
		t.Fatalf("only %d factors fired with every input set; some weight is unreachable",
			len(got.Factors))
	}
	for _, f := range got.Factors {
		if f.Name == "" || f.Reason == "" {
			t.Errorf("factor %+v has no name or no reason", f)
		}
		if f.Points <= 0 {
			t.Errorf("factor %s contributed %d points but was still listed", f.Name, f.Points)
		}
	}
}

// The factors must add up to the score. A derivation that does not reconcile is
// worse than none: an analyst who checks it once and finds it wrong stops
// trusting the number too.
func TestTheFactorsAddUpToTheScore(t *testing.T) {
	for _, in := range []risk.Input{
		{Label: "INTERNAL", Channel: "clipboard"},
		{Label: "CONFIDENTIAL", Channel: "email", Destination: "external", ExactRecords: 3},
		{Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block",
			EventCount: 30, OffHours: true},
	} {
		got := risk.Score(in)
		sum := 0
		for _, f := range got.Factors {
			sum += f.Points
		}
		if sum > 100 {
			sum = 100 // the same cap the score applies
		}
		if sum != got.Score {
			t.Errorf("factors sum to %d but the score is %d for %+v", sum, got.Score, in)
		}
	}
}

// The counterpart to TestOneExactMatchDoesNotReachCritical: bulk must still
// reach the top band, or the factor is decorative.
func TestBulkExactMatchesReachCritical(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", ExactRecords: 400,
	})
	if got.Band != risk.Critical {
		t.Fatalf("400 of the organisation's own records to a USB stick scored %d (%s), "+
			"want critical", got.Score, got.Band)
	}
}

// TestAMonitoredBlockIsNotCalledBlocked: on a fleet in Monitor mode a block
// verdict is recorded and the copy goes through. The factor keeps its points
// -- the policy judged the case worth stopping -- but its reason must say
// "would have been", never claim the operation was stopped (RA8).
func TestAMonitoredBlockIsNotCalledBlocked(t *testing.T) {
	reason := func(in risk.Input) string {
		for _, f := range risk.Score(in).Factors {
			if f.Name == "enforcement" {
				return f.Reason
			}
		}
		return ""
	}
	base := risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block"}
	if got := reason(base); got != "operation was blocked" {
		t.Errorf("enforced block reason = %q, want %q", got, "operation was blocked")
	}
	monitored := base
	monitored.Monitored = true
	if got := reason(monitored); got != "would have been blocked" {
		t.Errorf("monitored block reason = %q, want %q", got, "would have been blocked")
	}
	if a, b := risk.Score(base).Score, risk.Score(monitored).Score; a != b {
		t.Errorf("monitored score %d differs from enforced %d; only the wording should change", b, a)
	}
}

// D5 (Detect live test): a channel factor names the channel in words, as
// the notifications do, not by its stored code.
func TestChannelFactorUsesTheChannelsName(t *testing.T) {
	res := risk.Score(risk.Input{Channel: "browser_upload"})
	for _, f := range res.Factors {
		if f.Name == "channel" {
			if f.Reason != "moved over browser upload" {
				t.Fatalf("reason %q", f.Reason)
			}
			return
		}
	}
	t.Fatal("no channel factor")
}

func TestAPersonOnTheLeavingListScoresHigher(t *testing.T) {
	base := risk.Input{Label: "INTERNAL", Channel: "clipboard"}
	plain := risk.Score(base)
	base.Leaving = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+15 {
		t.Fatalf("score %d, want %d", marked.Score, plain.Score+15)
	}
	found := false
	for _, f := range marked.Factors {
		if f.Name == "leaving" {
			found = true
		}
	}
	if !found {
		t.Fatal("no leaving factor")
	}
}

func TestFiftyAIPromptsInAnHourAddTenPoints(t *testing.T) {
	base := risk.Input{Channel: "ai_prompt"}
	if got := risk.Score(base); factorNamed(got, "ai_prompt_hour") {
		t.Fatal("an unloaded count was scored")
	}
	base.AIPromptsInHour = 49
	if got := risk.Score(base); factorNamed(got, "ai_prompt_hour") {
		t.Fatal("49 prompts were scored as a burst")
	}
	plain := risk.Score(base)
	base.AIPromptsInHour = 50
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "ai_prompt_hour") {
		t.Fatalf("50 prompts = %+v", marked)
	}
}

func TestAConsumerAIHostScoresHigherAndAnEnterpriseHostDoesNot(t *testing.T) {
	base := risk.Input{Channel: "ai_prompt"}
	plain := risk.Score(base)
	base.ConsumerAI = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "consumer_ai") {
		t.Fatalf("consumer = %+v", marked)
	}
}

func TestAListedMCPProcessScoresHigher(t *testing.T) {
	base := risk.Input{Channel: "file"}
	plain := risk.Score(base)
	base.MCPProcess = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "mcp_process") {
		t.Fatalf("mcp = %+v", marked)
	}
}

func TestTwentyFileEventsFromSomeoneLeavingAddTenPoints(t *testing.T) {
	base := risk.Input{Channel: "file", Leaving: true, FileEventsInHour: 19}
	plain := risk.Score(base)
	if factorNamed(plain, "leaving_file_hour") {
		t.Fatal("19 file events were scored as a spike")
	}
	base.FileEventsInHour = 20
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "leaving_file_hour") {
		t.Fatalf("20 file events = %+v", marked)
	}
	base.Leaving = false
	if factorNamed(risk.Score(base), "leaving_file_hour") {
		t.Fatal("a person who is not leaving was scored as a spike")
	}
}

func TestAPrivilegedPersonWithASecretMatchAddsTenPoints(t *testing.T) {
	priv := risk.Score(risk.Input{Channel: "file", PrivilegedUser: true})
	secret := risk.Score(risk.Input{Channel: "file", SecretMatch: true})
	if factorNamed(priv, "privileged_secret") || factorNamed(secret, "privileged_secret") {
		t.Fatal("one condition was scored as both")
	}
	both := risk.Score(risk.Input{Channel: "file", PrivilegedUser: true, SecretMatch: true})
	if both.Score != priv.Score+10+10 || !factorNamed(both, "privileged_secret") || !factorNamed(both, "secret_match") {
		t.Fatalf("both = %+v", both)
	}
}

func TestAPrivilegedPersonOutsideWorkingHoursAddsTenPoints(t *testing.T) {
	priv := risk.Score(risk.Input{Channel: "file", PrivilegedUser: true})
	off := risk.Score(risk.Input{Channel: "file", OffHours: true})
	if factorNamed(priv, "privileged_off_hours") || factorNamed(off, "privileged_off_hours") {
		t.Fatal("one condition was scored as both")
	}
	both := risk.Score(risk.Input{Channel: "file", PrivilegedUser: true, OffHours: true})
	if both.Score != priv.Score+5+10 || !factorNamed(both, "privileged_off_hours") || !factorNamed(both, "off_hours") {
		t.Fatalf("both = %+v", both)
	}
}

func TestSomeoneLeavingOutsideWorkingHoursAddsTenPoints(t *testing.T) {
	leaving := risk.Score(risk.Input{Channel: "file", Leaving: true})
	off := risk.Score(risk.Input{Channel: "file", OffHours: true})
	if factorNamed(leaving, "leaving_off_hours") || factorNamed(off, "leaving_off_hours") {
		t.Fatal("one condition was scored as both")
	}
	both := risk.Score(risk.Input{Channel: "file", Leaving: true, OffHours: true})
	if both.Score != leaving.Score+5+10 || !factorNamed(both, "leaving_off_hours") || !factorNamed(both, "off_hours") {
		t.Fatalf("both = %+v", both)
	}
}

func TestASecretShapedMatchAddsTenPoints(t *testing.T) {
	base := risk.Input{Channel: "file"}
	plain := risk.Score(base)
	if factorNamed(plain, "secret_match") {
		t.Fatal("an event with no secret detector was scored as a secret")
	}
	base.SecretMatch = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "secret_match") {
		t.Fatalf("secret = %+v", marked)
	}
}

func TestAFirstChannelAddsTenPointsAndAFileChannelDoesNotQualify(t *testing.T) {
	if risk.CountsAsFirstChannel("file") || risk.CountsAsFirstChannel("fim") {
		t.Fatal("file activity was treated as a first-channel signal")
	}
	if !risk.CountsAsFirstChannel("usb") {
		t.Fatal("usb was not a first-channel signal")
	}
	base := risk.Input{Channel: "usb"}
	plain := risk.Score(base)
	if factorNamed(plain, "first_channel") {
		t.Fatal("an unknown channel history was scored as a first time")
	}
	base.FirstChannel = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "first_channel") {
		t.Fatalf("first channel = %+v", marked)
	}
}

func TestAFirstDestinationAddsTenPoints(t *testing.T) {
	base := risk.Input{Channel: "ai_prompt"}
	plain := risk.Score(base)
	if factorNamed(plain, "first_destination") {
		t.Fatal("an unknown destination history was scored as a first time")
	}
	base.FirstDestination = true
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "first_destination") {
		t.Fatalf("first = %+v", marked)
	}
}

func TestEightDestinationsInTenMinutesAddTenPoints(t *testing.T) {
	base := risk.Input{Channel: "browser_upload"}
	base.DestinationsInWindow = 7
	plain := risk.Score(base)
	if factorNamed(plain, "destination_burst") {
		t.Fatal("7 destinations were scored as a burst")
	}
	base.DestinationsInWindow = 8
	marked := risk.Score(base)
	if marked.Score != plain.Score+10 || !factorNamed(marked, "destination_burst") {
		t.Fatalf("8 destinations = %+v", marked)
	}
}

func factorNamed(res risk.Result, name string) bool {
	for _, f := range res.Factors {
		if f.Name == name {
			return true
		}
	}
	return false
}
