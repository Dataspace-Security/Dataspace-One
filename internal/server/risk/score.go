// Package risk scores events and incidents.
//
// The scoring is deliberately additive and readable rather than learned. An
// analyst has to be able to look at a score of 90 and say why, and an admin has
// to be able to argue with it. A model that cannot be explained produces
// alert queues that nobody trusts, which is the same as no alerts at all.
package risk

import (
	"sort"
	"strings"
)

// Band groups scores for triage and routing.
type Band string

const (
	Low      Band = "low"
	Medium   Band = "medium"
	High     Band = "high"
	Critical Band = "critical"
)

// BandOf maps a score to its band. Boundaries per the product spec.
func BandOf(score int) Band {
	switch {
	case score <= 30:
		return Low
	case score <= 60:
		return Medium
	case score <= 80:
		return High
	default:
		return Critical
	}
}

// Input is everything scoring considers. All of it is already on the event, so
// scoring performs no lookups and can be recomputed over stored events when the
// weights change.
type Input struct {
	Label       string
	Channel     string
	Destination string
	Verdict     string
	// EventCount is how many events the enclosing incident has accumulated.
	// One file leaving is an event; four hundred is an exfiltration.
	EventCount int
	// PrivilegedUser is set when the actor holds elevated rights.
	PrivilegedUser bool
	// EDRRisk is the worst risk a connected EDR (Defender for Endpoint,
	// CrowdStrike, SentinelOne) reports for the device: low, medium, high or
	// critical, "" when no EDR knows it. EDRVendor names the EDR for the
	// reason. A data movement from a machine its EDR thinks is compromised
	// is more likely to be an attacker's than the user's.
	EDRRisk   string
	EDRVendor string
	// Leaving is set when the actor's exact address is on the workspace's
	// imported leaving list. A missing list is false, which is unknown, not
	// "still employed".
	Leaving bool
	// MCPProcess is set when the event's process file name is on the
	// workspace's MCP list. The tool-call arguments are not read.
	MCPProcess bool
	// ConsumerAI is set when this AI prompt's host was labelled consumer.
	// An unlabelled host is false, which is unknown, not enterprise.
	ConsumerAI bool
	// AIPromptsInHour counts this person's AI prompts in the last hour,
	// including the one being scored. Zero means the count was not loaded.
	// It does not mean the person sent none.
	AIPromptsInHour int
	// DestinationsInWindow counts distinct destinations for this person in
	// 10 minutes, including this event. Zero means the count was not loaded.
	DestinationsInWindow int
	// FirstDestination is set when this person has no earlier browser or AI
	// event to this destination. False means they have one, or the lookup
	// failed. A failed lookup is not a first time.
	FirstDestination bool
	// FirstChannel is set when this person has no earlier event on this
	// channel. False means they have one, the channel is not one this
	// factor watches, or the lookup failed.
	FirstChannel bool
	// FileEventsInHour counts this person's file events in the last hour,
	// including the one being scored. Zero means the count was not loaded.
	// It does not mean the person touched no files.
	FileEventsInHour int
	// SecretMatch is set when a secret-shaped detector matched at least
	// once. The matched text is not on this input. False means none of
	// those detectors matched.
	SecretMatch bool
	// OffHours is set when the event occurred outside the tenant's working
	// hours. Weak on its own, useful in combination.
	OffHours bool

	// ExactRecords is how many of the tenant's own indexed records were found
	// in the content.
	//
	// This is the strongest signal the product has and the last one to be wired
	// in: every other factor here is an inference from shape -- this number is
	// the difference between "eleven digits that pass a checksum" and "eleven
	// digits belonging to a named customer of this bank". It was computed on the
	// endpoint from the first release of exact data matching and scored nothing,
	// because the result never travelled.
	ExactRecords int

	// Monitored is set when the device only recorded the verdict rather than
	// enforcing it (a fleet in Monitor mode). The points stand -- the policy
	// author judged the case worth stopping either way -- but the reason must
	// not claim the operation was blocked when it went through.
	Monitored bool

	// ActorChannelMedian14d is this person's median daily event count on this
	// channel over the last 14 days (excluding today). Zero means the median
	// was not loaded or history is too thin — not "they never used this
	// channel." ActorChannelToday is today's count including this event.
	// Together they power the rate_deviation factor without claiming a
	// trained UEBA baseline.
	ActorChannelMedian14d float64
	ActorChannelToday     int

	// RepeatIncidents is how many incidents this person had over the
	// tenant's repeat-offender window (PRD 4/5); RepeatThreshold and
	// RepeatWindowDays are the tenant's settings. Zero threshold means the
	// count was not loaded. The factor is an indicator (Rule 23): it raises
	// the band, and only a policy an administrator wrote acts on the band.
	RepeatIncidents  int
	RepeatThreshold  int
	RepeatWindowDays int
}

// Factor is one contribution to a score, kept so the console can show the
// arithmetic instead of a bare number.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Reason string `json:"reason"`
}

// Result is a score and its derivation.
type Result struct {
	Score   int      `json:"score"`
	Band    Band     `json:"band"`
	Factors []Factor `json:"factors"`
}

// Weights are calibrated so that one ordinary policy match -- restricted data,
// removable media, blocked -- lands at the top of HIGH rather than in CRITICAL.
//
// This matters more than the individual numbers. If a single match reaches the
// top band, then on day one of a deployment the queue is entirely critical, the
// band stops carrying information, and analysts start ignoring it. CRITICAL has
// to mean something is actively going wrong: volume, a privileged actor, or
// several aggravating factors at once.
var labelPoints = map[string]int{
	"HIGHLY_RESTRICTED": 42,
	"RESTRICTED":        35,
	"CONFIDENTIAL":      20,
	"INTERNAL":          8,
	"PUBLIC":            0,
}

// channelPoints reflects how hard the movement is to undo or observe after the
// fact, not how common it is. Removable media and personal cloud leave no trace
// the customer controls; a print job at least has a physical locus.
var channelPoints = map[string]int{
	"usb":            18,
	"cloud_sync":     18,
	"browser_upload": 18,
	"email":          16,
	"ai_prompt":      16,
	// ai_response carries the same weight as ai_prompt -- the data left the
	// organisation's control the moment it rendered in the user's browser,
	// same as a prompt leaving it the moment it was sent, even though
	// nothing here could have stopped either one after the fact.
	"ai_response": 16,
	// code_push weighs like an upload: source code published to a remote is
	// as hard to call back as a file sent to a website.
	"code_push": 16,
	// A file sent over Bluetooth or uploaded by a messaging app is out of
	// reach once sent, like an upload.
	"bluetooth": 16,
	"messaging": 16,
	// A file pulled into a remote desktop or pushed to an FTP/SFTP server
	// has left the machine just as surely.
	"rdp":           16,
	"file_transfer": 16,
	"print":         12,
	"archive":       10,
	"network_share": 8,
	"clipboard":     8,
	"screenshot":    6,
	// fim does not fit the "how hard to undo or observe" framing above --
	// nothing moved, so there is no destination to weigh it against. It is
	// weighted on its own terms instead: an unexpected change to a file this
	// deployment chose to tripwire is, by construction, a change to something
	// named as security-critical, which is a different and generally higher
	// severity claim than an ordinary copy to a channel most files pass
	// through harmlessly every day.
	"fim": 25,
}

var destinationPoints = map[string]int{
	"removable": 15,
	"external":  15,
	"personal":  15,
	"printer":   8,
	"share":     4,
	"internal":  0,
}

// channelNames is the console's own name for each channel (format.ts
// CHANNEL_NAMES), so a reason says "moved over browser upload", not the
// stored code "browser_upload". Notifications use the same names
// (notify.ChannelName).
var channelNames = map[string]string{
	"ai_prompt":      "AI prompt",
	"ai_response":    "AI response",
	"archive":        "archive",
	"browser_upload": "browser upload",
	"clipboard":      "clipboard",
	"cloud_sync":     "cloud sync",
	"code_push":      "code push",
	"bluetooth":      "Bluetooth",
	"messaging":      "messaging app",
	"rdp":            "Remote Desktop",
	"file_transfer":  "file transfer",
	"email":          "email",
	"file":           "file write",
	"fim":            "file integrity",
	"network_share":  "network share",
	"print":          "print",
	"removable":      "removable media",
	"screenshot":     "screenshot",
	"usb":            "USB",
}

// ChannelName is a channel code in words; an unknown code has its
// underscores turned to spaces rather than being printed raw.
func ChannelName(channel string) string {
	if n, ok := channelNames[channel]; ok {
		return n
	}
	return strings.ReplaceAll(channel, "_", " ")
}

// Score computes a score in [0, 100].
//
// Weights are tenant-tunable in a later milestone; the defaults here are the
// ones in the product spec, and they are chosen so that a single RESTRICTED
// file to a USB stick lands in HIGH rather than CRITICAL. CRITICAL should mean
// something is actively going wrong, not that one policy matched.
func Score(in Input) Result {
	var factors []Factor

	if p, ok := labelPoints[strings.ToUpper(in.Label)]; ok && p > 0 {
		factors = append(factors, Factor{"data_sensitivity", p,
			"data classified " + strings.ToUpper(in.Label)})
	}
	if p, ok := channelPoints[strings.ToLower(in.Channel)]; ok && p > 0 {
		factors = append(factors, Factor{"channel", p,
			"moved over " + ChannelName(strings.ToLower(in.Channel))})
	}
	if p, ok := destinationPoints[strings.ToLower(in.Destination)]; ok && p > 0 {
		factors = append(factors, Factor{"destination", p,
			"destination is " + strings.ToLower(in.Destination)})
	}
	if p, reason := exactMatchPoints(in.ExactRecords); p > 0 {
		factors = append(factors, Factor{"exact_match", p, reason})
	}
	if in.PrivilegedUser {
		factors = append(factors, Factor{"privileged_user", 10,
			"actor holds elevated rights"})
	}
	if in.Leaving {
		factors = append(factors, Factor{"leaving", 15,
			"actor is on the leaving list"})
	}
	if p, reason := volumePoints(in.EventCount); p > 0 {
		factors = append(factors, Factor{"volume", p, reason})
	}
	if in.MCPProcess {
		factors = append(factors, Factor{"mcp_process", 10,
			"actor process is a listed MCP server"})
	}
	if in.ConsumerAI {
		factors = append(factors, Factor{"consumer_ai", 10,
			"AI destination is the consumer tier"})
	}
	if p, reason := aiPromptPoints(in.AIPromptsInHour); p > 0 {
		factors = append(factors, Factor{"ai_prompt_hour", p, reason})
	}
	if p, reason := destinationBurstPoints(in.DestinationsInWindow); p > 0 {
		factors = append(factors, Factor{"destination_burst", p, reason})
	}
	if in.FirstDestination {
		factors = append(factors, Factor{"first_destination", 10,
			"first time this person used this destination"})
	}
	if in.FirstChannel {
		factors = append(factors, Factor{"first_channel", 10,
			"first time this person used this channel"})
	}
	if p, reason := rateDeviationPoints(in.ActorChannelToday, in.ActorChannelMedian14d); p > 0 {
		factors = append(factors, Factor{"rate_deviation", p, reason})
	}
	if p, reason := leavingFilePoints(in.Leaving, in.FileEventsInHour); p > 0 {
		factors = append(factors, Factor{"leaving_file_hour", p, reason})
	}
	if p, reason := repeatPoints(in.RepeatIncidents, in.RepeatThreshold, in.RepeatWindowDays); p > 0 {
		factors = append(factors, Factor{"repeat_offender", p, reason})
	}
	if in.SecretMatch {
		factors = append(factors, Factor{"secret_match", 10,
			"a secret-shaped detector matched"})
	}
	if p, reason := edrPoints(in.EDRRisk, in.EDRVendor); p > 0 {
		factors = append(factors, Factor{"edr_device_risk", p, reason})
	}
	if in.OffHours {
		factors = append(factors, Factor{"off_hours", 5, "outside working hours"})
	}
	if in.Leaving && in.OffHours {
		factors = append(factors, Factor{"leaving_off_hours", 10,
			"person on the leaving list, outside working hours"})
	}
	if in.PrivilegedUser && in.OffHours {
		factors = append(factors, Factor{"privileged_off_hours", 10,
			"privileged person, outside working hours"})
	}
	if in.PrivilegedUser && in.SecretMatch {
		factors = append(factors, Factor{"privileged_secret", 10,
			"privileged person, and a secret-shaped detector matched"})
	}
	// A blocked operation scores higher than an allowed one: the policy author
	// already judged this case worth stopping.
	if strings.EqualFold(in.Verdict, "block") || strings.EqualFold(in.Verdict, "quarantine") {
		reason := "operation was blocked"
		if in.Monitored {
			reason = "would have been blocked"
		}
		factors = append(factors, Factor{"enforcement", 5, reason})
	}

	total := 0
	for _, f := range factors {
		total += f.Points
	}
	if total > 100 {
		total = 100
	}

	// Stable order so the console does not reshuffle on refresh.
	sort.SliceStable(factors, func(i, j int) bool { return factors[i].Points > factors[j].Points })

	return Result{Score: total, Band: BandOf(total), Factors: factors}
}

// edrPoints weighs the device's EDR risk. Modest on purpose: an EDR's high
// rating on its own should lift an ordinary match a band at most, not
// make every event from that machine critical, and low risk adds nothing.
func edrPoints(risk, vendor string) (int, string) {
	if vendor == "" {
		vendor = "the EDR"
	}
	switch strings.ToLower(risk) {
	case "critical":
		return 15, vendor + " rates this device critical risk"
	case "high":
		return 10, vendor + " rates this device high risk"
	case "medium":
		return 5, vendor + " rates this device medium risk"
	}
	return 0, ""
}

func volumePoints(count int) (int, string) {
	switch {
	case count >= 500:
		return 20, "500 or more events in this incident"
	case count >= 100:
		return 15, "100 or more events in this incident"
	case count >= 25:
		return 10, "25 or more events in this incident"
	case count >= 5:
		return 5, "5 or more events in this incident"
	default:
		return 0, ""
	}
}

func aiPromptPoints(count int) (int, string) {
	if count < 50 {
		return 0, ""
	}
	return 10, "50 or more AI prompts from this person in the last hour"
}

// CountsAsFirstChannel is the set of channels where a first use is worth
// a point. Ordinary file activity and a file-integrity change are not in it.
func CountsAsFirstChannel(channel string) bool {
	switch strings.ToLower(channel) {
	case "usb", "removable", "cloud_sync", "browser_upload", "email",
		"ai_prompt", "ai_response", "code_push", "print", "clipboard",
		"network_share", "screenshot", "archive", "bluetooth", "messaging",
		"rdp", "file_transfer":
		return true
	default:
		return false
	}
}

func destinationBurstPoints(count int) (int, string) {
	if count < 8 {
		return 0, ""
	}
	return 10, "8 or more destinations in 10 minutes"
}

func leavingFilePoints(leaving bool, count int) (int, string) {
	if !leaving || count < 20 {
		return 0, ""
	}
	return 10, "20 or more file events from a person on the leaving list in the last hour"
}

// rateDeviationPoints fires when today's channel volume is at least 3× this
// person's 14-day median daily count on that channel, and the median is at
// least 1 (thin history fails open). Explainable, not a trained baseline.
func rateDeviationPoints(today int, median14d float64) (int, string) {
	if today <= 0 || median14d < 1 {
		return 0, ""
	}
	if float64(today) < median14d*3 {
		return 0, ""
	}
	return 10, "today's volume on this channel is at least 3× this person's 14-day median"
}

// exactMatchPoints scores confirmed hits against the tenant's own records.
//
// The first record is worth very little, and that is deliberate. An exact match
// has *already* been paid for once: the decision loop promotes the label to
// RESTRICTED when a dataset matches, so those 35 points are on the board before
// this function is called. Scoring the same fact again at full weight put a
// single customer record on a USB stick at 85 -- CRITICAL -- and on a bank
// endpoint, where every second spreadsheet is a customer extract, that is the
// whole queue. The weight table's opening comment warns about exactly this and
// the first draft of this function did it anyway.
//
// What this factor contributes that the label cannot is *how many*. One record
// leaving is an incident; four hundred is a breach, and no classification
// carries that difference.
func exactMatchPoints(records int) (int, string) {
	switch {
	case records >= 100:
		return 20, "100 or more of the organisation's own records"
	case records >= 10:
		return 12, "10 or more of the organisation's own records"
	case records >= 1:
		return 5, "content matches the organisation's own records"
	default:
		return 0, ""
	}
}
