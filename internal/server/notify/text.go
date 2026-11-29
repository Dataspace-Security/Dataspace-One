package notify

import (
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/risk"
)

// Shared phrasing, so the four places that describe an incident (the
// assign handler, ingest, the escalation sweep, the weekly summary) say it
// the same way -- and so the rule about what a notification may name is
// in one place. Nothing here takes a file name, a match or evidence.

// RiskBand is the console's own four-band vocabulary for a score. The
// boundaries are risk.BandOf's -- the one definition -- so an incident reads
// the same band in an email as on the console and in the SIEM feed. (It used
// its own 40/60/80 cut-offs: a score of 80 read High on the console and
// Critical in the email.)
func RiskBand(score int) string {
	switch risk.BandOf(score) {
	case risk.Critical:
		return "Critical"
	case risk.High:
		return "High"
	case risk.Medium:
		return "Medium"
	}
	return "Low"
}

// DescribeSubject is "who, on which channel, from which device" -- the
// three facts a notification may carry about an event. Any of the three
// may be empty.
func DescribeSubject(actor, channel, hostname string) string {
	who := strings.TrimSpace(actor)
	if who == "" {
		who = "An unnamed user"
	}
	var b strings.Builder
	b.WriteString(who)
	if channel = strings.TrimSpace(channel); channel != "" {
		fmt.Fprintf(&b, " on the %s channel", ChannelName(channel))
	}
	if hostname = strings.TrimSpace(hostname); hostname != "" {
		fmt.Fprintf(&b, " from %s", hostname)
	}
	return b.String()
}

// ChannelName is a channel code in words ("browser upload", not the stored
// code "browser_upload"). The names live in package risk, whose factor
// reasons use them too, so a notification and a risk factor say the same.
func ChannelName(channel string) string { return risk.ChannelName(channel) }
