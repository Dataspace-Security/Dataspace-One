package notify

import (
	"fmt"
	"strings"
)

// Shared phrasing, so the four places that describe an incident (the
// assign handler, ingest, the escalation sweep, the weekly summary) say it
// the same way -- and so the rule about what a notification may name is
// in one place. Nothing here takes a file name, a match or evidence.

// RiskBand is the console's own four-band vocabulary for a score.
func RiskBand(score int) string {
	switch {
	case score >= 80:
		return "Critical"
	case score >= 60:
		return "High"
	case score >= 40:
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
		fmt.Fprintf(&b, " on the %s channel", channel)
	}
	if hostname = strings.TrimSpace(hostname); hostname != "" {
		fmt.Fprintf(&b, " from %s", hostname)
	}
	return b.String()
}
