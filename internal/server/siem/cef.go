// Package siem forwards events to a customer's security operations centre.
//
// Every bank running this product already has a SIEM, and a DLP tool that does
// not feed it is a second console nobody opens. The formats here are the ones
// those teams already parse -- ArcSight CEF carried over RFC 5424 syslog, plus
// a JSON webhook for the teams whose pipeline is an HTTP endpoint.
//
// # This is the first thing that sends data outward
//
// Everything else in the control plane receives. That makes this the one place
// where a tenant administrator supplies a URL that our servers then connect to,
// which is a server-side request forgery primitive unless it is guarded --
// see guard.go, and note that the policy differs between the multi-tenant
// service and the customer-hosted edition for a reason.
//
// # What is never forwarded
//
// Match evidence. It is gated on a per-user grant and audited on every read
// (docs/DATA_MODEL.md §2); shipping it to a syslog collector would route around
// both. A SIEM gets what the console's event list gets: what was found, how
// much of it, and what happened.
package siem

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// CEF header constants. Vendor and product are fixed strings a SIEM rule
// matches on, so they are not configurable: a customer who renames them breaks
// every correlation rule written against them.
const (
	CEFVersion = 0
	Vendor     = "Dataspace"
	Product    = "DLP"
)

// Severity maps a risk score onto CEF's 0-10 scale.
//
// A SIEM's alerting is usually keyed on severity rather than on a vendor
// extension, so this is the field that decides whether an analyst is paged.
// The band comes from risk.BandOf, the one definition the console and the
// notifications also use, because an event that reads "critical" in one
// place and "8" in the other is how trust in a feed is lost. (It had its own
// 40/70/85 cut-offs.) A score of 0 -- nothing matched -- stays 1.
func Severity(riskScore int) int {
	if riskScore <= 0 {
		return 1
	}
	switch risk.BandOf(riskScore) {
	case risk.Critical:
		return 10
	case risk.High:
		return 8
	case risk.Medium:
		return 5
	}
	return 3
}

// FormatCEF renders one event.
//
// The escaping rules are the fiddly part and getting them wrong corrupts the
// receiver's parse rather than failing visibly:
//
//   - In the seven header fields, `|` and `\` are escaped. A pipe in a file
//     name would otherwise shift every subsequent header by one.
//   - In extension values, `=` and `\` are escaped, and newlines become `\n`.
//     An unescaped `=` starts what the parser reads as the next key, so a path
//     containing one silently swallows the rest of the line.
//
// File paths come off an endpoint and can contain any of these. This is not a
// hypothetical.
func FormatCEF(host string, e store.Event) string {
	var b strings.Builder

	name := e.Operation
	if e.Channel != "" {
		name = e.Channel + " " + e.Operation
	}

	fmt.Fprintf(&b, "CEF:%d|%s|%s|%s|%s|%s|%d|",
		CEFVersion,
		escapeHeader(Vendor),
		escapeHeader(Product),
		escapeHeader(host),
		escapeHeader(signatureOf(e)),
		escapeHeader(name),
		Severity(e.RiskScore))

	ext := newExtension(&b)

	// Standard CEF keys where one exists. A SIEM's out-of-the-box dashboards
	// key on these names; inventing our own for a concept CEF already has is
	// how a feed ends up needing bespoke parsing at every customer.
	ext.time("rt", e.OccurredAt)
	ext.str("suser", e.ActorUser)
	ext.str("fname", e.ObjectPath)
	ext.str("act", e.Verdict)
	ext.str("outcome", outcomeOf(e))
	ext.str("dvchost", host)
	ext.str("externalId", e.EventID)
	// The destination host, for the kinds whose detail is one. `dhost` is CEF's
	// own key, so a SOC's existing egress rules -- the ones that already know
	// which domains are sanctioned -- match this feed with no bespoke parsing.
	//
	// Keyed off the kind rather than sniffing the string. A serial can look like
	// a hostname and a hostname can look like a serial; guessing would put a USB
	// serial into a field every correlation rule reads as a network peer. The
	// simulator needs the same answer, so the rule lives in one place.
	if policy.KindCarriesHost(e.DestinationKind) && e.DestinationDetail != "" {
		ext.str("dhost", e.DestinationDetail)
	}

	// Ours. Prefixed so they cannot collide with a CEF key added later.
	ext.str("dsLabel", e.Label)
	ext.str("dsChannel", e.Channel)
	ext.int("dsRiskScore", e.RiskScore)
	ext.str("dsDeviceId", e.DeviceID.String())
	if e.IncidentID != nil {
		ext.str("dsIncidentId", e.IncidentID.String())
	}
	// Where it went. Absent from this feed until now, which made it a feed that
	// reported an exfiltration without naming the exit -- the one field a SOC
	// triages on before any other.
	ext.str("dsDestination", e.DestinationKind)
	ext.str("dsDestinationDetail", e.DestinationDetail)
	// The sending mailbox the Outlook add-in claimed, and nothing verified.
	// Its own key, never `suser`: an add-in event that only names a claimed
	// mailbox has an empty actor_user, so `suser` is absent here and the
	// address is not read as who sent the message.
	ext.str("dsUnverifiedMailbox", e.UnverifiedMailbox)
	// The device model, for removable media. Sent even when the serial is empty:
	// the serial descriptor is optional on USB and for those devices this is the
	// only identity the event has.
	ext.str("dsUsbVendor", e.DestinationVID)
	ext.str("dsUsbProduct", e.DestinationPID)
	ext.str("dsDetectors", detectorsOf(e))
	// Exact matches, separately from the detector counts. "412 identifiers that
	// look like Aadhaar numbers" and "412 records belonging to this bank" are
	// different facts and a correlation rule wants to key on the second.
	if n := exactRecordsOf(e); n > 0 {
		ext.int("dsExactRecords", n)
	}
	// The common envelope (PRD 50). The correlation id is what lets a SOC
	// rule count one forty-file copy as one action; the rest says how the
	// event was produced and on what. The CEF header severity stays the
	// risk-score number; dsSeverity is the event's own word for it.
	ext.str("dsCorrelationId", e.CorrelationID)
	ext.str("dsSeverity", e.Severity)
	ext.str("dsSourceComponent", e.SourceComponent)
	ext.str("dsOs", e.OS)
	ext.str("dsOsVersion", e.OSVersion)
	ext.str("dsProvenance", e.Provenance)
	ext.str("dsAgentVersion", e.AgentVersion)
	// Print channel only: true when a print-path plugin ACKed the page stamp.
	// Omitted on every other channel so a SOC rule does not read "false" as
	// "this USB copy was not watermarked".
	if e.Channel == "print" {
		if e.PrintStamped {
			ext.str("dsPrintStamped", "true")
		} else {
			ext.str("dsPrintStamped", "false")
		}
		if e.PrintPages > 0 {
			ext.str("dsPrintPages", strconv.Itoa(e.PrintPages))
		}
		if e.PrintVirtual {
			ext.str("dsPrintVirtual", "true")
		}
	}

	return b.String()
}

// signatureOf is the CEF event class: the stable identifier a correlation rule
// is written against. Channel and verdict, not the free-text operation, so the
// set stays small and a rule written today still matches next year.
func signatureOf(e store.Event) string {
	channel := e.Channel
	if channel == "" {
		channel = "unknown"
	}
	verdict := e.Verdict
	if verdict == "" {
		verdict = "allow"
	}
	return "dlp:" + channel + ":" + verdict
}

func outcomeOf(e store.Event) string {
	if e.Enforced {
		return "blocked"
	}
	return "observed"
}

// detectorsOf renders the match summary as "aadhaar=412 pan=3".
//
// Counts only. The evidence column is never read on this path and there is no
// code here that could reach it.
func detectorsOf(e store.Event) string {
	counts := decodeCounts(e.Matches)
	if len(counts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, d := range sortedKeys(counts) {
		parts = append(parts, d+"="+strconv.Itoa(counts[d]))
	}
	return strings.Join(parts, " ")
}

// extension writes CEF key=value pairs with the right escaping.
type extension struct {
	b     *strings.Builder
	first bool
}

func newExtension(b *strings.Builder) *extension { return &extension{b: b, first: true} }

func (x *extension) write(key, value string) {
	if value == "" {
		return
	}
	if !x.first {
		x.b.WriteByte(' ')
	}
	x.first = false
	x.b.WriteString(key)
	x.b.WriteByte('=')
	x.b.WriteString(escapeValue(value))
}

func (x *extension) str(key, value string) { x.write(key, value) }
func (x *extension) int(key string, v int) { x.write(key, strconv.Itoa(v)) }
func (x *extension) time(key string, t time.Time) {
	if t.IsZero() {
		return
	}
	// Milliseconds since the epoch: CEF's own time format, and the one every
	// receiver parses without configuration.
	x.write(key, strconv.FormatInt(t.UnixMilli(), 10))
}

// escapeHeader escapes the pipe-delimited header fields.
func escapeHeader(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '|':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n', '\r':
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// escapeValue escapes an extension value.
func escapeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '=':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// exactRecordsOf totals the tenant's own records found in the content.
//
// Counts only; the dataset names and never the matched values. An absent or
// unparseable column is zero rather than an error: a SIEM message that failed
// to render because one field was malformed would lose the whole event.
func exactRecordsOf(e store.Event) int {
	if len(e.Datasets) == 0 {
		return 0
	}
	var hits []struct {
		Records int `json:"records"`
	}
	if err := json.Unmarshal(e.Datasets, &hits); err != nil {
		return 0
	}
	total := 0
	for _, h := range hits {
		if h.Records > 0 {
			total += h.Records
		}
	}
	return total
}
