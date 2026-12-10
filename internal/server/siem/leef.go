package siem

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// IBM QRadar: LEEF over syslog.
//
// QRadar's own event format is LEEF (Log Event Extended Format). A CEF feed
// lands in QRadar too, but only through the generic "Universal CEF" DSM and
// a custom property per field; LEEF with the standard attribute names
// (usrName, devTime, sev, cat) is mapped by QRadar's DSM without any custom
// parsing, which is what a QRadar team expects from a product that claims to
// support it.
//
// Transport is TCP syslog, optionally TLS (QRadar's "TLS Syslog" protocol
// listens on 6514). Framing is a newline per event: QRadar's TCP syslog
// listener splits on newlines and does not take octet counting, and the
// formatter below never lets a newline into a value.
//
// The QRadar API (offenses, reference sets) is not used: this sink only
// delivers events. Correlating them into offenses is QRadar's job, done by
// the rules a SOC writes against the attributes below.

// KindQRadar is a QRadar LEEF syslog destination.
const KindQRadar = "qradar"

// LEEFVersion is the format version written. 2.0 is the one that lets the
// header name its delimiter.
const LEEFVersion = "2.0"

// QRadarConfig is a QRadar destination's non-secret settings.
type QRadarConfig struct {
	// TLS selects QRadar's TLS syslog listener instead of plain TCP.
	TLS bool `json:"tls"`
}

// ParseQRadarConfig reads a QRadar destination's settings; empty is plain TCP.
func ParseQRadarConfig(raw json.RawMessage) (QRadarConfig, error) {
	var c QRadarConfig
	if len(raw) == 0 || string(raw) == "null" {
		return c, nil
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, errors.New("siem: QRadar settings are not valid JSON")
	}
	return c, nil
}

func newQRadarSink(d Destination) (Sink, error) {
	if !isHostPort(d.URL) {
		return nil, fmt.Errorf("siem: a QRadar destination is host:port, not %q", d.URL)
	}
	cfg, err := ParseQRadarConfig(d.Config)
	if err != nil {
		return nil, err
	}
	return &syslogSink{dest: d, useTLS: cfg.TLS, frame: func(host string, e store.Event) string {
		return formatSyslog(host, FormatLEEF(host, e), e.OccurredAt, Severity(e.RiskScore)) + "\n"
	}}, nil
}

// FormatLEEF renders one event as LEEF 2.0, tab-delimited.
//
// The header is LEEF:2.0|Vendor|Product|Version|EventID|x09| -- the last
// field names the attribute delimiter (a tab, as hex), which 2.0 allows and
// which saves QRadar guessing. The event id is the same channel:verdict
// signature the CEF feed uses, so a rule written against one feed reads the
// other.
//
// Escaping: a tab or newline in a value would end the attribute or the
// event, so both become a space; `|` and `\` in header fields are escaped as
// in CEF. File paths come off an endpoint and can contain anything.
func FormatLEEF(host string, e store.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "LEEF:%s|%s|%s|%s|%s|x09|",
		LEEFVersion,
		escapeHeader(Vendor),
		escapeHeader(Product),
		escapeHeader(host),
		escapeHeader(signatureOf(e)))

	first := true
	attr := func(k, v string) {
		if v == "" {
			return
		}
		if !first {
			b.WriteByte('\t')
		}
		first = false
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(leefValue(v))
	}

	// Standard LEEF attributes, the names QRadar's DSM maps.
	if !e.OccurredAt.IsZero() {
		attr("devTime", strconv.FormatInt(e.OccurredAt.UnixMilli(), 10))
		attr("devTimeFormat", "epoch")
	}
	attr("cat", e.Channel)
	attr("sev", strconv.Itoa(Severity(e.RiskScore)))
	attr("usrName", e.ActorUser)
	attr("identHostName", host)
	attr("resource", e.ObjectPath)
	attr("action", e.Verdict)
	attr("outcome", outcomeOf(e))
	attr("externalId", e.EventID)
	if policy.KindCarriesHost(e.DestinationKind) && e.DestinationDetail != "" {
		attr("dstHost", e.DestinationDetail)
	}

	// Ours, prefixed as in CEF.
	attr("dsLabel", e.Label)
	attr("dsOperation", e.Operation)
	attr("dsRiskScore", strconv.Itoa(e.RiskScore))
	attr("dsDeviceId", e.DeviceID.String())
	if e.IncidentID != nil {
		attr("dsIncidentId", e.IncidentID.String())
	}
	attr("dsDestination", e.DestinationKind)
	attr("dsDestinationDetail", e.DestinationDetail)
	attr("dsDetectors", detectorsOf(e))
	if n := exactRecordsOf(e); n > 0 {
		attr("dsExactRecords", strconv.Itoa(n))
	}
	attr("dsCorrelationId", e.CorrelationID)
	attr("dsSeverity", e.Severity)
	attr("dsOs", e.OS)
	return b.String()
}

// isHostPort reports whether s is host:port and nothing else -- not a URL,
// which SplitHostPort would accept as host "https" and port "//...".
func isHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" || strings.ContainsAny(s, "/@?#") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n < 65536
}

func leefValue(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\n', '\r':
			return ' '
		}
		return r
	}, s)
}

// --- Wazuh ----------------------------------------------------------------

// KindWazuh is a Wazuh manager's remote syslog listener.
//
// Wazuh decodes a syslog line by its program name and then, with the JSON
// decoder, every field of a JSON body -- so the friendliest thing to send is
// one BSD-style syslog line per event whose program is "dssone" and whose
// message is the event as flat JSON. deploy/wazuh ships the decoder and rules
// that read it. Plain TCP, newline-framed: the manager's syslog listener has
// no TLS, so this is for a manager on the customer's own network (the
// customer-hosted edition), or behind a TLS-terminating relay.
const KindWazuh = "wazuh"

// wazuhEvent is the decoder-friendly body: flat keys, the ones the shipped
// rules match on, nothing nested deeper than the detector counts.
type wazuhEvent struct {
	Vendor        string         `json:"vendor"`
	Product       string         `json:"product"`
	EventID       string         `json:"event_id"`
	Time          string         `json:"time"`
	Host          string         `json:"dvchost"`
	DeviceID      string         `json:"device_id"`
	User          string         `json:"user,omitempty"`
	Channel       string         `json:"channel"`
	Operation     string         `json:"operation,omitempty"`
	Verdict       string         `json:"verdict"`
	Outcome       string         `json:"outcome"`
	Label         string         `json:"label,omitempty"`
	Risk          int            `json:"risk_score"`
	Severity      string         `json:"severity,omitempty"`
	Path          string         `json:"path,omitempty"`
	Destination   string         `json:"destination,omitempty"`
	DestDetail    string         `json:"destination_detail,omitempty"`
	IncidentID    string         `json:"incident_id,omitempty"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Detectors     map[string]int `json:"detectors,omitempty"`
}

func newWazuhSink(d Destination) (Sink, error) {
	if !isHostPort(d.URL) {
		return nil, fmt.Errorf("siem: a Wazuh destination is the manager's host:port, not %q", d.URL)
	}
	return &syslogSink{dest: d, frame: FormatWazuh}, nil
}

// FormatWazuh renders one event as a newline-terminated BSD syslog line with
// a JSON body. json.Marshal escapes control characters inside strings, so a
// newline in a path cannot end the line early.
func FormatWazuh(host string, e store.Event) string {
	w := wazuhEvent{
		Vendor: Vendor, Product: Product, EventID: e.EventID,
		Host: host, DeviceID: e.DeviceID.String(), User: e.ActorUser,
		Channel: e.Channel, Operation: e.Operation, Verdict: e.Verdict, Outcome: outcomeOf(e),
		Label: e.Label, Risk: e.RiskScore, Severity: e.Severity, Path: e.ObjectPath,
		Destination: e.DestinationKind, DestDetail: e.DestinationDetail,
		CorrelationID: e.CorrelationID, Detectors: decodeCounts(e.Matches),
	}
	if w.Verdict == "" {
		w.Verdict = "allow"
	}
	at := e.OccurredAt
	if at.IsZero() {
		at = time.Now()
	}
	w.Time = at.UTC().Format(time.RFC3339Nano)
	if e.IncidentID != nil {
		w.IncidentID = e.IncidentID.String()
	}
	body, _ := json.Marshal(w)

	// <PRI>Mmm dd hh:mm:ss host dssone: {json} -- the RFC 3164 shape the
	// Wazuh pre-decoder reads program_name from.
	const facility = 13
	sev := 6
	switch s := Severity(e.RiskScore); {
	case s >= 9:
		sev = 2
	case s >= 7:
		sev = 3
	case s >= 4:
		sev = 4
	}
	return fmt.Sprintf("<%d>%s %s dssone: %s\n", facility*8+sev,
		at.UTC().Format(time.Stamp), nilIfEmpty(host), body)
}
