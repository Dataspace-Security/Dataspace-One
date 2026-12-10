package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Kinds of destination.
const (
	KindSyslogTCP = "syslog_tcp"
	KindSyslogTLS = "syslog_tls"
	KindWebhook   = "webhook"
)

// dialTimeout and writeTimeout bound one delivery attempt.
//
// Short on purpose. A SIEM that has stopped answering must not hold a forwarder
// goroutine for minutes: the queue behind it is every other tenant's events,
// and a slow destination becoming a fleet-wide backlog is the failure mode
// these numbers exist to prevent.
const (
	dialTimeout  = 5 * time.Second
	writeTimeout = 10 * time.Second
)

// Destination is where a tenant's events go.
type Destination struct {
	Name string
	Kind string
	// URL is the endpoint. host:port for syslog, an https URL for a webhook.
	URL string
	// Secret signs webhook deliveries. Empty for syslog.
	Secret []byte
	// MinRisk drops events below a score. A SOC that receives every allowed
	// file read stops reading the feed, so the default is not zero.
	MinRisk int
	// Reach is the address policy; see guard.go.
	Reach Reach
	// Config is the kind's non-secret settings (Sentinel's directory,
	// application, rule and streams). Empty for the others.
	Config json.RawMessage
}

// Sink delivers a batch of events.
type Sink interface {
	Send(ctx context.Context, host string, events []store.Event) error
	Close() error
}

// IncidentSink is a sink that also takes incidents: each incident's state
// whenever it changes, on its own cursor. Sentinel is the one today -- an
// analyst there works incidents, and building them back up from events in
// KQL is work the product has already done.
type IncidentSink interface {
	SendIncidents(ctx context.Context, host string, incidents []store.ForwardedIncident) error
}

// NewSink builds the sink for a destination.
func NewSink(d Destination) (Sink, error) {
	switch d.Kind {
	case KindSyslogTCP, KindSyslogTLS:
		return &syslogSink{dest: d}, nil
	case KindWebhook:
		return newWebhookSink(d)
	case KindSplunkHEC:
		return newSplunkSink(d)
	case KindLogScaleHEC:
		return newLogScaleSink(d)
	case KindSentinel:
		return newSentinelSink(d)
	case KindElastic:
		return newElasticSink(d)
	case KindQRadar:
		return newQRadarSink(d)
	case KindWazuh:
		return newWazuhSink(d)

	default:
		return nil, fmt.Errorf("siem: unknown destination kind %q", d.Kind)
	}
}

// Filter drops events a destination does not want.
func (d Destination) Filter(events []store.Event) []store.Event {
	if d.MinRisk <= 0 {
		return events
	}
	out := events[:0:0]
	for _, e := range events {
		if e.RiskScore >= d.MinRisk {
			out = append(out, e)
		}
	}
	return out
}

// --- Syslog ---------------------------------------------------------------

// syslogSink writes RFC 5424 frames over TCP, optionally with TLS.
//
// The connection is reopened per batch rather than held. A long-lived socket to
// a customer's collector sounds cheaper and is worse: it goes half-open through
// a firewall idle timeout and the next write succeeds into nothing. Reconnecting
// every batch costs a handshake and makes a dead collector visible immediately.
type syslogSink struct {
	dest Destination
	// frame renders one event as a complete frame, framing included. Nil is
	// the CEF-over-RFC 5424 default with octet counting; QRadar (LEEF) and
	// Wazuh (JSON) set their own.
	frame func(host string, e store.Event) string
	// useTLS is the transport for the kinds that carry it in their config
	// (QRadar). syslog_tls always uses TLS and syslog_tcp never does.
	useTLS bool
}

func (s *syslogSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}

	conn, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))

	var buf bytes.Buffer
	for _, e := range events {
		if s.frame != nil {
			buf.WriteString(s.frame(host, e))
			continue
		}
		frame := formatSyslog(host, FormatCEF(host, e), e.OccurredAt, Severity(e.RiskScore))
		// Octet counting (RFC 6587 §3.4.1) rather than newline framing. A CEF
		// extension value can contain an escaped newline, and a receiver
		// splitting on newlines would cut the message in half and drop the
		// remainder as garbage.
		fmt.Fprintf(&buf, "%d %s", len(frame), frame)
	}

	_, err = conn.Write(buf.Bytes())
	return err
}

func (s *syslogSink) dial(ctx context.Context) (net.Conn, error) {
	d := s.dest.Reach.Dialer(dialTimeout)
	if s.dest.Kind != KindSyslogTLS && !s.useTLS {
		return d.DialContext(ctx, "tcp", s.dest.URL)
	}

	host, _, err := net.SplitHostPort(s.dest.URL)
	if err != nil {
		return nil, fmt.Errorf("siem: %q is not host:port", s.dest.URL)
	}
	// The guard runs in the dialer's Control hook, so it applies to the TLS
	// path too -- tls.Dialer wraps this dialer rather than replacing it.
	td := &tls.Dialer{NetDialer: d, Config: &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}}
	return td.DialContext(ctx, "tcp", s.dest.URL)
}

func (s *syslogSink) Close() error { return nil }

// formatSyslog wraps a message in an RFC 5424 header.
//
// Facility 13 (log audit) rather than the more common 16 (local0): a receiver
// that routes by facility puts audit where a SOC already looks, and local0 is
// whatever every other tool on the box decided to use.
func formatSyslog(host, msg string, at time.Time, severity int) string {
	const facility = 13

	// RFC 5424 severity runs 0-7 and is inverted relative to CEF's 0-10.
	sev := 6 // informational
	switch {
	case severity >= 9:
		sev = 2 // critical
	case severity >= 7:
		sev = 3 // error
	case severity >= 4:
		sev = 4 // warning
	case severity >= 2:
		sev = 5 // notice
	}
	priority := facility*8 + sev

	if at.IsZero() {
		at = time.Now()
	}
	return fmt.Sprintf("<%d>1 %s %s %s - - - %s",
		priority,
		at.UTC().Format(time.RFC3339Nano),
		nilIfEmpty(host),
		Product,
		msg)
}

func nilIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return strings.ReplaceAll(s, " ", "_")
}

// --- Webhook --------------------------------------------------------------

type webhookSink struct {
	dest   Destination
	client *http.Client
}

func newWebhookSink(d Destination) (Sink, error) {
	u, err := url.Parse(d.URL)
	if err != nil {
		return nil, fmt.Errorf("siem: %q is not a URL", d.URL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && d.Reach == ReachPrivate) {
		// Plaintext only inside a customer's own network. Events carry file
		// paths and user names off an endpoint; sending them over the public
		// internet unencrypted is not a choice a tenant should be able to make
		// by typing a URL.
		return nil, fmt.Errorf("siem: webhook must be https")
	}

	return &webhookSink{
		dest: d,
		client: &http.Client{
			Timeout: writeTimeout,
			// Behind the destination's circuit breaker: a SIEM that is down
			// for an hour is noticed after a handful of failures and then
			// refused fast, instead of every pass waiting out its timeout.
			Transport: breaker.Default.Transport("siem", &http.Transport{
				DialContext:       d.Reach.DialContext(dialTimeout),
				ForceAttemptHTTP2: true,
			}),
			// A redirect is a second URL the tenant did not configure and the
			// guard would have to re-check. Refusing is simpler and loses
			// nothing: a SIEM endpoint does not move.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// webhookPayload is what a receiver parses. Deliberately the console's own
// event shape rather than a bespoke one -- a customer writing a handler should
// be reading the same fields the API documents.
type webhookPayload struct {
	Host   string        `json:"host"`
	SentAt time.Time     `json:"sent_at"`
	Events []store.Event `json:"events"`
}

func (s *webhookSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}

	body, err := json.Marshal(webhookPayload{
		Host: host, SentAt: time.Now().UTC(), Events: events,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.dest.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", Vendor+"-"+Product)

	if len(s.dest.Secret) > 0 {
		// HMAC over the exact bytes sent, with the timestamp inside the signed
		// material so a captured delivery cannot be replayed at the receiver
		// later. The header names follow the convention every webhook consumer
		// already implements.
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, s.dest.Secret)
		mac.Write([]byte(ts))
		mac.Write([]byte{'.'})
		mac.Write(body)
		req.Header.Set("X-Dataspace-Timestamp", ts)
		req.Header.Set("X-Dataspace-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drained and capped: a receiver that answers with a gigabyte must not be
	// able to make the forwarder read it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode >= 300 {
		return fmt.Errorf("siem: webhook returned %s", resp.Status)
	}
	return nil
}

func (s *webhookSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
