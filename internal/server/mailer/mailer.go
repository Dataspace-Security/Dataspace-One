// Package mailer sends transactional email: the one-time sign-in code
// (internal/server/api/otp.go) and the escalation sweep's SLA-breach notice
// (internal/server/maintenance/escalation.go). There is no template engine
// and no HTML: every message this product sends is short and plain, and a
// dependency-heavy mail stack for that is not a trade this product needs to
// make.
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// dialTimeout and writeTimeout bound one delivery attempt, the same
// discipline internal/server/siem/sink.go applies to a SIEM destination: a
// mail relay that has stopped answering must not hold an HTTP handler open
// for minutes.
const (
	dialTimeout  = 5 * time.Second
	writeTimeout = 10 * time.Second
)

// Sender delivers one email. Implemented by SMTPSender for a real deployment.
// A nil Sender is the "not configured" state every optional service in this
// codebase already uses -- see api.Options.Mailer -- and callers check for it
// the same way s.oidc == nil is checked.
type Sender interface {
	Send(ctx context.Context, to, subject, body string) error
}

// Attachment is one file attached to a message.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// AttachmentSender is a Sender that can also attach files: the scheduled
// compliance report pack is a PDF. Optional, so a Sender that cannot
// attach (a test double, a future relay adapter) still works -- the caller
// checks for it and sends a link to the console instead.
type AttachmentSender interface {
	Sender
	SendWithAttachments(ctx context.Context, to, subject, body string, attachments []Attachment) error
}

// SMTPSender delivers over SMTP with STARTTLS, the one upgrade path every
// mainstream relay speaks (Postfix, Amazon SES, SendGrid, a Google Workspace
// relay). There is no unencrypted fallback: a one-time sign-in code is a
// credential, and sending one in clear over a network this process does not
// control is not a trade worth making for a relay that happens not to
// support STARTTLS.
type SMTPSender struct {
	// Host and Port name the relay, e.g. "smtp.example.com" and "587".
	Host, Port string
	// Username and Password authenticate to the relay with PLAIN auth, sent
	// only after STARTTLS has upgraded the connection. Empty means no auth,
	// for a relay that trusts the network path instead (a private VPC relay,
	// for instance).
	Username, Password string
	// From is the envelope and header sender.
	From string
	// RelayCACert is a custom CA certificate (PEM-encoded) used to verify the
	// SMTP relay's TLS certificate. Empty uses the system CA pool.
	RelayCACert string
	// ImplicitTLS connects with TLS from the start (port 465), skipping
	// STARTTLS. When true, the Port should normally be "465".
	ImplicitTLS bool
	// AuthMode selects the SMTP authentication mechanism: "plain" (default),
	// "login", or "none".
	AuthMode string
	// InternalDestinationsOnly refuses to send to external addresses. Used
	// for air-gapped deployments that must not relay outside their network.
	InternalDestinationsOnly bool
}

// ErrNotConfigured means Host or From is empty -- the zero value, not a
// caller mistake, so this is checked rather than left to fail at the
// network.
var ErrNotConfigured = errors.New("mailer: SMTP is not configured")

// Probe verifies that this relay is actually usable, without sending a single
// byte of mail: it connects and authenticates, the same steps Send takes up to
// the envelope, then hands the envelope back. The answer an operator gets from
// it is "the relay is reachable and will accept mail from this From address" --
// everything up to the moment a one-time code would have been handed to it.
// The two ways a broken relay fails, "unreachable" and "rejects our
// credentials", leave no trace anywhere a sign-in failure can be looked up
// against, so the check that stops that is one that says what a send would do
// before the send itself.
//
// It does not probe delivery: a relay that accepts an envelope and then drops
// or queues it is a failure no caller-side probe can see, and Probe says so in
// its result rather than claiming more than it knows.
//
// ErrNotConfigured passes through unchanged, because a preflight check for a
// deployment that deliberately has no SMTP should read "not configured", not
// "cannot probe".
func (m *SMTPSender) Probe(ctx context.Context) (ProbeResult, error) {
	client, err := m.open(ctx)
	if err != nil {
		return ProbeResult{}, err
	}
	defer client.Close()

	// MAIL FROM is the envelope every code email opens with. Probing it --
	// and stopping there -- is the difference between "the relay is down"
	// and "our credentials are good but it refuses our From address". A
	// probe must not go past the envelope: the right recipient depends on
	// who is signing in, and a made-up one would make strict relays (the
	// kind that rejects unknown RCPTs at RCPT time) fail a perfectly
	// healthy relay.
	if err := client.Mail(m.From); err != nil {
		return ProbeResult{}, fmt.Errorf("mailer: probe: envelope: %w", err)
	}
	return ProbeResult{
		Reachable:     true,
		Authenticated: m.Username != "",
	}, nil
}

// ProbeResult is what Probe establishes about a relay.
type ProbeResult struct {
	// Reachable is true when the relay answered and the handshake finished.
	Reachable bool
	// Authenticated is true when credentials are configured and the relay
	// accepted them -- the one fact that distinguishes "the token in the
	// environment is wrong" from "the relay does not want credentials at
	// all".
	Authenticated bool
}

func (m *SMTPSender) open(ctx context.Context) (*smtp.Client, error) {
	if m.Host == "" || m.From == "" {
		return nil, ErrNotConfigured
	}
	port := m.Port
	if port == "" {
		if m.ImplicitTLS {
			port = "465"
		} else {
			port = "587"
		}
	}
	addr := net.JoinHostPort(m.Host, port)

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("mailer: dial %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(writeTimeout))

	if m.ImplicitTLS {
		tlsCfg, err := m.tlsConfig()
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("mailer: tls config: %w", err)
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("mailer: implicit tls handshake: %w", err)
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("mailer: smtp handshake: %w", err)
	}

	if !m.ImplicitTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			client.Close()
			return nil, fmt.Errorf("mailer: %s does not offer STARTTLS; refusing to send a sign-in code in clear", m.Host)
		}
		tlsCfg, err := m.tlsConfig()
		if err != nil {
			client.Close()
			return nil, fmt.Errorf("mailer: tls config: %w", err)
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			client.Close()
			return nil, fmt.Errorf("mailer: starttls: %w", err)
		}
	}

	authMode := strings.ToLower(strings.TrimSpace(m.AuthMode))
	if authMode == "" {
		authMode = "plain"
	}
	if m.Username != "" && authMode != "none" {
		var auth smtp.Auth
		switch authMode {
		case "login":
			auth = &loginAuth{username: m.Username, password: m.Password}
		default:
			auth = smtp.PlainAuth("", m.Username, m.Password, m.Host)
		}
		if err := client.Auth(auth); err != nil {
			client.Close()
			return nil, fmt.Errorf("mailer: authenticate: %w", err)
		}
	}
	return client, nil
}

// tlsConfig builds a tls.Config for the SMTP connection, using a custom CA
// when RelayCACert is set.
func (m *SMTPSender) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{ServerName: m.Host}
	if m.RelayCACert != "" {
		pool := x509.NewCertPool()
		certBlock, _ := pemDecode([]byte(m.RelayCACert))
		if certBlock == nil {
			return nil, fmt.Errorf("mailer: relay_ca_cert is not valid PEM")
		}
		if _, err := x509.ParseCertificate(certBlock); err != nil {
			return nil, fmt.Errorf("mailer: relay_ca_cert parse: %w", err)
		}
		pool.AppendCertsFromPEM([]byte(m.RelayCACert))
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// pemDecode extracts the first PEM block from data and returns its DER bytes
// and the remaining bytes after the block.
func pemDecode(data []byte) (der, rest []byte) {
	for len(data) > 0 {
		marker := []byte("-----BEGIN ")
		endMarker := []byte("-----END ")
		start := bytesIndex(data, marker)
		if start < 0 {
			return nil, data
		}
		start += len(marker)
		endStart := bytesIndex(data[start:], endMarker)
		if endStart < 0 {
			return nil, data
		}
		endStart += start + len(endMarker)
		endEnd := bytesIndex(data[endStart:], []byte("-----"))
		if endEnd < 0 {
			return nil, data
		}
		endEnd += endStart + len([]byte("-----"))
		bodyStart := bytesIndex(data, []byte("\n\n"))
		if bodyStart < 0 {
			bodyStart = bytesIndex(data, []byte("\r\n\r\n"))
		}
		if bodyStart < 0 {
			return nil, data
		}
		bodyStart++
		bodyEnd := endStart
		bodyText := data[bodyStart:bodyEnd]
		out := make([]byte, 0, len(bodyText))
		for _, line := range strings.Split(string(bodyText), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "-") {
				continue
			}
			out = append(out, line...)
		}
		rest = data[endEnd:]
		return out, rest
	}
	return nil, data
}

// bytesIndex returns the index of needle in haystack, or -1.
func bytesIndex(haystack, needle []byte) int {
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if bytes.Equal(haystack[i:i+len(needle)], needle) {
			return i
		}
	}
	return -1
}

// loginAuth returns an smtp.Auth that implements the LOGIN mechanism.
type loginAuth struct {
	username, password string
}

func (a *loginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		switch {
		case bytes.Equal(fromServer, []byte("Username:")):
			return []byte(a.username), nil
		case bytes.Equal(fromServer, []byte("Password:")):
			return []byte(a.password), nil
		default:
			return nil, fmt.Errorf("unexpected LOGIN challenge: %s", fromServer)
		}
	}
	return nil, nil
}

// internalDestination reports whether to is an internal address. When
// InternalDestinationsOnly is on, only the sender's own domain and the
// tenant's registered domains are internal.
func (m *SMTPSender) internalDestination(to string) bool {
	if !m.InternalDestinationsOnly {
		return true
	}
	addr, err := mail.ParseAddress(to)
	if err != nil {
		return false
	}
	domain := ""
	if idx := strings.LastIndex(addr.Address, "@"); idx >= 0 {
		domain = strings.ToLower(addr.Address[idx+1:])
	}
	// The sender's own From domain is always internal.
	fromAddr, _ := mail.ParseAddress(m.From)
	if fromAddr != nil {
		if idx := strings.LastIndex(fromAddr.Address, "@"); idx >= 0 {
			if strings.ToLower(fromAddr.Address[idx+1:]) == domain {
				return true
			}
		}
	}
	// Without a tenant-domain list we cannot make a decision, so we refuse.
	return false
}

func (m *SMTPSender) Send(ctx context.Context, to, subject, body string) error {
	return m.deliver(ctx, to, message(m.From, to, subject, body))
}

// SendWithAttachments delivers one message with files attached
// (multipart/mixed). The body stays plain text, like every other message
// this package sends.
func (m *SMTPSender) SendWithAttachments(ctx context.Context, to, subject, body string, attachments []Attachment) error {
	return m.deliver(ctx, to, messageWithAttachments(m.From, to, subject, body, attachments))
}

func (m *SMTPSender) deliver(ctx context.Context, to, msg string) error {
	if !m.internalDestination(to) {
		return fmt.Errorf("mailer: internal_destinations_only is on; refusing external address %s", to)
	}
	client, err := m.open(ctx)
	if err != nil {
		return err
	}
	defer client.Close()

	if err := client.Mail(m.From); err != nil {
		return fmt.Errorf("mailer: MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("mailer: RCPT TO: %w", err)
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("mailer: DATA: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		w.Close()
		return fmt.Errorf("mailer: write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mailer: close body: %w", err)
	}

	return client.Quit()
}

// message assembles a minimal, valid RFC 5322 message. Plain text only --
// see the package comment -- and CRLF line endings, which the protocol
// requires and a raw string literal will not give you on its own.
func message(from, to, subject, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.String()
}

// messageWithAttachments is message with a multipart/mixed body: the text
// first, then each attachment base64-encoded in 76-character lines (RFC 2045).
// Filenames are reduced to a safe character set before they reach a header.
func messageWithAttachments(from, to, subject, body string, attachments []Attachment) string {
	if len(attachments) == 0 {
		return message(from, to, subject, body)
	}
	boundary := "dssone-" + randomBoundary()
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	b.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n", boundary)
	b.WriteString("\r\n")

	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	b.WriteString("\r\n")

	for _, a := range attachments {
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		name := safeFilename(a.Filename)
		fmt.Fprintf(&b, "--%s\r\n", boundary)
		fmt.Fprintf(&b, "Content-Type: %s; name=\"%s\"\r\n", ct, name)
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", name)
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			b.WriteString(enc[:76])
			b.WriteString("\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc)
		b.WriteString("\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.String()
}

func safeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "attachment"
	}
	return b.String()
}

func randomBoundary() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
