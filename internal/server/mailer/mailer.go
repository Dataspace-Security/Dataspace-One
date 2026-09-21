// Package mailer sends transactional email: the one-time sign-in code
// (internal/server/api/otp.go) and the escalation sweep's SLA-breach notice
// (internal/server/maintenance/escalation.go). There is no template engine
// and no HTML: every message this product sends is short and plain, and a
// dependency-heavy mail stack for that is not a trade this product needs to
// make.
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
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
}

// ErrNotConfigured means Host or From is empty -- the zero value, not a
// caller mistake, so this is checked rather than left to fail at the
// network.
var ErrNotConfigured = errors.New("mailer: SMTP is not configured")

func (m *SMTPSender) Send(ctx context.Context, to, subject, body string) error {
	if m.Host == "" || m.From == "" {
		return ErrNotConfigured
	}
	port := m.Port
	if port == "" {
		port = "587"
	}
	addr := net.JoinHostPort(m.Host, port)

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mailer: dial %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(writeTimeout))

	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("mailer: smtp handshake: %w", err)
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); !ok {
		return fmt.Errorf("mailer: %s does not offer STARTTLS; refusing to send a sign-in code in clear", m.Host)
	}
	if err := client.StartTLS(&tls.Config{ServerName: m.Host}); err != nil {
		return fmt.Errorf("mailer: starttls: %w", err)
	}

	if m.Username != "" {
		auth := smtp.PlainAuth("", m.Username, m.Password, m.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mailer: authenticate: %w", err)
		}
	}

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
	if _, err := w.Write([]byte(message(m.From, to, subject, body))); err != nil {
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
