package mailer

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSendRefusesWhenNotConfigured(t *testing.T) {
	m := &SMTPSender{}
	err := m.Send(context.Background(), "user@example.com", "code", "123456")
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
}

// fakeSMTPServer speaks just enough SMTP to greet a client and answer EHLO,
// without offering STARTTLS -- what a misconfigured or plaintext-only relay
// looks like from here.
func fakeSMTPServerNoTLS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		conn.Write([]byte("220 fake.example ESMTP\r\n"))
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(strings.ToUpper(line), "EHLO") {
			conn.Write([]byte("250-fake.example\r\n250 8BITMIME\r\n"))
		}
		// The client should give up here rather than send QUIT with no
		// STARTTLS offered; read whatever it sends next so the connection
		// does not hang, then stop.
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		r.ReadString('\n')
	}()

	return ln.Addr().String()
}

// TestSendRefusesToUpgradeWithoutSTARTTLS: a one-time sign-in code is a
// credential, and this package has no unencrypted fallback -- a relay that
// does not offer STARTTLS must fail the send, not quietly deliver it in
// clear.
func TestSendRefusesToUpgradeWithoutSTARTTLS(t *testing.T) {
	host, port, err := net.SplitHostPort(fakeSMTPServerNoTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	m := &SMTPSender{Host: host, Port: port, From: "dlp@example.com"}

	err = m.Send(context.Background(), "user@example.com", "Your sign-in code", "123456")
	if err == nil {
		t.Fatal("send succeeded against a relay offering no STARTTLS")
	}
	if !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("err = %v, want it to name STARTTLS as the reason", err)
	}
}

func TestMessageIsValidRFC5322Shape(t *testing.T) {
	body := message("dlp@example.com", "user@example.com", "Your code", "123456\nExpires in 10 minutes.")

	if !strings.HasPrefix(body, "From: dlp@example.com\r\n") {
		t.Errorf("message does not start with the From header: %q", body)
	}
	if !strings.Contains(body, "To: user@example.com\r\n") {
		t.Error("message is missing the To header")
	}
	if !strings.Contains(body, "Subject: Your code\r\n") {
		t.Error("message is missing the Subject header")
	}
	headers, rest, ok := strings.Cut(body, "\r\n\r\n")
	if !ok {
		t.Fatal("no blank line separating headers from the body")
	}
	if strings.Contains(headers, "123456") {
		t.Error("the body leaked into the headers section")
	}
	if !strings.Contains(rest, "123456\r\nExpires in 10 minutes.") {
		t.Errorf("body line endings were not normalised to CRLF: %q", rest)
	}
}
