package mailer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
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

// TestProbeNamesTheUnreachableRelay: a preflight check against a relay that
// is down must say so plainly -- this is the "the code never arrived"
// answer, one line.
func TestProbeNamesTheUnreachableRelay(t *testing.T) {
	m := &SMTPSender{Host: "127.0.0.1", Port: "1", From: "dlp@example.com"}

	_, err := m.Probe(context.Background())
	if err == nil {
		t.Fatal("probe succeeded against a relay nothing is listening on")
	}
	if !strings.Contains(err.Error(), "dial") {
		t.Errorf("err = %v, want the dial failure named", err)
	}
}

// TestProbeFailsWithoutSTARTTLS: the probe holds the same no-clear-fallback
// line as Send. A relay that cannot upgrade must fail the probe, because a
// sign-in code is a credential.
func TestProbeFailsWithoutSTARTTLS(t *testing.T) {
	host, port, err := net.SplitHostPort(fakeSMTPServerNoTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	m := &SMTPSender{Host: host, Port: port, From: "dlp@example.com"}

	_, err = m.Probe(context.Background())
	if err == nil {
		t.Fatal("probe succeeded against a relay offering no STARTTLS")
	}
	if !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("err = %v, want it to name STARTTLS as the reason", err)
	}
}

// TestProbeRefusesWhenNotConfigured: an unconfigured relay passes its own
// error through, so a preflight check reads "not configured" rather than
// "cannot probe".
func TestProbeRefusesWhenNotConfigured(t *testing.T) {
	m := &SMTPSender{}

	_, err := m.Probe(context.Background())
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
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

// TestMessageWithAttachmentsParsesAsMultipart: the report pack's PDF rides a
// multipart/mixed message that a standard MIME parser reads back intact,
// with a header-safe filename.
func TestMessageWithAttachmentsParsesAsMultipart(t *testing.T) {
	pdf := bytes.Repeat([]byte("%PDF-1.4 pack "), 40)
	raw := messageWithAttachments("dlp@example.com", "ciso@example.com", "Report pack",
		"Attached.\nRegards.", []Attachment{{Filename: "pack \"dpdp\"\r\n.pdf", ContentType: "application/pdf", Data: pdf}})

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("read message: %v", err)
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("content type = %q (%v), want multipart/mixed", msg.Header.Get("Content-Type"), err)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])

	text, err := r.NextPart()
	if err != nil {
		t.Fatalf("text part: %v", err)
	}
	body, _ := io.ReadAll(text)
	if !strings.Contains(string(body), "Attached.\r\nRegards.") {
		t.Errorf("text part = %q", body)
	}

	att, err := r.NextPart()
	if err != nil {
		t.Fatalf("attachment part: %v", err)
	}
	if got := att.FileName(); got != "pack__dpdp___.pdf" {
		t.Errorf("filename = %q, want the unsafe characters replaced", got)
	}
	enc, _ := io.ReadAll(att)
	got, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
	if err != nil || !bytes.Equal(got, pdf) {
		t.Errorf("attachment did not round-trip (err %v)", err)
	}
	for _, line := range strings.Split(string(enc), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("base64 line of %d characters; RFC 2045 caps it at 76", len(line))
		}
	}
	if _, err := r.NextPart(); err != io.EOF {
		t.Errorf("expected exactly two parts, next = %v", err)
	}
}
