package main

import (
	"os"

	"github.com/dataspace-security/dssone/internal/server/mailer"
)

// buildMail assembles the deployment's SMTP relay from the -smtp-* flags, and
// -- when envFallback is set -- the DLP_SMTP_* environment when a flag
// carries nothing.
//
// envFallback is for -verify only: `docker compose exec server
// /dssone-server -verify` runs inside the container without the service's
// command line, so the flags the running server got from it are not present
// while the container's environment (which the manifest fills from .env) is.
// Without it, the email-relay preflight check would read "skipped, not
// configured" on exactly the deployment that has a relay -- the one a "the
// code never arrived" report is about. Start-up passes false: a flag that is
// empty means "off", and the environment of a multi-service host is not a
// place this process's sign-in configuration may quietly come from.
//
// One function both paths use so the two cannot drift: what preflight probes
// is what the server would use.
type mailNote int

const (
	// mailNoteAvailable: a host and a From address are set (flag, or
	// environment when the fallback is on).
	mailNoteAvailable mailNote = iota
	// mailNoteNoHost: no relay host anywhere; the deployment deliberately has
	// no email sign-in.
	mailNoteNoHost
	// mailNoteNoFrom: a host is set but no From address; a relay with no
	// sender is unusable, so it behaves as unset (a start-up warning,
	// matching the start-up log line this replaced).
	mailNoteNoFrom
)

// buildMail returns the relay (nil when email sign-in is unavailable, the
// "not configured" state the rest of the server treats as s.mailer == nil),
// the note explaining which case it is, and the host it resolved to -- the
// start-up log line names it, and a relay that came from the environment
// alone would otherwise log an empty one.
func buildMail(cfg config, envFallback bool) (mailer.Sender, mailNote, string) {
	host, port, from := cfg.smtpHost, cfg.smtpPort, cfg.smtpFrom
	if envFallback && host == "" {
		host = os.Getenv("DLP_SMTP_HOST")
		// A flag-less port is the built-in default ("587"), which no one
		// chose; when the environment names a port, it is a deliberate
		// setting and wins over the default.
		if envPort := os.Getenv("DLP_SMTP_PORT"); envPort != "" {
			port = envPort
		}
		from = os.Getenv("DLP_SMTP_FROM")
	}
	switch {
	case host == "":
		return nil, mailNoteNoHost, ""
	case from == "":
		return nil, mailNoteNoFrom, ""
	default:
		return &mailer.SMTPSender{
			Host: host, Port: port, From: from,
			Username: os.Getenv("DLP_SMTP_USERNAME"), Password: os.Getenv("DLP_SMTP_PASSWORD"),
		}, mailNoteAvailable, host
	}
}
