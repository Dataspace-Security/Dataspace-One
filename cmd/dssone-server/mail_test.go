package main

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/mailer"
)

// buildMail is the one place that decides "is email sign-in available", and
// it feeds two callers that must not disagree: start-up (flags only) and the
// -verify preflight (flags, falling back to the container's environment).
// These tests pin both callers' behaviour, the precedence between them, and
// the note each case reports.

func TestBuildMailFromFlagsOnly(t *testing.T) {
	t.Setenv("DLP_SMTP_HOST", "env.example")
	t.Setenv("DLP_SMTP_FROM", "env@example.com")
	t.Setenv("DLP_SMTP_PORT", "2525")

	svc, note, host := buildMail(config{smtpHost: "flag.example", smtpPort: "587", smtpFrom: "flag@example.com"}, false)
	if note != mailNoteAvailable {
		t.Fatalf("note = %v, want available", note)
	}
	if host != "flag.example" {
		t.Errorf("host = %q, want the flag's value", host)
	}
	if _, ok := svc.(*mailer.SMTPSender); !ok {
		t.Fatal("a configured relay must come back as an SMTPSender")
	}
}

// TestBuildMailFlagsWinOverEnvironment: the environment is a fallback, not a
// source. A deployment whose flags are empty must start up exactly as it
// did before this function existed -- no relay from a host environment.
func TestBuildMailFlagsWinOverEnvironment(t *testing.T) {
	t.Setenv("DLP_SMTP_HOST", "env.example")
	t.Setenv("DLP_SMTP_FROM", "env@example.com")

	svc, note, _ := buildMail(config{}, false)
	if svc != nil || note != mailNoteNoHost {
		t.Fatalf("start-up with empty flags must not pick up the environment: svc=%v note=%v", svc, note)
	}
}

// TestBuildMailPreflightFallsBackToEnvironment: -verify inside `docker
// compose exec` has no flags (exec replaces the service's command) but has
// the container's environment, so the relay is reachable only through
// DLP_SMTP_* -- which is the documented preflight flow.
func TestBuildMailPreflightFallsBackToEnvironment(t *testing.T) {
	t.Setenv("DLP_SMTP_HOST", "env.example")
	t.Setenv("DLP_SMTP_FROM", "env@example.com")
	t.Setenv("DLP_SMTP_PORT", "2525")

	svc, note, host := buildMail(config{}, true)
	if note != mailNoteAvailable {
		t.Fatalf("note = %v, want available from the environment", note)
	}
	if host != "env.example" {
		t.Errorf("host = %q, want the environment's value", host)
	}
	sender, ok := svc.(*mailer.SMTPSender)
	if !ok {
		t.Fatal("a configured relay must come back as an SMTPSender")
	}
	if sender.Port != "2525" {
		t.Errorf("port = %q, want the environment's 2525 over the flag's default", sender.Port)
	}
}

// TestBuildMailPreflightFlagStillWins: a deployment whose flags and
// environment both name a relay is not an error -- the flags are what the
// running server uses, so they are the ones the preflight probes.
func TestBuildMailPreflightFlagStillWins(t *testing.T) {
	t.Setenv("DLP_SMTP_HOST", "env.example")
	t.Setenv("DLP_SMTP_FROM", "env@example.com")

	_, note, host := buildMail(config{smtpHost: "flag.example", smtpFrom: "flag@example.com"}, true)
	if note != mailNoteAvailable {
		t.Fatalf("note = %v, want available", note)
	}
	if host != "flag.example" {
		t.Errorf("host = %q, want the flag's value to win", host)
	}
}

// TestBuildMailNoHostIsNoHost: nothing anywhere is not a relay.
func TestBuildMailNoHostIsNoHost(t *testing.T) {
	if _, note, host := buildMail(config{}, true); note != mailNoteNoHost || host != "" {
		t.Fatalf("no flags, no environment: note=%v host=%q, want NoHost/empty", note, host)
	}
}

// TestBuildMailHostWithoutFromIsNoFrom: the one case that must keep its
// warning -- a host without a From address is unusable and says so rather
// than silently becoming "available".
func TestBuildMailHostWithoutFromIsNoFrom(t *testing.T) {
	t.Setenv("DLP_SMTP_HOST", "env.example")
	_, note, _ := buildMail(config{}, true)
	if note != mailNoteNoFrom {
		t.Fatalf("note = %v, want no-from", note)
	}
}
