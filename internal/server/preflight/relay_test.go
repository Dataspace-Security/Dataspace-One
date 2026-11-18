package preflight

import (
	"context"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/mailer"
)

// The email-relay check. It is the answer to "the sign-in code never
// arrived" that leaves a trace: a relay that is down or mis-credentialled
// cannot be told apart from "no such account" by looking at the sign-in
// attempt, so the check that stops that is a probe an operator can run.

// sendOnly is a relay that implements Sender but not Probe: the test stubs
// and the escalation sweep's mailer are this shape.
type sendOnly struct{}

func (sendOnly) Send(context.Context, string, string, string) error { return nil }

func TestNoRelayIsSkippedNotFailed(t *testing.T) {
	c := emailRelayCheck(context.Background(), nil, "the SMTP relay")
	if !c.OK || !c.Skipped {
		t.Fatalf("no relay configured must be OK and Skipped, got %+v", c)
	}
	if !strings.Contains(c.Detail, "by design") {
		t.Errorf("skip reason does not say it is a choice: %q", c.Detail)
	}
}

func TestAnUnconfiguredRelayReadsNotConfigured(t *testing.T) {
	// An SMTPSender with nothing set is the zero value: Host or From empty.
	// The check must surface that as "not configured", not "cannot probe".
	relay := &mailer.SMTPSender{}
	c := emailRelayCheck(context.Background(), relay, "the SMTP relay")
	if !c.OK || !c.Skipped {
		t.Fatalf("an unconfigured relay must be OK and Skipped, got %+v", c)
	}
	if !strings.Contains(c.Detail, "no SMTP relay configured") {
		t.Errorf("skip reason does not say it is not configured: %q", c.Detail)
	}
}

func TestASenderThatCannotBeProbedIsSkipped(t *testing.T) {
	relay := sendOnly{}
	c := emailRelayCheck(context.Background(), relay, "the SMTP relay")
	if !c.OK || !c.Skipped {
		t.Fatalf("a relay with nothing to reach must be OK and Skipped, got %+v", c)
	}
	if !strings.Contains(c.Detail, "nothing to probe") {
		t.Errorf("skip reason does not say there is nothing to probe: %q", c.Detail)
	}
}

func TestAnUnreachableRelayFailsAndNamesTheReason(t *testing.T) {
	// Port 1 on loopback: nothing listens there. The check must fail, not
	// skip -- a relay that the operator thinks is configured and is not is
	// the exact case this check exists for.
	relay := &mailer.SMTPSender{Host: "127.0.0.1", Port: "1", From: "noreply@example.com"}
	c := emailRelayCheck(context.Background(), relay, "the SMTP relay")
	if c.OK || c.Skipped {
		t.Fatalf("an unreachable relay must fail, got %+v", c)
	}
	if !strings.Contains(c.Detail, "dial") {
		t.Errorf("failure detail does not name the dial error: %q", c.Detail)
	}
}

// TestTheReportCarriesTheEmailRelayLine: the four-file contract this
// preflight is part of (the runbook, the drill script, the CI job and the
// checks themselves -- see deploy/runbook_test.go) only holds if a report
// every caller will ever see carries the line. A check that is registered
// but never emitted would pass the isolated check test and quietly break
// the contract, so the full report is the assertion that keeps it honest.
func TestTheReportCarriesTheEmailRelayLine(t *testing.T) {
	e := newEnv(t)
	r := RunWith(context.Background(), e.db, newKey(t), Extras{})
	c := find(t, r, "email relay")
	if !c.OK || !c.Skipped {
		t.Fatalf("a report with no relay configured must say the email relay check is skipped, got %+v", c)
	}
	if !strings.Contains(r.String(), "email relay") {
		t.Errorf("the rendered report does not carry the email relay line:\n%s", r)
	}
}
