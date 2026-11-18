package preflight

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/mailer"
)

// emailRelayCheck reaches the SMTP relay and authenticates the way a sign-in
// code send would, without sending anything. It is the check a "the code
// never arrived" report asks for: a relay that is down, mis-credentialled,
// or refusing the From address leaves no trace in the sign-in attempt itself,
// so the only place that trace can live is a probe run by an operator.
//
// A nil relay means the deployment deliberately has no SMTP, which the
// checklist documents as "no email sign-in, no self-serve sign-up, ...":
// that is a choice, not a defect, so it reports Skipped and stays green.
func emailRelayCheck(ctx context.Context, relay mailer.Sender, name string) Check {
	probe, ok := relay.(interface {
		Probe(context.Context) (mailer.ProbeResult, error)
	})
	if relay == nil {
		return Check{Name: "email relay", OK: true, Skipped: true,
			Detail: "no SMTP relay configured; email sign-in is off by design"}
	}
	if name == "" {
		name = "email relay"
	}
	if !ok {
		// A stub that only implements Send (tests, the escalation sweep) has
		// no relay to reach: nothing to check, not a failure.
		return Check{Name: "email relay", OK: true, Skipped: true,
			Detail: name + " is not an SMTP relay; nothing to probe"}
	}

	result, err := probe.Probe(ctx)
	switch {
	case errors.Is(err, mailer.ErrNotConfigured):
		return Check{Name: "email relay", OK: true, Skipped: true,
			Detail: "no SMTP relay configured; email sign-in is off by design"}
	case err != nil:
		return Check{Name: "email relay", Detail: fmt.Sprintf("%s: %s", name, err)}
	}
	detail := fmt.Sprintf("%s answers and accepts mail from %s", name, relayFrom(relay))
	if result.Authenticated {
		detail += "; credentials accepted"
	} else {
		detail += "; relay takes no credentials"
	}
	detail += "; sign-in codes can be delivered"
	return Check{Name: "email relay", OK: true, Detail: detail}
}

// relayFrom names the relay's From address for the report. It is a
// configuration value, not a secret, and the one fact an operator changes
// when a relay starts refusing envelopes.
func relayFrom(relay mailer.Sender) string {
	if s, ok := relay.(*mailer.SMTPSender); ok {
		return s.From
	}
	return "the configured From address"
}
