package enrollment_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/google/uuid"
)

// The licence, from enrollment's side. What licensing decides is tested in its
// own package; what matters here is that the decision is asked for at all, that
// a refusal is a rejection and not a crash, and -- the one that would be a real
// outage -- that a seat check which could not be *made* is never mistaken for a
// seat check that said no.

// stubSeats stands in for the licensing service so these tests do not need a
// licence file, a signing key, or a deployment row.
type stubSeats struct {
	err    error
	calls  int
	sawIDs []string
}

func (s *stubSeats) CheckEnrollment(_ context.Context, _ uuid.UUID, machineID string) error {
	s.calls++
	s.sawIDs = append(s.sawIDs, machineID)
	return s.err
}

func TestTheLicenceIsConsultedWithTheMachineIdBeingEnrolled(t *testing.T) {
	h := newHarness(t)
	seats := &stubSeats{}
	h.svc.SetSeatChecker(seats)

	h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	if seats.calls != 1 {
		t.Fatalf("seat check called %d times, want 1", seats.calls)
	}
	if seats.sawIDs[0] != "MACHINE-1" {
		t.Fatalf("seat check saw machine id %q", seats.sawIDs[0])
	}
}

func TestARefusedSeatRejectsTheEnrollment(t *testing.T) {
	h := newHarness(t)
	h.svc.SetSeatChecker(&stubSeats{err: licensing.ErrSeatsExhausted})

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: h.token(t, 1, time.Hour), MachineID: "MACHINE-1",
		Hostname: "host", OS: "windows", CSR: csr,
	})
	if !errors.Is(err, enrollment.ErrRejected) {
		t.Fatalf("enroll gave %v, want ErrRejected", err)
	}

	// And the device is not on the books. A refusal that still created the row
	// would hand out the seat it had just declined.
	devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 0 {
		t.Fatalf("a refused enrollment created %d devices", len(devices))
	}
}

// The agent is told nothing. It gets the same opaque rejection as a bad token,
// because an agent that could distinguish "no seats" from "bad token" is an
// agent that can count somebody else's fleet.
func TestTheAgentIsNotToldWhyTheSeatWasRefused(t *testing.T) {
	h := newHarness(t)
	h.svc.SetSeatChecker(&stubSeats{err: licensing.ErrSeatsExhausted})

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: h.token(t, 1, time.Hour), MachineID: "MACHINE-1",
		Hostname: "host", OS: "windows", CSR: csr,
	})
	for _, leak := range []string{"seat", "licence", "license", "expired"} {
		if strings.Contains(strings.ToLower(err.Error()), leak) {
			t.Fatalf("rejection leaks the reason to the agent: %v", err)
		}
	}
}

// The operator is told everything, on the other hand. A fleet rollout that stops
// with no explanation anywhere is an afternoon of somebody's life.
func TestTheOperatorIsToldWhyTheSeatWasRefused(t *testing.T) {
	h := newHarness(t)
	h.svc.SetSeatChecker(&stubSeats{err: licensing.ErrSeatsExhausted})

	_, csr := newKeyAndCSR(t)
	_, _ = h.svc.Enroll(context.Background(), enrollment.Request{
		Token: h.token(t, 1, time.Hour), MachineID: "MACHINE-1",
		Hostname: "host", OS: "windows", CSR: csr,
	})

	entries := auditEntries(t, h, "device.enroll.rejected")
	if len(entries) != 1 {
		t.Fatalf("audit has %d rejection entries, want 1", len(entries))
	}
	if !strings.Contains(entries[0], "seat") {
		t.Fatalf("the audit record does not say why: %s", entries[0])
	}
}

// The one that would be an outage. CheckEnrollment returns an error for two
// entirely different reasons -- the licence said no, or the database could not
// be reached -- and treating the second as the first means a blip quietly turns
// the whole fleet away with a rejection the agent will not retry through.
func TestAFailedSeatCheckIsAServerErrorNotARejection(t *testing.T) {
	h := newHarness(t)
	h.svc.SetSeatChecker(&stubSeats{err: errors.New("dial tcp: connection refused")})

	_, csr := newKeyAndCSR(t)
	_, err := h.svc.Enroll(context.Background(), enrollment.Request{
		Token: h.token(t, 1, time.Hour), MachineID: "MACHINE-1",
		Hostname: "host", OS: "windows", CSR: csr,
	})
	if err == nil {
		t.Fatal("a broken seat check enrolled the device anyway")
	}
	if errors.Is(err, enrollment.ErrRejected) {
		t.Fatalf("an unreachable database was reported as a rejection: %v", err)
	}
}

// Renewal is never licensed. An endpoint already in the field keeps its
// certificate current whatever the licence says, because the alternative is a
// fleet that silently falls off the air thirty days after an invoice.
func TestRenewalDoesNotConsultTheLicence(t *testing.T) {
	h := newHarness(t)
	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	seats := &stubSeats{err: licensing.ErrExpired}
	h.svc.SetSeatChecker(seats)

	_, csr := newKeyAndCSR(t)
	device, err := h.svc.Authenticate(context.Background(),
		connState(t, result.CertificateDER, result.CACertDER))
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if _, err := h.svc.Renew(context.Background(), device, csr); err != nil {
		t.Fatalf("renewal refused on an expired licence: %v", err)
	}
	if seats.calls != 0 {
		t.Fatalf("renewal consulted the licence %d times", seats.calls)
	}
}

// auditEntries reads the rejection details out of the audit log.
func auditEntries(t *testing.T, h *harness, action string) []string {
	t.Helper()
	conn := h.env.AdminConn(t)
	rows, err := conn.Query(context.Background(),
		`select detail from audit_log
		 where tenant_id = $1 and action = $2 order by seq`,
		h.tenant.ID, action)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		out = append(out, s)
	}
	return out
}
