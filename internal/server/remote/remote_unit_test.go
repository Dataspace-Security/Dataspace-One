package remote

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The state machine, as a table: from each state, which reported states a
// device may move a session to.
func TestStateMachine(t *testing.T) {
	now := time.Now()
	attended := func(state string) store.RemoteSession {
		return store.RemoteSession{State: state, Consent: "pending", DispatchedAt: &now}
	}
	unattended := func(state, consent string) store.RemoteSession {
		return store.RemoteSession{State: state, Consent: consent, Unattended: true, DispatchedAt: &now}
	}
	all := []string{protocol.RemoteStatePrompted, protocol.RemoteStateAccepted, protocol.RemoteStateDenied,
		protocol.RemoteStateTimedOut, protocol.RemoteStateActive, protocol.RemoteStateEnded}
	cases := []struct {
		name string
		sess store.RemoteSession
		ok   []string
	}{
		{"requested", attended(protocol.RemoteStateRequested), []string{protocol.RemoteStatePrompted,
			protocol.RemoteStateDenied, protocol.RemoteStateTimedOut, protocol.RemoteStateEnded}},
		{"prompted", attended(protocol.RemoteStatePrompted), []string{protocol.RemoteStateAccepted,
			protocol.RemoteStateDenied, protocol.RemoteStateTimedOut, protocol.RemoteStateEnded}},
		{"accepted", attended(protocol.RemoteStateAccepted), []string{protocol.RemoteStateActive, protocol.RemoteStateEnded}},
		{"active", attended(protocol.RemoteStateActive), []string{protocol.RemoteStateEnded}},
		{"denied", attended(protocol.RemoteStateDenied), nil},
		{"timed out", attended(protocol.RemoteStateTimedOut), nil},
		{"ended", attended(protocol.RemoteStateEnded), nil},
		// Unattended: nobody is prompted, nobody can deny; only an approved
		// session is accepted.
		{"unattended approved", unattended(protocol.RemoteStateRequested, "unattended"),
			[]string{protocol.RemoteStateAccepted, protocol.RemoteStateEnded}},
		{"unattended unapproved", unattended(protocol.RemoteStateRequested, "pending"), []string{protocol.RemoteStateEnded}},
	}
	for _, c := range cases {
		for _, to := range all {
			want := false
			for _, ok := range c.ok {
				if ok == to {
					want = true
				}
			}
			if got := Allowed(c.sess, to); got != want {
				t.Errorf("%s -> %s = %v, want %v", c.name, to, got, want)
			}
		}
	}
	// A session never dispatched cannot be prompted.
	if Allowed(store.RemoteSession{State: protocol.RemoteStateRequested}, protocol.RemoteStatePrompted) {
		t.Error("an undispatched session was prompted")
	}
}

// No answer is no: a prompted session past the minute (and the grace) is
// timed_out, and a device that never prompted is timed_out after delivery.
func TestDeadlinesDecideTimeouts(t *testing.T) {
	base := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	clock := base
	s := &Service{now: func() time.Time { return clock }}
	dispatched := base
	promptBy := base.Add(DeliveryWindow)
	sess := store.RemoteSession{State: protocol.RemoteStatePrompted, Consent: "pending", PromptedAt: &dispatched,
		DispatchedAt: &dispatched, PromptBy: &promptBy, ExpiresAt: base.Add(MaxSession)}

	clock = base.Add(protocol.RemoteConsentTimeout)
	if _, _, _, due, _ := s.due(t.Context(), nil, sess); due {
		t.Error("timed out inside the grace")
	}
	clock = base.Add(protocol.RemoteConsentTimeout + ConsentGrace)
	state, consent, reason, due, err := s.due(t.Context(), nil, sess)
	if err != nil || !due || state != protocol.RemoteStateTimedOut || consent != "timed_out" || reason != "no_answer" {
		t.Errorf("after the minute = %s %s %s %v %v", state, consent, reason, due, err)
	}

	sess.State, sess.PromptedAt = protocol.RemoteStateRequested, nil
	clock = promptBy
	state, consent, reason, due, _ = s.due(t.Context(), nil, sess)
	if !due || state != protocol.RemoteStateTimedOut || consent != "timed_out" || reason != "device_unreachable" {
		t.Errorf("never prompted = %s %s %s %v", state, consent, reason, due)
	}

	sess.State, sess.Consent = protocol.RemoteStateActive, "accepted"
	clock = sess.ExpiresAt
	state, _, reason, due, _ = s.due(t.Context(), nil, sess)
	if !due || state != protocol.RemoteStateEnded || reason != "expired" {
		t.Errorf("past expiry = %s %s %v", state, reason, due)
	}
}

func TestTURNCredentialIsCoturnsRESTScheme(t *testing.T) {
	secret := []byte("static-auth-secret")
	exp := time.Unix(1_900_000_000, 0)
	user, cred := TURNCredential(secret, exp, "sess-device")
	if user != strconv.FormatInt(exp.Unix(), 10)+":sess-device" {
		t.Errorf("username = %q", user)
	}
	mac := hmac.New(sha1.New, secret)
	mac.Write([]byte(user))
	if cred != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Errorf("credential does not verify")
	}
	s := &Service{now: time.Now, ice: ICEConfig{TURNURLs: []string{"turn:turn.example:3478"}, TURNSecret: secret,
		STUNURLs: []string{"stun:turn.example:3478"}}}
	id := uuid.New()
	cfg, err := s.ICE(store.RemoteSession{ID: id, State: protocol.RemoteStateAccepted, ExpiresAt: time.Now().Add(10 * time.Hour)}, SideDevice)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 2 || cfg.Servers[1].Username == "" || cfg.ExpiresAt.After(time.Now().Add(MaxSession+time.Minute)) {
		t.Errorf("ice = %+v", cfg)
	}
	if _, err := s.ICE(store.RemoteSession{State: protocol.RemoteStatePrompted}, SideDevice); !errors.Is(err, ErrState) {
		t.Errorf("credentials before consent: %v", err)
	}
}

func TestRequestInputNeedsAReasonOrATicket(t *testing.T) {
	for _, c := range []struct {
		in RequestInput
		ok bool
	}{
		{RequestInput{Reason: "Printer queue stuck since morning"}, true},
		{RequestInput{Ticket: "INC-4411"}, true},
		{RequestInput{Reason: "help"}, false},
		{RequestInput{Reason: "help", Ticket: "INC-1"}, true},
		{RequestInput{}, false},
		{RequestInput{Reason: "Line one\nline two of it"}, false},
		{RequestInput{Ticket: "T-1", Capabilities: []string{"teleport"}}, false},
	} {
		err := c.in.Normalise()
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.in, err)
		}
	}
	in := RequestInput{Ticket: "T-1", Capabilities: []string{"control", "control"}}
	if err := in.Normalise(); err != nil || strings.Join(in.Capabilities, ",") != "view,control" {
		t.Errorf("capabilities = %v %v", in.Capabilities, err)
	}
}

func TestInitials(t *testing.T) {
	for in, want := range map[string]string{
		"Asha Rao": "AR", "asha.rao@bank.example": "AR", "Ravi": "R", "": "?", "  ": "?",
		"Élodie Ñúñez García": "ÉÑ",
	} {
		if got := Initials(in); got != want {
			t.Errorf("Initials(%q) = %q, want %q", in, got, want)
		}
	}
}

// The audit summary names who, which device, why, the answer, what was
// used and how long -- and nothing that could rejoin a session.
func TestSummaryCarriesTheRecordAndNoSecret(t *testing.T) {
	start := time.Now().Add(-10 * time.Minute)
	end := time.Now()
	hash := sha256.Sum256([]byte("the-token"))
	sess := store.RemoteSession{
		ID: uuid.New(), DeviceID: uuid.New(), Hostname: "fin-laptop-7", TechnicianEmail: "asha@bank.example",
		Reason: "VPN drops every hour", State: protocol.RemoteStateEnded, Consent: "accepted",
		CapabilitiesRequested: []string{"view", "control"}, CapabilitiesGranted: []string{"control"},
		CapabilitiesUsed: []string{"view", "control"}, StartedAt: &start, EndedAt: &end, TokenHash: hash[:],
	}
	raw, err := json.Marshal(Summary(sess))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"asha@bank.example", "fin-laptop-7", "VPN drops", `"consent":"accepted"`,
		`"capabilities_used":["view","control"]`, `"duration_seconds":600`, "started_at", "ended_at"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %s: %s", want, s)
		}
	}
	for _, secret := range []string{"the-token", base64.StdEncoding.EncodeToString(hash[:]), "token_hash", "sdp"} {
		if strings.Contains(s, secret) {
			t.Errorf("summary carries %q", secret)
		}
	}
}
