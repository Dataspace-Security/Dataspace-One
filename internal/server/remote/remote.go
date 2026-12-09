// Package remote is the control-plane half of remote connect: a technician
// helping a person at a device, with that person's consent.
//
// The control plane never carries the screen. It holds the session's state,
// signs the grant the device verifies, relays the two WebRTC descriptions
// between the technician's browser and the device, mints short-lived TURN
// credentials, and writes the audit trail: who asked, why, what the person
// answered, what was granted and used, and how long it lasted.
//
// # States
//
//	requested -> prompted -> accepted | denied | timed_out
//	accepted  -> active -> ended
//
// and ended from any live state. A session the person does not answer within
// protocol.RemoteConsentTimeout is timed_out, which is a refusal. Deadlines
// are enforced here as well as on the device, so a device that never answers
// cannot leave a session hanging: Get settles a due session before it
// returns it, and Run sweeps every live session on a short tick.
//
// # Secrets
//
// The grant token is generated here, handed to the technician once and kept
// only as a SHA-256 hash that is cleared when the session ends. The SDP in the
// mailbox is deleted as soon as it is read and whenever a session ends. TURN
// credentials are derived on request from the shared secret and never stored.
// None of these is ever logged or written to the audit log; the tests assert
// it.
package remote

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- coturn's use-auth-secret scheme is defined as HMAC-SHA1
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Timings.
const (
	// DeliveryWindow is how long a device has, from the moment a session is
	// dispatched, to put the question to the person. An offline device's
	// session times out after it.
	DeliveryWindow = 30 * time.Second
	// ConsentGrace is added to protocol.RemoteConsentTimeout on the server, so
	// a device's own timeout, reported a moment late, is what is recorded.
	ConsentGrace = 10 * time.Second
	// ConnectWindow is how long an accepted session has to become active.
	ConnectWindow = 2 * time.Minute
	// MaxSession bounds a session from dispatch.
	MaxSession = 2 * time.Hour
	// ApprovalWindow is how long an unattended session waits for its second
	// person; changeapproval.ExpiryWindow.
	ApprovalWindow = 24 * time.Hour
	// sweepInterval is Run's tick.
	sweepInterval = 5 * time.Second
	// maxSignalBody bounds one SDP; 0115 checks the same.
	maxSignalBody = 65536
)

// Reason limits.
const (
	MinReasonLen = 10
	MaxReasonLen = 500
	MaxTicketLen = 100
)

// Errors a caller maps to HTTP statuses.
var (
	ErrDisabled        = errors.New("remote: remote connect is off for this workspace")
	ErrNotConfigured   = errors.New("remote: this deployment cannot sign remote grants (no key encryption key)")
	ErrInvalid         = errors.New("remote: invalid request")
	ErrUnattended      = errors.New("remote: unattended access is not allowed for this device")
	ErrDeviceRetired   = errors.New("remote: the device is retired")
	ErrState           = errors.New("remote: the session is not in a state that allows this")
	ErrBadToken        = errors.New("remote: the grant token does not match")
	ErrNotYours        = errors.New("remote: only the technician who started the session can do this")
	ErrSessionNotFound = store.ErrRemoteSessionNotFound
	ErrSessionLive     = store.ErrRemoteSessionLive
)

// KeySource is the tenant's bundle signing key: the key agents pin at
// enrolment. bundle.Service satisfies it.
type KeySource interface {
	EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error)
}

// ICEConfig is the deployment's STUN and TURN servers. TURNSecret is the
// coturn static-auth-secret (use-auth-secret); it is never logged.
type ICEConfig struct {
	STUNURLs   []string
	TURNURLs   []string
	TURNSecret []byte
}

// Options configure a Service. Sealer and Keys are needed to sign grants;
// without them Ready is false and every request answers ErrNotConfigured.
type Options struct {
	Sealer pki.Sealer
	Keys   KeySource
	ICE    ICEConfig
	Notify *notify.Service
	// Wake tells the agent long-poll for a device that a command is queued.
	Wake func(tenantID, deviceID uuid.UUID)
	Log  *slog.Logger
	Now  func() time.Time
}

// Service is remote connect.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	keys   KeySource
	ice    ICEConfig
	notify *notify.Service
	wake   func(tenantID, deviceID uuid.UUID)
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	signers map[uuid.UUID]cachedSigner

	mailbox *mailbox
}

type cachedSigner struct {
	public  string
	key     *pki.SigningKey
	expires time.Time
}

// New builds the service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{
		db: db, sealer: opt.Sealer, keys: opt.Keys, ice: opt.ICE, notify: opt.Notify,
		wake: opt.Wake, log: opt.Log, now: opt.Now,
		signers: map[uuid.UUID]cachedSigner{}, mailbox: newMailbox(),
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// SetClock replaces the clock. Tests only.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SetWake replaces the device wake-up. Wiring only.
func (s *Service) SetWake(w func(tenantID, deviceID uuid.UUID)) { s.wake = w }

// Ready reports whether grants can be signed.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.keys != nil }

// Actor is the console user acting, for the audit row.
type Actor struct {
	UserID uuid.UUID
	Email  string
	// Extra is added to the audit row's detail: the step-up record and an
	// elevation grant, which the API layer knows about and this one does not.
	Extra map[string]any
}

// --- Settings ------------------------------------------------------------------

// Remote connect is on for a workspace only while both of its switches are:
// the Security controls capability (protocol.CapabilityRemoteConnect, the
// switch every device holds in its signed ops document and checks before it
// accepts a session) and these settings. Every path that hands a session, a
// grant or a signal to a device or a technician checks both, inside the
// transaction that acts on them.

// enabledTx reads the settings and reports whether remote connect is on.
func enabledTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (store.RemoteSettings, bool, error) {
	settings, err := store.RemoteSettingsTx(ctx, tx, tenantID)
	if err != nil {
		return store.RemoteSettings{}, false, err
	}
	if !settings.Enabled {
		return settings, false, nil
	}
	on, err := store.TenantCapabilityEnabledTx(ctx, tx, tenantID, protocol.CapabilityRemoteConnect)
	if err != nil {
		return store.RemoteSettings{}, false, err
	}
	return settings, on, nil
}

// Enabled reports whether remote connect is on for the workspace: the
// Security controls capability and the settings both.
func (s *Service) Enabled(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var on bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		_, on, err = enabledTx(ctx, tx, tenantID)
		return err
	})
	return on, err
}

// Settings returns the workspace's remote connect settings.
func (s *Service) Settings(ctx context.Context, tenantID uuid.UUID) (store.RemoteSettings, error) {
	return s.db.RemoteSettingsFor(ctx, tenantID)
}

// SetSettings stores the settings and audits the change, in one transaction.
func (s *Service) SetSettings(ctx context.Context, tenantID uuid.UUID, in store.RemoteSettings, by Actor) (store.RemoteSettings, error) {
	if in.RecordingRetentionDays == 0 {
		in.RecordingRetentionDays = store.DefaultRemoteRecordingRetentionDays
	}
	if in.RecordingRetentionDays < 1 || in.RecordingRetentionDays > 90 {
		return store.RemoteSettings{}, fmt.Errorf("%w: keep recordings between 1 and 90 days", ErrInvalid)
	}
	if in.RecordingEnabled {
		// The schema, the grant and the consent card carry recording (the
		// person is told first, and the session row says when a recording
		// expires), but nothing captures one yet. Saying "this session will
		// be recorded" while nothing records would be a false statement to
		// the person at the device, so it cannot be switched on until it can.
		return store.RemoteSettings{}, fmt.Errorf("%w: session recording is not available yet", ErrInvalid)
	}
	if !in.Enabled {
		// Off is off: nothing beneath it stays on to surprise anyone when it
		// is next switched on.
		in.UnattendedEnabled = false
		in.RecordingEnabled = false
	}
	now := s.now()
	var ended []uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := store.RemoteSettingsTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if err := store.SetRemoteSettingsTx(ctx, tx, tenantID, in, &by.UserID, now); err != nil {
			return err
		}
		if before.Enabled && !in.Enabled {
			// Switching remote connect off ends every session in flight.
			if ended, err = s.endAllTx(ctx, tx, tenantID, by); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, tenantID, by, "remote.settings.update", "remote_connect_settings", tenantID.String(), map[string]any{
			"enabled": in.Enabled, "unattended_enabled": in.UnattendedEnabled,
			"recording_enabled": in.RecordingEnabled, "recording_retention_days": in.RecordingRetentionDays,
			"was_enabled": before.Enabled, "was_unattended_enabled": before.UnattendedEnabled,
			"was_recording_enabled": before.RecordingEnabled,
		})
	})
	if err != nil {
		return store.RemoteSettings{}, err
	}
	for _, id := range ended {
		s.mailbox.notify(id)
	}
	return s.db.RemoteSettingsFor(ctx, tenantID)
}

// endAllTx ends every live session in the workspace because remote connect
// was switched off.
func (s *Service) endAllTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, by Actor) ([]uuid.UUID, error) {
	ids, err := store.LiveRemoteSessionIDsTx(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	var ended []uuid.UUID
	for _, id := range ids {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, id, true)
		if err != nil {
			return nil, err
		}
		if err := s.closeDisabledTx(ctx, tx, &sess, by); err != nil {
			return nil, err
		}
		ended = append(ended, id)
	}
	return ended, nil
}

// closeDisabledTx ends one live session because remote connect is off.
func (s *Service) closeDisabledTx(ctx context.Context, tx pgx.Tx, sess *store.RemoteSession, by Actor) error {
	consent := ""
	if sess.Consent == "pending" {
		consent = "cancelled"
	}
	return s.closeTx(ctx, tx, sess, protocol.RemoteStateEnded, consent, "remote_connect_disabled", "system", by)
}

// CapabilitySwitchedOff ends every session in flight when the owner switches
// the remote connect capability off under Security controls, as switching
// the settings off does.
func (s *Service) CapabilitySwitchedOff(ctx context.Context, tenantID uuid.UUID, by Actor) error {
	var ended []uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ended, err = s.endAllTx(ctx, tx, tenantID, by)
		return err
	})
	for _, id := range ended {
		s.mailbox.notify(id)
	}
	return err
}

// DeviceGate is the check every device-side path makes before it hands the
// device a session, a signal or ICE credentials: remote connect must be on.
// While it is off, a live session of this device's is ended
// (remote_connect_disabled) and ErrDisabled is returned with the session as
// it now stands, so the device can be told where it is. A session that is
// not this device's is ErrSessionNotFound, never distinguished.
func (s *Service) DeviceGate(ctx context.Context, tenantID, deviceID, sessionID uuid.UUID) (store.RemoteSession, error) {
	var out store.RemoteSession
	var off, ended bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, on, err := enabledTx(ctx, tx, tenantID)
		if err != nil || on {
			return err
		}
		off = true
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		if sess.DeviceID != deviceID {
			return ErrSessionNotFound
		}
		if live(sess.State) {
			// Committed: the session ends whatever the device is told.
			if err := s.closeDisabledTx(ctx, tx, &sess, Actor{}); err != nil {
				return err
			}
			ended = true
		}
		out = sess
		return nil
	})
	if ended {
		s.mailbox.notify(sessionID)
	}
	if err != nil {
		return store.RemoteSession{}, err
	}
	if off {
		return out, ErrDisabled
	}
	return out, nil
}

// SessionOfCommand reads the session id out of a queued remote_session
// command's payload (the signed grant this service wrote). Not a
// verification: the row is the server's own; the device verifies the grant.
func SessionOfCommand(payload json.RawMessage) (uuid.UUID, error) {
	var signed protocol.SignedRemoteGrant
	if err := json.Unmarshal(payload, &signed); err != nil {
		return uuid.Nil, fmt.Errorf("%w: malformed remote session command", ErrInvalid)
	}
	var g protocol.RemoteGrant
	if err := json.Unmarshal(signed.Payload, &g); err != nil {
		return uuid.Nil, fmt.Errorf("%w: malformed remote grant", ErrInvalid)
	}
	id, err := uuid.Parse(g.SessionID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: malformed session id", ErrInvalid)
	}
	return id, nil
}

// SetTag tags a device server or kiosk, or clears the tag with "".
func (s *Service) SetTag(ctx context.Context, tenantID, deviceID uuid.UUID, tag string, by Actor) error {
	if tag != "" && tag != "server" && tag != "kiosk" {
		return fmt.Errorf("%w: a device is tagged server or kiosk, or not at all", ErrInvalid)
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from devices where tenant_id = $1 and id = $2)`,
			tenantID, deviceID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return store.ErrDeviceNotFound
		}
		before, err := store.RemoteTagTx(ctx, tx, tenantID, deviceID)
		if err != nil {
			return err
		}
		if err := store.SetRemoteTagTx(ctx, tx, tenantID, deviceID, tag, &by.UserID, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, by, "remote.device.tag", "device", deviceID.String(), map[string]any{
			"tag": tag, "was": before,
		})
	})
}

// --- Requesting a session --------------------------------------------------------

// RequestInput is a technician asking for a session.
type RequestInput struct {
	DeviceID     uuid.UUID
	Reason       string
	Ticket       string
	Capabilities []string
	Unattended   bool
}

// Normalise validates and cleans the input. Exported for the API's checks.
func (in *RequestInput) Normalise() error {
	in.Reason = strings.TrimSpace(in.Reason)
	in.Ticket = strings.TrimSpace(in.Ticket)
	if hasControl(in.Reason) || hasControl(in.Ticket) {
		return fmt.Errorf("%w: the reason contains control characters", ErrInvalid)
	}
	if in.Reason == "" && in.Ticket == "" {
		return fmt.Errorf("%w: say why you are connecting, or give the ticket or incident id", ErrInvalid)
	}
	if in.Reason != "" && in.Ticket == "" && utf8.RuneCountInString(in.Reason) < MinReasonLen {
		return fmt.Errorf("%w: write at least %d characters, or give a ticket id", ErrInvalid, MinReasonLen)
	}
	if utf8.RuneCountInString(in.Reason) > MaxReasonLen {
		return fmt.Errorf("%w: keep the reason under %d characters", ErrInvalid, MaxReasonLen)
	}
	if utf8.RuneCountInString(in.Ticket) > MaxTicketLen {
		return fmt.Errorf("%w: keep the ticket id under %d characters", ErrInvalid, MaxTicketLen)
	}
	caps := []string{protocol.RemoteCapView}
	for _, c := range in.Capabilities {
		if !slices.Contains(protocol.RemoteCapabilities, c) {
			return fmt.Errorf("%w: unknown capability %q", ErrInvalid, c)
		}
		if !slices.Contains(caps, c) {
			caps = append(caps, c)
		}
	}
	in.Capabilities = caps
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// Request starts a session. An attended session is dispatched to the device
// at once and the grant token is returned; it is the only time the token
// exists outside the technician's browser. An unattended session waits for a
// second person (the API files the change approval and calls AttachApproval)
// and is dispatched by Dispatch once approved.
func (s *Service) Request(ctx context.Context, tenantID uuid.UUID, in RequestInput, by Actor) (store.RemoteSession, string, error) {
	if !s.Ready() {
		return store.RemoteSession{}, "", ErrNotConfigured
	}
	if err := in.Normalise(); err != nil {
		return store.RemoteSession{}, "", err
	}
	var signer *pki.SigningKey
	if !in.Unattended {
		var err error
		if signer, err = s.signer(ctx, tenantID); err != nil {
			return store.RemoteSession{}, "", err
		}
	}
	now := s.now().UTC()
	var out store.RemoteSession
	var token string
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		settings, on, err := enabledTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if !on {
			return ErrDisabled
		}
		parties, err := store.RemotePartiesTx(ctx, tx, tenantID, by.UserID, in.DeviceID)
		if err != nil {
			return err
		}
		if parties.DeviceRetired {
			return ErrDeviceRetired
		}
		if in.Unattended {
			tag, err := store.RemoteTagTx(ctx, tx, tenantID, in.DeviceID)
			if err != nil {
				return err
			}
			if !settings.UnattendedEnabled || (tag != "server" && tag != "kiosk") {
				return ErrUnattended
			}
		}
		uid := by.UserID
		sess := store.RemoteSession{
			ID: store.NewID(), TenantID: tenantID, DeviceID: in.DeviceID, Hostname: parties.Hostname,
			TechnicianID: &uid, TechnicianEmail: parties.TechnicianEmail, TechnicianName: parties.TechnicianName,
			Reason: in.Reason, Ticket: in.Ticket, CapabilitiesRequested: in.Capabilities,
			CapabilitiesGranted: []string{}, CapabilitiesUsed: []string{},
			Unattended: in.Unattended, State: protocol.RemoteStateRequested, Consent: "pending",
			Recorded: settings.RecordingEnabled, RequestedAt: now, ExpiresAt: now.Add(ApprovalWindow),
		}
		if err := store.InsertRemoteSessionTx(ctx, tx, sess); err != nil {
			return err
		}
		if !in.Unattended {
			if token, err = s.dispatchTx(ctx, tx, &sess, settings, parties.Organisation, signer, now); err != nil {
				return err
			}
		}
		if err := s.audit(ctx, tx, tenantID, by, "remote.session.request", "remote_session", sess.ID.String(), map[string]any{
			"device_id": sess.DeviceID.String(), "hostname": sess.Hostname,
			"reason": sess.Reason, "ticket": sess.Ticket, "capabilities": sess.CapabilitiesRequested,
			"unattended": sess.Unattended, "recorded": sess.Recorded,
		}); err != nil {
			return err
		}
		out = sess
		return nil
	})
	if err != nil {
		return store.RemoteSession{}, "", err
	}
	if !in.Unattended {
		s.wakeDevice(tenantID, out.DeviceID)
	}
	return out, token, nil
}

// AttachApproval records the change approval an unattended session waits on.
func (s *Service) AttachApproval(ctx context.Context, tenantID, sessionID, approvalID uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		sess.ApprovalID = &approvalID
		return store.UpdateRemoteSessionTx(ctx, tx, sess)
	})
}

// Abandon ends a session that never got going -- an unattended request whose
// approval could not be filed. Not audited as a consent outcome; the request
// row already says it was asked for.
func (s *Service) Abandon(ctx context.Context, tenantID, sessionID uuid.UUID, by Actor) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		if !live(sess.State) {
			return nil
		}
		return s.closeTx(ctx, tx, &sess, protocol.RemoteStateEnded, "cancelled", "approval_not_filed", "technician", by)
	})
}

// ApproveUnattendedTx marks an unattended session approved by its second
// person. Runs inside the change approval's deciding transaction.
func (s *Service) ApproveUnattendedTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID, approvalID uuid.UUID) (store.RemoteSession, error) {
	sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
	if err != nil {
		return store.RemoteSession{}, err
	}
	// The approval is attached right after it is filed; one decided in that
	// instant is still this session's, and one naming another is not.
	if sess.ApprovalID == nil {
		sess.ApprovalID = &approvalID
	} else if *sess.ApprovalID != approvalID {
		return store.RemoteSession{}, ErrState
	}
	if !sess.Unattended || sess.State != protocol.RemoteStateRequested || sess.Consent != "pending" || sess.DispatchedAt != nil {
		return store.RemoteSession{}, ErrState
	}
	now := s.now().UTC()
	sess.Consent = "unattended"
	sess.DecidedAt = &now
	if err := store.UpdateRemoteSessionTx(ctx, tx, sess); err != nil {
		return store.RemoteSession{}, err
	}
	return sess, nil
}

// Dispatch sends an approved unattended session to the device and returns
// its grant token. Only the technician who asked may.
func (s *Service) Dispatch(ctx context.Context, tenantID, sessionID uuid.UUID, by Actor) (store.RemoteSession, string, error) {
	if !s.Ready() {
		return store.RemoteSession{}, "", ErrNotConfigured
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return store.RemoteSession{}, "", err
	}
	now := s.now().UTC()
	var out store.RemoteSession
	var token string
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		if sess.TechnicianID == nil || *sess.TechnicianID != by.UserID {
			return ErrNotYours
		}
		if !sess.Unattended || sess.State != protocol.RemoteStateRequested || sess.Consent != "unattended" || sess.DispatchedAt != nil {
			return ErrState
		}
		settings, on, err := enabledTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if !on || !settings.UnattendedEnabled {
			return ErrDisabled
		}
		parties, err := store.RemotePartiesTx(ctx, tx, tenantID, by.UserID, sess.DeviceID)
		if err != nil {
			return err
		}
		if token, err = s.dispatchTx(ctx, tx, &sess, settings, parties.Organisation, signer, now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, by, "remote.session.dispatch", "remote_session", sess.ID.String(), map[string]any{
			"device_id": sess.DeviceID.String(), "hostname": sess.Hostname, "unattended": true,
		}); err != nil {
			return err
		}
		out = sess
		return nil
	})
	if err != nil {
		return store.RemoteSession{}, "", err
	}
	s.wakeDevice(tenantID, out.DeviceID)
	return out, token, nil
}

// dispatchTx makes the grant token, signs the grant and queues it for the
// device.
func (s *Service) dispatchTx(ctx context.Context, tx pgx.Tx, sess *store.RemoteSession, settings store.RemoteSettings,
	organisation string, signer *pki.SigningKey, now time.Time) (string, error) {

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("remote: grant token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))

	promptBy := now.Add(DeliveryWindow)
	expires := now.Add(MaxSession)
	name := sess.TechnicianName
	if name == "" {
		name = sess.TechnicianEmail
	}
	g := protocol.RemoteGrant{
		SessionID: sess.ID.String(), TenantID: sess.TenantID.String(), DeviceID: sess.DeviceID.String(),
		Technician: protocol.RemoteTechnician{
			Name: name, Email: sess.TechnicianEmail, Organisation: organisation, Initials: Initials(name),
		},
		Reason: sess.Reason, Ticket: sess.Ticket, Capabilities: sess.CapabilitiesRequested,
		Unattended: sess.Unattended, Recorded: settings.RecordingEnabled, TokenSHA256: sum[:],
		IssuedAt: now, PromptBy: promptBy, ExpiresAt: expires,
	}
	if settings.RecordingEnabled {
		g.RecordingRetention = settings.RecordingRetentionDays
	}
	signed, err := protocol.SignRemoteGrant(g, signer.Sign)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(signed)
	if err != nil {
		return "", err
	}
	cmdID, err := store.InsertCommandTx(ctx, tx, sess.TenantID, sess.DeviceID, protocol.CommandKindRemoteSession,
		payload, sess.TechnicianID, now)
	if err != nil {
		return "", err
	}
	sess.TokenHash = sum[:]
	sess.CommandID = &cmdID
	sess.DispatchedAt = &now
	sess.PromptBy = &promptBy
	sess.ExpiresAt = expires
	sess.Recorded = settings.RecordingEnabled
	if err := store.UpdateRemoteSessionTx(ctx, tx, *sess); err != nil {
		return "", err
	}
	return token, nil
}

// Initials is the two letters on the technician card when there is no photo.
func Initials(name string) string {
	name = strings.TrimSpace(name)
	if at := strings.IndexByte(name, '@'); at > 0 {
		name = strings.NewReplacer(".", " ", "_", " ", "-", " ").Replace(name[:at])
	}
	var out []rune
	for _, f := range strings.Fields(name) {
		r, _ := utf8.DecodeRuneInString(f)
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			out = append(out, unicode.ToUpper(r))
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// --- Reading -----------------------------------------------------------------------

// Get returns a session, settling it first if a deadline has passed: a
// session whose person never answered reads as timed_out the moment the
// minute is up, not when the next sweep happens to run.
func (s *Service) Get(ctx context.Context, tenantID, sessionID uuid.UUID) (store.RemoteSession, error) {
	if err := s.settle(ctx, tenantID, sessionID); err != nil && !errors.Is(err, ErrSessionNotFound) {
		return store.RemoteSession{}, err
	}
	return s.db.GetRemoteSession(ctx, tenantID, sessionID)
}

// List returns the history.
func (s *Service) List(ctx context.Context, tenantID uuid.UUID, f store.RemoteSessionFilter) ([]store.RemoteSession, error) {
	return s.db.ListRemoteSessions(ctx, tenantID, f)
}

// CheckToken reports whether token is the session's grant token. A session
// that has ended holds no hash, so no token matches it; it is then ErrBadToken
// like any other mismatch, not a distinct error, because an ended session has
// no live token to be wrong about.
func CheckToken(sess store.RemoteSession, token string) error {
	if len(sess.TokenHash) != sha256.Size || token == "" {
		return ErrBadToken
	}
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], sess.TokenHash) == 1 {
		return nil
	}
	return ErrBadToken
}

// --- The technician ends it ----------------------------------------------------------

// End ends a live session from the console.
func (s *Service) End(ctx context.Context, tenantID, sessionID uuid.UUID, by Actor) (store.RemoteSession, error) {
	var out store.RemoteSession
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		if !live(sess.State) {
			out = sess
			return nil
		}
		consent := ""
		if sess.Consent == "pending" {
			consent = "cancelled"
		}
		if err := s.closeTx(ctx, tx, &sess, protocol.RemoteStateEnded, consent, "technician_ended", "technician", by); err != nil {
			return err
		}
		out = sess
		return nil
	})
	if err != nil {
		return store.RemoteSession{}, err
	}
	s.mailbox.notify(sessionID)
	return out, nil
}

// --- The device reports --------------------------------------------------------------

// DeviceReport applies what the device says happened. The device is the one
// the client certificate names; a session that is not that device's is
// ErrSessionNotFound, never distinguished.
func (s *Service) DeviceReport(ctx context.Context, tenantID, deviceID, sessionID uuid.UUID, rep protocol.RemoteStateReport) (store.RemoteSession, error) {
	if err := s.settle(ctx, tenantID, sessionID); err != nil && !errors.Is(err, ErrSessionNotFound) {
		return store.RemoteSession{}, err
	}
	var out store.RemoteSession
	var startedUnattended bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		if sess.DeviceID != deviceID {
			return ErrSessionNotFound
		}
		device := Actor{}
		now := s.now().UTC()
		if rep.LocalUser != "" && len(rep.LocalUser) <= 128 && !hasControl(rep.LocalUser) {
			sess.LocalUser = rep.LocalUser
		}
		changed := false

		switch {
		case rep.State == "" || rep.State == sess.State:
			// A capability report, or a repeat of a state already recorded.
		case !Allowed(sess, rep.State):
			return ErrState
		default:
			changed = true
			switch rep.State {
			case protocol.RemoteStatePrompted:
				sess.State = rep.State
				sess.PromptedAt = &now
			case protocol.RemoteStateAccepted:
				sess.State = rep.State
				if !sess.Unattended {
					sess.Consent = "accepted"
					sess.DecidedAt = &now
				}
				if err := s.audit(ctx, tx, tenantID, device, "remote.session.consent", "remote_session", sess.ID.String(), map[string]any{
					"outcome": sess.Consent, "local_user": sess.LocalUser, "device_id": sess.DeviceID.String(),
					"hostname": sess.Hostname, "technician": sess.TechnicianEmail,
				}); err != nil {
					return err
				}
			case protocol.RemoteStateActive:
				sess.State = rep.State
				sess.StartedAt = &now
				startedUnattended = sess.Unattended
			case protocol.RemoteStateDenied:
				if err := s.closeTx(ctx, tx, &sess, rep.State, "denied", "user_denied", "user", device); err != nil {
					return err
				}
			case protocol.RemoteStateTimedOut:
				if err := s.closeTx(ctx, tx, &sess, rep.State, "timed_out", "no_answer", "device", device); err != nil {
					return err
				}
			case protocol.RemoteStateEnded:
				consent := ""
				if sess.Consent == "pending" {
					consent = "unavailable"
				}
				by := "device"
				if rep.Reason == "user_disconnected" {
					by = "user"
				}
				if err := s.closeTx(ctx, tx, &sess, rep.State, consent, cleanReason(rep.Reason), by, device); err != nil {
					return err
				}
			}
		}

		if live(sess.State) {
			if err := s.capabilitiesTx(ctx, tx, &sess, rep, device); err != nil {
				return err
			}
		}
		if changed || live(sess.State) {
			if err := store.UpdateRemoteSessionTx(ctx, tx, sess); err != nil {
				return err
			}
		}
		out = sess
		return nil
	})
	if err != nil {
		return store.RemoteSession{}, err
	}
	s.mailbox.notify(sessionID)
	if startedUnattended && s.notify != nil {
		s.notify.Emit(context.WithoutCancel(ctx), tenantID, notify.RemoteUnattended, notify.Payload{
			Title: "Unattended remote session on " + out.Hostname,
			Body:  out.TechnicianEmail + " connected without anyone at the device to ask. Reason: " + reasonLine(out),
			Link:  "/remote/" + out.ID.String(),
		})
	}
	return out, nil
}

// capabilitiesTx applies a grant, a revocation and usage. Only what the
// grant allowed may be granted; only what was granted (or view) may be used.
func (s *Service) capabilitiesTx(ctx context.Context, tx pgx.Tx, sess *store.RemoteSession, rep protocol.RemoteStateReport, device Actor) error {
	for _, change := range []struct {
		cap   string
		grant bool
	}{{rep.Granted, true}, {rep.Revoked, false}} {
		c := change.cap
		if c == "" {
			continue
		}
		if c == protocol.RemoteCapView || !slices.Contains(sess.CapabilitiesRequested, c) {
			return fmt.Errorf("%w: %q was not part of this session's grant", ErrInvalid, c)
		}
		if sess.State != protocol.RemoteStateActive {
			return ErrState
		}
		has := slices.Contains(sess.CapabilitiesGranted, c)
		if change.grant == has {
			continue
		}
		if change.grant {
			sess.CapabilitiesGranted = append(sess.CapabilitiesGranted, c)
		} else {
			sess.CapabilitiesGranted = slices.DeleteFunc(sess.CapabilitiesGranted, func(x string) bool { return x == c })
		}
		action := "remote.session.capability.granted"
		if !change.grant {
			action = "remote.session.capability.revoked"
		}
		if err := s.audit(ctx, tx, sess.TenantID, device, action, "remote_session", sess.ID.String(), map[string]any{
			"capability": c, "local_user": sess.LocalUser, "device_id": sess.DeviceID.String(),
			"technician": sess.TechnicianEmail,
		}); err != nil {
			return err
		}
	}
	for _, c := range rep.Used {
		if c != protocol.RemoteCapView && !slices.Contains(sess.CapabilitiesGranted, c) {
			continue
		}
		if !slices.Contains(sess.CapabilitiesUsed, c) {
			sess.CapabilitiesUsed = append(sess.CapabilitiesUsed, c)
		}
	}
	return s.actionsTx(ctx, tx, sess, rep.Actions, device)
}

// remoteActionAudit names the audit action for each control action.
var remoteActionAudit = map[string]string{
	protocol.RemoteActionSecureAttention: "remote.session.secure_attention",
	protocol.RemoteActionPaste:           "remote.session.paste",
}

// actionsTx records the one-off control actions the device applied
// (gaps-p8, GB8): Ctrl+Alt+Del and clipboard pastes. They ride on control,
// so they count only while the session is active and the person has granted
// control; a paste is recorded by its length, never its text.
func (s *Service) actionsTx(ctx context.Context, tx pgx.Tx, sess *store.RemoteSession, actions []protocol.RemoteAction, device Actor) error {
	if len(actions) == 0 {
		return nil
	}
	if sess.State != protocol.RemoteStateActive || !slices.Contains(sess.CapabilitiesGranted, protocol.RemoteCapControl) {
		return nil
	}
	if len(actions) > 20 {
		actions = actions[:20]
	}
	for _, a := range actions {
		action, ok := remoteActionAudit[a.Kind]
		if !ok {
			continue
		}
		detail := map[string]any{
			"local_user": sess.LocalUser, "device_id": sess.DeviceID.String(),
			"hostname": sess.Hostname, "technician": sess.TechnicianEmail,
		}
		if a.Kind == protocol.RemoteActionPaste {
			detail["chars"] = min(max(a.Chars, 0), protocol.RemotePasteMax)
		}
		if err := s.audit(ctx, tx, sess.TenantID, device, action, "remote_session", sess.ID.String(), detail); err != nil {
			return err
		}
	}
	return nil
}

// AddNote saves a technician's note on a session and writes it to the audit
// log in the same transaction (gaps-p8, GB8). The person at the device never
// sees it. Notes can be added after the session ends: what was found is often
// written up afterwards.
func (s *Service) AddNote(ctx context.Context, tenantID, sessionID uuid.UUID, by Actor, body string) (store.RemoteSessionNote, error) {
	body = strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	if body == "" {
		return store.RemoteSessionNote{}, fmt.Errorf("%w: the note is empty", ErrInvalid)
	}
	if n := utf8.RuneCountInString(body); n > store.RemoteNoteMax {
		return store.RemoteSessionNote{}, fmt.Errorf("%w: a note is at most %d characters", ErrInvalid, store.RemoteNoteMax)
	}
	for _, r := range body {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return store.RemoteSessionNote{}, fmt.Errorf("%w: the note contains a control character", ErrInvalid)
		}
	}
	var out store.RemoteSessionNote
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, false)
		if err != nil {
			return err
		}
		var author *uuid.UUID
		if by.UserID != uuid.Nil {
			uid := by.UserID
			author = &uid
		}
		out, err = store.AddRemoteSessionNoteTx(ctx, tx, tenantID, sess.ID, author, by.Email, body, s.now())
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, by, "remote.session.note", "remote_session", sess.ID.String(), map[string]any{
			"note": body, "chars": utf8.RuneCountInString(body),
			"device_id": sess.DeviceID.String(), "hostname": sess.Hostname,
		})
	})
	if err != nil {
		return store.RemoteSessionNote{}, err
	}
	return out, nil
}

func cleanReason(r string) string {
	r = strings.TrimSpace(r)
	if r == "" {
		return "ended"
	}
	var b strings.Builder
	for _, c := range r {
		if c == '_' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "ended"
	}
	return b.String()
}

func reasonLine(sess store.RemoteSession) string {
	switch {
	case sess.Reason != "" && sess.Ticket != "":
		return sess.Reason + " (" + sess.Ticket + ")"
	case sess.Reason != "":
		return sess.Reason
	}
	return sess.Ticket
}

// --- The state machine -------------------------------------------------------------

func live(state string) bool {
	switch state {
	case protocol.RemoteStateRequested, protocol.RemoteStatePrompted,
		protocol.RemoteStateAccepted, protocol.RemoteStateActive:
		return true
	}
	return false
}

// Live reports whether a state is one a session can still move on from.
func Live(state string) bool { return live(state) }

// Allowed reports whether a session may move to the state a device reports.
// It is the whole state machine, as the device sees it.
func Allowed(sess store.RemoteSession, to string) bool {
	from := sess.State
	switch to {
	case protocol.RemoteStatePrompted:
		return from == protocol.RemoteStateRequested && !sess.Unattended && sess.DispatchedAt != nil
	case protocol.RemoteStateAccepted:
		if sess.Unattended {
			// Nobody is asked: approved by a second person, then dispatched.
			return from == protocol.RemoteStateRequested && sess.Consent == "unattended" && sess.DispatchedAt != nil
		}
		return from == protocol.RemoteStatePrompted
	case protocol.RemoteStateDenied, protocol.RemoteStateTimedOut:
		return !sess.Unattended && (from == protocol.RemoteStatePrompted || from == protocol.RemoteStateRequested)
	case protocol.RemoteStateActive:
		return from == protocol.RemoteStateAccepted
	case protocol.RemoteStateEnded:
		return live(from)
	}
	return false
}

// closeTx moves a session to a terminal state: clears its token, empties its
// mailbox and writes the one audit entry every session has, whatever became
// of it.
func (s *Service) closeTx(ctx context.Context, tx pgx.Tx, sess *store.RemoteSession, state, consent, reason, endedBy string, by Actor) error {
	now := s.now().UTC()
	sess.State = state
	if consent != "" {
		sess.Consent = consent
	}
	if sess.DecidedAt == nil && (state == protocol.RemoteStateDenied || state == protocol.RemoteStateTimedOut) {
		sess.DecidedAt = &now
	}
	sess.EndedAt = &now
	sess.EndReason = reason
	sess.EndedBy = endedBy
	sess.TokenHash = nil
	if sess.Recorded && sess.StartedAt != nil {
		settings, err := store.RemoteSettingsTx(ctx, tx, sess.TenantID)
		if err != nil {
			return err
		}
		exp := now.Add(time.Duration(settings.RecordingRetentionDays) * 24 * time.Hour)
		sess.RecordingExpiresAt = &exp
	}
	if err := store.UpdateRemoteSessionTx(ctx, tx, *sess); err != nil {
		return err
	}
	if err := store.DeleteRemoteSignalsTx(ctx, tx, sess.TenantID, sess.ID); err != nil {
		return err
	}
	return s.audit(ctx, tx, sess.TenantID, by, "remote.session.closed", "remote_session", sess.ID.String(), Summary(*sess))
}

// Summary is the audit record of a whole session: who, which device, why,
// what the person answered, what was granted and used, and when and for how
// long. It never contains the token, its hash, an SDP or a TURN credential.
func Summary(sess store.RemoteSession) map[string]any {
	out := map[string]any{
		"session_id": sess.ID.String(), "technician": sess.TechnicianEmail,
		"technician_name": sess.TechnicianName, "device_id": sess.DeviceID.String(),
		"hostname": sess.Hostname, "reason": sess.Reason, "ticket": sess.Ticket,
		"unattended": sess.Unattended, "state": sess.State, "consent": sess.Consent,
		"local_user":             sess.LocalUser,
		"capabilities_requested": sess.CapabilitiesRequested,
		"capabilities_granted":   nonNil(sess.CapabilitiesGranted),
		"capabilities_used":      nonNil(sess.CapabilitiesUsed),
		"requested_at":           sess.RequestedAt.UTC().Format(time.RFC3339),
		"end_reason":             sess.EndReason, "ended_by": sess.EndedBy, "recorded": sess.Recorded,
	}
	if sess.StartedAt != nil {
		out["started_at"] = sess.StartedAt.UTC().Format(time.RFC3339)
	}
	if sess.EndedAt != nil {
		out["ended_at"] = sess.EndedAt.UTC().Format(time.RFC3339)
		if sess.StartedAt != nil {
			out["duration_seconds"] = int64(sess.EndedAt.Sub(*sess.StartedAt).Seconds())
		}
	}
	if sess.ApprovalID != nil {
		out["change_approval"] = sess.ApprovalID.String()
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// settle applies whichever deadline a live session has passed.
func (s *Service) settle(ctx context.Context, tenantID, sessionID uuid.UUID) error {
	var ended bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		sess, err := store.RemoteSessionTx(ctx, tx, tenantID, sessionID, true)
		if err != nil {
			return err
		}
		state, consent, reason, due, err := s.due(ctx, tx, sess)
		if err != nil || !due {
			return err
		}
		ended = true
		return s.closeTx(ctx, tx, &sess, state, consent, reason, "system", Actor{})
	})
	if ended {
		s.mailbox.notify(sessionID)
	}
	return err
}

// due decides whether a session has passed a deadline, and what it becomes.
func (s *Service) due(ctx context.Context, tx pgx.Tx, sess store.RemoteSession) (state, consent, reason string, ok bool, err error) {
	if !live(sess.State) {
		return "", "", "", false, nil
	}
	now := s.now()
	pending := ""
	if sess.Consent == "pending" {
		pending = "timed_out"
	}
	switch {
	case !now.Before(sess.ExpiresAt):
		if sess.State == protocol.RemoteStateRequested && sess.DispatchedAt == nil {
			return protocol.RemoteStateEnded, "approval_denied", "approval_expired", true, nil
		}
		if sess.State == protocol.RemoteStatePrompted || sess.State == protocol.RemoteStateRequested {
			return protocol.RemoteStateTimedOut, pending, "expired", true, nil
		}
		return protocol.RemoteStateEnded, "", "expired", true, nil
	case sess.State == protocol.RemoteStateRequested && sess.PromptBy != nil && !now.Before(*sess.PromptBy):
		if sess.Unattended {
			return protocol.RemoteStateEnded, "", "device_unreachable", true, nil
		}
		return protocol.RemoteStateTimedOut, "timed_out", "device_unreachable", true, nil
	case sess.State == protocol.RemoteStatePrompted && sess.PromptedAt != nil &&
		!now.Before(sess.PromptedAt.Add(protocol.RemoteConsentTimeout+ConsentGrace)):
		return protocol.RemoteStateTimedOut, "timed_out", "no_answer", true, nil
	case sess.State == protocol.RemoteStateAccepted && connectBase(sess) != nil && !now.Before(connectBase(sess).Add(ConnectWindow)):
		return protocol.RemoteStateEnded, "", "peer_failed", true, nil
	case sess.State == protocol.RemoteStateRequested && sess.DispatchedAt == nil && sess.ApprovalID != nil:
		status, err := store.ChangeApprovalStatusTx(ctx, tx, sess.TenantID, *sess.ApprovalID)
		if err != nil {
			return "", "", "", false, err
		}
		if status != store.ChangeStatusPending && status != store.ChangeStatusApproved {
			return protocol.RemoteStateEnded, "approval_denied", "approval_" + status, true, nil
		}
	}
	return "", "", "", false, nil
}

// connectBase is when an accepted session's connect window starts: the
// person's answer, or for an unattended session its dispatch (its approval
// may be hours older).
func connectBase(sess store.RemoteSession) *time.Time {
	base := sess.DecidedAt
	if sess.DispatchedAt != nil && (base == nil || sess.DispatchedAt.After(*base)) {
		base = sess.DispatchedAt
	}
	return base
}

// Sweep settles every live session that may be past a deadline.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	refs, err := s.db.RemoteSessionsDue(ctx, s.now(), protocol.RemoteConsentTimeout+ConsentGrace, ConnectWindow)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range refs {
		if err := s.settle(ctx, r.TenantID, r.SessionID); err != nil {
			s.log.Warn("remote: settle session", "err", err, "session_id", r.SessionID)
			continue
		}
		n++
	}
	return n, nil
}

// Run sweeps until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("remote: sweep", "err", err)
		}
	}
}

// --- Signalling ------------------------------------------------------------------

// Sides of a session.
const (
	SideTechnician = "technician"
	SideDevice     = "device"
)

func other(side string) string {
	if side == SideTechnician {
		return SideDevice
	}
	return SideTechnician
}

// PostSignal leaves an SDP (or a goodbye) for the other side. The session
// must be accepted or active: nothing is exchanged before the person says
// yes.
func (s *Service) PostSignal(ctx context.Context, sess store.RemoteSession, side, kind, body string) error {
	switch {
	case side == SideTechnician && kind != protocol.RemoteSignalOffer && kind != protocol.RemoteSignalBye,
		side == SideDevice && kind != protocol.RemoteSignalAnswer && kind != protocol.RemoteSignalBye:
		return fmt.Errorf("%w: %s cannot send %q", ErrInvalid, side, kind)
	}
	if len(body) > maxSignalBody {
		return fmt.Errorf("%w: the description is too large", ErrInvalid)
	}
	if sess.State != protocol.RemoteStateAccepted && sess.State != protocol.RemoteStateActive {
		return ErrState
	}
	if _, err := s.db.PostRemoteSignal(ctx, sess.TenantID, sess.ID, side, kind, body); err != nil {
		return err
	}
	s.mailbox.notify(sess.ID)
	return nil
}

// PollSignals waits up to wait for messages from the other side after the
// cursor, and returns them with the session's state. Messages up to the
// cursor are deleted: they have been read.
func (s *Service) PollSignals(ctx context.Context, tenantID, sessionID uuid.UUID, side string, after int64, wait time.Duration) (protocol.RemoteSignalBatch, error) {
	deadline := time.Now().Add(wait)
	for {
		ch := s.mailbox.wait(sessionID)
		sess, err := s.Get(ctx, tenantID, sessionID)
		if err != nil {
			s.mailbox.done(sessionID, ch)
			return protocol.RemoteSignalBatch{}, err
		}
		rows, err := s.db.TakeRemoteSignals(ctx, tenantID, sessionID, other(side), after)
		if err != nil {
			s.mailbox.done(sessionID, ch)
			return protocol.RemoteSignalBatch{}, err
		}
		batch := protocol.RemoteSignalBatch{Signals: []protocol.RemoteSignal{}, State: sess.State}
		for _, r := range rows {
			batch.Signals = append(batch.Signals, protocol.RemoteSignal{Seq: r.Seq, Kind: r.Kind, Body: r.Body})
		}
		remaining := time.Until(deadline)
		if len(batch.Signals) > 0 || !live(sess.State) || remaining <= 0 {
			s.mailbox.done(sessionID, ch)
			return batch, nil
		}
		// Another replica's write is not announced here; look again after a
		// second at most.
		step := min(remaining, time.Second)
		select {
		case <-ctx.Done():
			s.mailbox.done(sessionID, ch)
			return batch, nil
		case <-ch:
		case <-time.After(step):
		}
		s.mailbox.done(sessionID, ch)
	}
}

// ICE returns the ICE servers for one side, with a TURN credential minted
// now (TURN REST API: the username is the expiry and a label, the password
// an HMAC of it under the shared secret). The credential lasts until the
// session's own expiry, at most MaxSession.
func (s *Service) ICE(sess store.RemoteSession, side string) (protocol.RemoteICEConfig, error) {
	if sess.State != protocol.RemoteStateAccepted && sess.State != protocol.RemoteStateActive {
		return protocol.RemoteICEConfig{}, ErrState
	}
	now := s.now()
	expires := sess.ExpiresAt
	if expires.After(now.Add(MaxSession)) {
		expires = now.Add(MaxSession)
	}
	out := protocol.RemoteICEConfig{Servers: []protocol.RemoteICEServer{}, ExpiresAt: expires.UTC()}
	if len(s.ice.STUNURLs) > 0 {
		out.Servers = append(out.Servers, protocol.RemoteICEServer{URLs: slices.Clone(s.ice.STUNURLs)})
	}
	if len(s.ice.TURNURLs) > 0 && len(s.ice.TURNSecret) > 0 {
		user, cred := TURNCredential(s.ice.TURNSecret, expires, sess.ID.String()+"-"+side)
		out.Servers = append(out.Servers, protocol.RemoteICEServer{
			URLs: slices.Clone(s.ice.TURNURLs), Username: user, Credential: cred,
		})
	}
	return out, nil
}

// TURNCredential is coturn's use-auth-secret scheme: username
// "<unix expiry>:<label>", password base64(HMAC-SHA1(secret, username)).
func TURNCredential(secret []byte, expires time.Time, label string) (username, credential string) {
	username = fmt.Sprintf("%d:%s", expires.Unix(), label)
	mac := hmac.New(sha1.New, secret)
	mac.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// --- Plumbing --------------------------------------------------------------------

func (s *Service) wakeDevice(tenantID, deviceID uuid.UUID) {
	if s.wake != nil {
		s.wake(tenantID, deviceID)
	}
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, by Actor, action, targetType, target string, detail map[string]any) error {
	for k, v := range by.Extra {
		if _, taken := detail[k]; !taken {
			detail[k] = v
		}
	}
	body, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	e := store.AuditEntry{
		TenantID: tenantID, OccurredAt: s.now(), Action: action,
		TargetType: targetType, TargetID: target, Detail: body,
	}
	if by.UserID != uuid.Nil {
		uid := by.UserID
		e.ActorID = &uid
		e.ActorEmail = by.Email
	}
	_, err = s.db.AppendAuditTx(ctx, tx, e)
	return err
}

// signer loads the tenant's active bundle signing key, through a cache.
func (s *Service) signer(ctx context.Context, tenantID uuid.UUID) (*pki.SigningKey, error) {
	rec, err := s.keys.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("remote: signing key: %w", err)
	}
	now := time.Now()
	s.mu.Lock()
	if c, ok := s.signers[tenantID]; ok && c.public == string(rec.PublicKey) && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()
	key, err := pki.LoadSigningKey(ctx, rec.PublicKey, rec.PrivateKey, s.sealer)
	if err != nil {
		return nil, fmt.Errorf("remote: load signing key: %w", err)
	}
	s.mu.Lock()
	s.signers[tenantID] = cachedSigner{public: string(rec.PublicKey), key: key, expires: now.Add(5 * time.Minute)}
	s.mu.Unlock()
	return key, nil
}

// mailbox wakes signal polls on this replica when something changes for a
// session. Another replica's change is caught by the poll's one-second look.
type mailbox struct {
	mu      sync.Mutex
	waiters map[uuid.UUID]map[chan struct{}]struct{}
}

func newMailbox() *mailbox {
	return &mailbox{waiters: map[uuid.UUID]map[chan struct{}]struct{}{}}
}

func (m *mailbox) wait(id uuid.UUID) chan struct{} {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	if m.waiters[id] == nil {
		m.waiters[id] = map[chan struct{}]struct{}{}
	}
	m.waiters[id][ch] = struct{}{}
	m.mu.Unlock()
	return ch
}

func (m *mailbox) done(id uuid.UUID, ch chan struct{}) {
	m.mu.Lock()
	delete(m.waiters[id], ch)
	if len(m.waiters[id]) == 0 {
		delete(m.waiters, id)
	}
	m.mu.Unlock()
}

func (m *mailbox) notify(id uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.waiters[id] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// HasTURN reports whether a TURN relay is configured.
func (s *Service) HasTURN() bool {
	return s != nil && len(s.ice.TURNURLs) > 0 && len(s.ice.TURNSecret) > 0
}
