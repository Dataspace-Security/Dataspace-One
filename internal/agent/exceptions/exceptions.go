// Package exceptions holds the approved exceptions this device enforces: the
// signed document the control plane sends it, and the offline codes a person
// has typed in, both kept across restarts and both checked against the
// device's own clock on every decision.
//
// Nothing here is believed because of where it is stored. The document is
// verified under the pinned tenant key when it arrives and again when it is
// read back from disk; a redeemed code is kept as the code itself and
// re-verified against the device key on load. Editing the state file can
// therefore remove an exception (which only makes enforcement stricter) but
// cannot add one.
package exceptions

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// MaxFailures wrong codes are allowed per FailureWindow; past that, code entry
// is refused until the window has moved on. With a 34-bit tag this puts a
// forged code far beyond anyone's patience (see internal/exceptioncode).
const (
	MaxFailures   = 5
	FailureWindow = 15 * time.Minute
)

// stateFile is where the store persists, inside the agent's data directory.
const stateFile = "exceptions.json"

// maxNotices bounds the notices waiting for the person to visit a page.
const maxNotices = 8

// Notice is something to tell the person on their next page: an exception
// they asked for was approved until a time, or declined.
type Notice struct {
	Status     string     `json:"status"` // protocol.ApprovalStatusApproved or ...Denied
	PolicyName string     `json:"policy_name,omitempty"`
	Until      *time.Time `json:"until,omitempty"`
	Note       string     `json:"note,omitempty"`
	// Once is set when what was approved is a single use, not a time box.
	Once bool `json:"once,omitempty"`
}

// Options configure a Store.
type Options struct {
	// Dir is the agent's data directory. Empty keeps everything in memory.
	Dir      string
	DeviceID string
	// Pinned is the tenant key pinned at enrolment.
	Pinned ed25519.PublicKey
	Now    func() time.Time
	Log    *slog.Logger
}

// redeemed is an offline code a person typed in and the agent accepted.
type redeemed struct {
	// Code is the normalised code, kept so it can be re-verified on load.
	Code       string    `json:"code"`
	PolicyID   string    `json:"policy_id"`
	PolicyName string    `json:"policy_name,omitempty"`
	Seq        int       `json:"seq"`
	Expires    time.Time `json:"expires"`
}

type persisted struct {
	Signed   *protocol.SignedExceptionGrants `json:"signed,omitempty"`
	Codes    []redeemed                      `json:"codes,omitempty"`
	Used     map[string]time.Time            `json:"used,omitempty"`
	Notified map[string]time.Time            `json:"notified,omitempty"`
	Failures []time.Time                     `json:"failures,omitempty"`
}

// Store is the device's exceptions.
type Store struct {
	opt Options

	mu       sync.Mutex
	signed   *protocol.SignedExceptionGrants
	doc      *protocol.ExceptionGrants
	codes    []redeemed
	used     map[string]time.Time
	notified map[string]time.Time
	failures []time.Time
	notices  []Notice
	// claims are single-use grants a decision in flight holds (Claim): kept
	// out of Grants for every other decision until that one settles, so
	// one "approve once" waives exactly one operation however many workers
	// decide at the same moment. In memory only: a restart drops them, and
	// a claim never settled lapses after ClaimTTL.
	claims map[string]time.Time
}

// ClaimTTL bounds how long a decision may hold a single-use grant without
// settling it. Every decision settles within seconds; this only stops a
// claim lost to a bug from hiding the grant until restart.
const ClaimTTL = 2 * time.Minute

// Open loads what the device held, verifying all of it again.
func Open(opt Options) *Store {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	s := &Store{opt: opt, used: map[string]time.Time{}, notified: map[string]time.Time{}, claims: map[string]time.Time{}}
	if opt.Dir == "" {
		return s
	}
	raw, err := os.ReadFile(filepath.Join(opt.Dir, stateFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			opt.Log.Warn("exceptions: could not read saved state; starting with none", "err", err)
		}
		return s
	}
	var p persisted
	if err := json.Unmarshal(raw, &p); err != nil {
		opt.Log.Warn("exceptions: saved state is unreadable; starting with none", "err", err)
		return s
	}
	if p.Signed != nil {
		if doc, err := p.Signed.Open(opt.Pinned, opt.DeviceID); err == nil {
			s.signed, s.doc = p.Signed, &doc
		} else {
			opt.Log.Warn("exceptions: saved document does not verify; ignoring it", "err", err)
		}
	}
	for k, v := range p.Used {
		s.used[k] = v
	}
	for k, v := range p.Notified {
		s.notified[k] = v
	}
	s.failures = p.Failures
	now := opt.Now()
	for _, c := range p.Codes {
		claim, err := s.verifyLocked(c.Code, []string{c.PolicyID}, now)
		if err != nil {
			continue // expired, or not genuine: either way, not honoured
		}
		c.Seq, c.Expires = claim.Seq, claim.Expires
		s.codes = append(s.codes, c)
	}
	return s
}

// Seq is the sequence number of the document held, 0 for none.
func (s *Store) Seq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return 0
	}
	return s.doc.Seq
}

// ErrStale means a document older than the one held was offered.
var ErrStale = errors.New("exceptions: document is older than the one held")

// Apply verifies and adopts a document from the control plane, and queues a
// notice for every decision the person has not yet been told about.
func (s *Store) Apply(signed protocol.SignedExceptionGrants) error {
	doc, err := signed.Open(s.opt.Pinned, s.opt.DeviceID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc != nil && doc.Seq < s.doc.Seq {
		return fmt.Errorf("%w: offered %d, holding %d", ErrStale, doc.Seq, s.doc.Seq)
	}
	s.signed, s.doc = &signed, &doc

	now := s.opt.Now()
	for _, d := range doc.Decisions {
		if _, told := s.notified[d.ApprovalID]; told {
			continue
		}
		s.notified[d.ApprovalID] = d.DecidedAt
		n := Notice{Status: d.Status, PolicyName: d.PolicyName, Note: d.Note}
		if d.Status == protocol.ApprovalStatusApproved {
			if d.Expires == nil || !now.Before(*d.Expires) {
				continue // revoked or lapsed before anyone saw it
			}
			n.Until = d.Expires
			for _, g := range doc.Grants {
				if g.ApprovalID == d.ApprovalID && g.Once {
					n.Once = true
				}
			}
		}
		s.notices = append(s.notices, n)
	}
	if len(s.notices) > maxNotices {
		s.notices = s.notices[len(s.notices)-maxNotices:]
	}
	s.pruneLocked(now)
	return s.saveLocked()
}

// TakeNotices returns and forgets the notices waiting to be shown.
func (s *Store) TakeNotices() []Notice {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.notices
	s.notices = nil
	return out
}

// Grants returns the exceptions in force at now, for the evaluator.
func (s *Store) Grants(now time.Time) []policy.Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []policy.Grant
	if s.doc != nil {
		for _, g := range s.doc.Grants {
			pg := policy.Grant{
				ID: g.ID, PolicyID: g.PolicyID, Users: g.Users, Domains: g.Domains,
				Channels: g.Channels, Operations: g.Operations,
				Devices: []string{s.opt.DeviceID}, Expires: g.Expires, Once: g.Once,
			}
			if _, spent := s.used[onceKey(g.ID)]; g.Once && spent {
				continue
			}
			if g.Once && s.claimedLocked(g.ID, now) {
				continue
			}
			if pg.ActiveAt(now) {
				out = append(out, pg)
			}
		}
	}
	for _, c := range s.codes {
		if s.revokedLocked(c.Seq, c.Expires) || !now.Before(c.Expires) {
			continue
		}
		out = append(out, policy.Grant{
			ID:       "code:" + exceptioncode.CodeKey(c.Seq, c.Expires),
			PolicyID: c.PolicyID, Devices: []string{s.opt.DeviceID}, Expires: c.Expires,
		})
	}
	return out
}

// Policy is one policy a code may be for: the ones in the verified bundle.
type Policy struct {
	ID   string
	Name string
}

// Redeemed is what an accepted code granted.
type Redeemed struct {
	PolicyID   string
	PolicyName string
	Expires    time.Time
}

// Errors a person may be told about a code, beyond exceptioncode's own.
var (
	ErrTooManyTries = errors.New("exceptions: too many wrong codes; wait a few minutes and try again")
	ErrUsed         = errors.New("exceptions: that code has already been used")
	ErrRevoked      = errors.New("exceptions: that code has been withdrawn")
	ErrNoKey        = errors.New("exceptions: this device has not yet received what it needs to check codes")
)

// Redeem checks a code a person typed against the policies this device holds
// and, if it is genuine, unused and unexpired, applies it until its expiry.
func (s *Store) Redeem(typed string, policies []Policy) (Redeemed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now()
	s.pruneLocked(now)
	if len(s.failures) >= MaxFailures {
		return Redeemed{}, ErrTooManyTries
	}
	if s.doc == nil || len(s.doc.CodeKey) != exceptioncode.KeySize {
		return Redeemed{}, ErrNoKey
	}
	norm, err := exceptioncode.Normalize(typed)
	if err != nil {
		// A slip of the fingers is not a guess; it does not count.
		return Redeemed{}, err
	}
	ids := make([]string, 0, len(policies))
	names := make(map[string]string, len(policies))
	for _, p := range policies {
		ids = append(ids, p.ID)
		names[p.ID] = p.Name
	}
	claim, err := s.verifyLocked(norm, ids, now)
	if err != nil {
		if errors.Is(err, exceptioncode.ErrInvalid) {
			s.failures = append(s.failures, now)
			_ = s.saveLocked()
		}
		return Redeemed{}, err
	}
	if s.revokedLocked(claim.Seq, claim.Expires) {
		return Redeemed{}, ErrRevoked
	}
	if _, ok := s.used[claim.Key()]; ok {
		return Redeemed{}, ErrUsed
	}
	s.used[claim.Key()] = claim.Expires
	s.codes = append(s.codes, redeemed{
		Code: norm, PolicyID: claim.PolicyID, PolicyName: names[claim.PolicyID],
		Seq: claim.Seq, Expires: claim.Expires,
	})
	if err := s.saveLocked(); err != nil {
		s.opt.Log.Warn("exceptions: could not save a redeemed code; it holds until restart", "err", err)
	}
	return Redeemed{PolicyID: claim.PolicyID, PolicyName: names[claim.PolicyID], Expires: claim.Expires}, nil
}

func (s *Store) verifyLocked(code string, policyIDs []string, now time.Time) (exceptioncode.Claim, error) {
	if s.doc == nil {
		return exceptioncode.Claim{}, ErrNoKey
	}
	return exceptioncode.Verify(s.doc.CodeKey, s.opt.DeviceID, code, policyIDs, now)
}

func (s *Store) revokedLocked(seq int, expires time.Time) bool {
	if s.doc == nil {
		return false
	}
	key := exceptioncode.CodeKey(seq, expires)
	for _, r := range s.doc.RevokedCodes {
		if exceptioncode.CodeKey(r.Seq, r.Expires) == key {
			return true
		}
	}
	return false
}

// pruneLocked forgets what can no longer matter: lapsed codes and their
// single-use records, failures outside the window, and decisions too old to
// be sent again.
func (s *Store) pruneLocked(now time.Time) {
	kept := s.codes[:0]
	for _, c := range s.codes {
		if now.Before(c.Expires) {
			kept = append(kept, c)
		}
	}
	s.codes = kept
	for k, exp := range s.used {
		if !now.Before(exp) {
			delete(s.used, k)
		}
	}
	recent := s.failures[:0]
	for _, f := range s.failures {
		if now.Sub(f) < FailureWindow {
			recent = append(recent, f)
		}
	}
	s.failures = recent
	for id, at := range s.notified {
		if now.Sub(at) > 8*24*time.Hour {
			delete(s.notified, id)
		}
	}
}

// saveLocked writes the state atomically, owner-only: it holds the device's
// code key, which is protected like the device's private key beside it.
func (s *Store) saveLocked() error {
	if s.opt.Dir == "" {
		return nil
	}
	codes := append([]redeemed(nil), s.codes...)
	sort.Slice(codes, func(i, j int) bool { return codes[i].Expires.Before(codes[j].Expires) })
	body, err := json.Marshal(persisted{
		Signed: s.signed, Codes: codes, Used: s.used, Notified: s.notified, Failures: s.failures,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.opt.Dir, 0o700); err != nil {
		return err
	}
	final := filepath.Join(s.opt.Dir, stateFile)
	temp := final + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil {
		return fmt.Errorf("exceptions: write state: %w", err)
	}
	if err := os.Rename(temp, final); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("exceptions: commit state: %w", err)
	}
	return nil
}

// onceKey is where a spent single-use grant is remembered in Store.used,
// beside redeemed codes' keys.
func onceKey(grantID string) string { return "once:" + grantID }

// claimedLocked reports whether a decision in flight holds the grant.
func (s *Store) claimedLocked(grantID string, now time.Time) bool {
	at, ok := s.claims[grantID]
	if !ok {
		return false
	}
	if now.Sub(at) >= ClaimTTL {
		delete(s.claims, grantID)
		return false
	}
	return true
}

// onceGrantLocked returns the single-use grant id names, if it is one.
func (s *Store) onceGrantLocked(grantID string) (protocol.ExceptionGrant, bool) {
	if s.doc == nil || grantID == "" {
		return protocol.ExceptionGrant{}, false
	}
	for _, g := range s.doc.Grants {
		if g.ID == grantID && g.Once {
			return g, true
		}
	}
	return protocol.ExceptionGrant{}, false
}

// Claim takes a grant a decision was waived by, for that decision alone,
// at the moment it is decided. available is false when the grant is a
// single-use one already spent or held by another decision in flight: the
// caller must decide again without it. held is true when this call took a
// single-use grant, which the caller must then settle -- ConsumeOnce when the
// operation it allowed went ahead, Release when it did not. Any other id (a
// time-boxed grant, a code) is always available and never held.
func (s *Store) Claim(grantID string) (held, available bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.onceGrantLocked(grantID)
	if !ok {
		return false, true
	}
	if _, spent := s.used[onceKey(g.ID)]; spent {
		return false, false
	}
	now := s.opt.Now()
	if s.claimedLocked(g.ID, now) {
		return false, false
	}
	s.claims[g.ID] = now
	return true, true
}

// Release gives back a single-use grant a decision claimed and did not use:
// the operation was refused, timed out, or is still waiting on the person.
func (s *Store) Release(grantID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.claims, grantID)
}

// ConsumeOnce spends the single-use grant id names, normally one a decision
// claimed and whose operation then went ahead: Grants stops returning it,
// across restarts, until it would have expired anyway. Reports whether a
// grant was spent. Any other id -- a time-boxed grant, a code -- is left
// alone.
//
// Editing the state file to forget a spent grant revives it at most until its
// expiry, the same exposure a time-boxed grant has by design; the server's
// record of the approval says it was given once.
func (s *Store) ConsumeOnce(grantID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.claims, grantID)
	if g, ok := s.onceGrantLocked(grantID); ok {
		if _, spent := s.used[onceKey(g.ID)]; spent {
			return false
		}
		s.used[onceKey(g.ID)] = g.Expires
		if err := s.saveLocked(); err != nil {
			s.opt.Log.Warn("exceptions: could not save a spent single-use grant; it stays spent until restart", "err", err)
		}
		return true
	}
	return false
}
