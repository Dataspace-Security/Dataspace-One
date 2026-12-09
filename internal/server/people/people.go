// Package people decides how a user reference is shown: as recorded, or as
// a stable per-tenant pseudonym until a case is opened.
//
// DSS ONE records policy events, not people. A tenant that wants its
// analysts to triage without knowing whose activity they are looking at
// turns on "Show pseudonyms until a case is opened"; every list, export and
// outbound feed then shows "User 7F3A2C" in place of the recorded user, and
// the real name appears only when an analyst opens or assigns the case
// (audited as a reveal), or to a role holding rbac.PeopleIdentify. With
// four-eyes reveal on (PRD 38, the default) neither of those: one member
// asks and a different member approves, for a set window
// (internal/server/api/reveal_requests.go).
//
// This package is the one place that rule is written down on the server.
// Every list handler, the lake export, the SIEM forwarder and the webhooks
// ask a View, so a new list gets the same rule by calling the same method.
//
// # The pseudonym
//
// HMAC-SHA256 of the normalised user reference under a 32-byte key that is
// the tenant's own, sealed at rest with the deployment's key-encryption key
// (pki.Sealer -- the local AES key, or the customer's KMS). Stable: the same
// person is the same pseudonym on every page and every day, so an analyst
// can see a pattern without seeing a name. Per tenant: the same person in
// two tenants has two unrelated pseudonyms. Not reversible without the key,
// and the key never leaves this process unsealed.
//
// Six hex digits (24 bits). Four would collide within a few hundred users
// (two people sharing a pseudonym is worse than a slightly longer label);
// six keep a collision unlikely below a few thousand users in one tenant.
package people

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// KeyBytes is the size of a tenant's pseudonym key.
const KeyBytes = 32

// Hidden is what a list shows for a user when pseudonyms are on but the key
// could not be opened (a KMS outage): nothing about the person, rather than
// the real name.
const Hidden = "User (hidden)"

// Pseudonym is the stable label for ref under key: "User 7F3A2C". Empty for
// an empty ref, so "unknown user" stays unknown.
func Pseudonym(key []byte, ref string) string {
	ref = normalise(ref)
	if ref == "" {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dssone:pseudonym:v1:"))
	mac.Write([]byte(ref))
	sum := mac.Sum(nil)
	return "User " + strings.ToUpper(hex.EncodeToString(sum[:3]))
}

// normalise makes "CORP\A.Sharma " and "corp\a.sharma" the same person, the
// way a directory would.
func normalise(ref string) string {
	return strings.ToLower(strings.TrimSpace(ref))
}

// View is how one reader sees user references. The zero value shows them as
// recorded (pseudonyms off, or a reader allowed to see names).
type View struct {
	on  bool
	key []byte // nil with on: the key could not be opened; show Hidden
}

// Plain is the view that shows every user as recorded.
func Plain() View { return View{} }

// Opaque is the view for a reader whose view could not be worked out (the
// setting could not be read): every user is Hidden. Failing closed.
func Opaque() View { return View{on: true} }

// Payload returns a copy of an outbound notice (a webhook's data) with the
// user fields it may carry -- "actor_user", "user_ref", "user" -- shown
// under this view. The original map is not changed.
func (v View) Payload(data map[string]any) map[string]any {
	if !v.on || data == nil {
		return data
	}
	out := make(map[string]any, len(data))
	for k, val := range data {
		if s, ok := val.(string); ok && (k == "actor_user" || k == "user_ref" || k == "user") {
			val, _ = v.User(s, false)
		}
		out[k] = val
	}
	return out
}

// Pseudonymous reports whether this view hides real names.
func (v View) Pseudonymous() bool { return v.on }

// User returns what to show for ref, and whether it is a pseudonym.
// revealed is true when the record belongs to a case that has been opened,
// which shows the real name whatever the setting.
func (v View) User(ref string, revealed bool) (string, bool) {
	if !v.on || revealed || strings.TrimSpace(ref) == "" {
		return ref, false
	}
	if v.key == nil {
		return Hidden, true
	}
	return Pseudonym(v.key, ref), true
}

// profileDir finds the account name in a home-directory path: Windows'
// C:\Users\<name>\, macOS's /Users/<name>/ and Linux's /home/<name>/. An
// event's file path names its user as plainly as actor_user does.
var profileDir = regexp.MustCompile(`(?i)(\\users\\|/users/|/home/)([^\\/]+)`)

// Path returns what to show for a file path: as recorded, or with the
// account name in a home directory replaced by "~" while pseudonyms hide
// the user. revealed works as it does for User.
func (v View) Path(path string, revealed bool) string {
	if !v.on || revealed || path == "" {
		return path
	}
	return profileDir.ReplaceAllString(path, "${1}~")
}

// Matches reports whether a reader's search term names ref under this view:
// the recorded reference with pseudonyms off, the pseudonym with them on.
// A reader who sees pseudonyms cannot find a person by name, which would
// otherwise turn a search box into a lookup table from names to pseudonyms.
func (v View) Matches(ref, term string) bool {
	term = strings.TrimSpace(term)
	if term == "" {
		return true
	}
	shown, _ := v.User(ref, false)
	return strings.EqualFold(shown, term)
}

// Resolver builds Views from a tenant's settings.
type Resolver struct {
	db     *store.DB
	sealer pki.Sealer

	mu   sync.Mutex
	keys map[uuid.UUID]cachedKey
}

type cachedKey struct {
	sealed []byte
	key    []byte
	until  time.Time
}

// keyCacheTTL bounds how long an unsealed key is kept in memory. Long
// enough that a busy console does not ask the KMS on every list; short
// enough that revoking the deployment key takes effect within minutes.
const keyCacheTTL = 5 * time.Minute

// NewResolver returns a Resolver. A nil sealer means the deployment has no
// key-encryption key: pseudonyms then cannot be switched on (NewKey fails),
// and a tenant that has them on shows Hidden.
func NewResolver(db *store.DB, sealer pki.Sealer) *Resolver {
	return &Resolver{db: db, sealer: sealer, keys: map[uuid.UUID]cachedKey{}}
}

// ErrNoSealer is NewKey without a key-encryption key to seal with.
var ErrNoSealer = errors.New("people: pseudonyms need a key-encryption key; configure one first")

// NewKey makes a fresh pseudonym key and returns it sealed, for storing the
// first time a tenant switches pseudonyms on.
func (r *Resolver) NewKey(ctx context.Context) ([]byte, error) {
	if r == nil || r.sealer == nil {
		return nil, ErrNoSealer
	}
	key := make([]byte, KeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("people: key: %w", err)
	}
	sealed, err := r.sealer.Seal(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("people: seal key: %w", err)
	}
	return sealed, nil
}

// ForTenant is the tenant's view with nobody's permissions applied: what an
// export, the SIEM and webhooks use. An error means the setting could not be
// read; a key that could not be opened is not an error -- the view shows
// Hidden instead of the real name.
func (r *Resolver) ForTenant(ctx context.Context, tenantID uuid.UUID) (View, error) {
	if r == nil || r.db == nil {
		return View{}, nil
	}
	on, sealed, err := r.db.PseudonymSettings(ctx, tenantID)
	if err != nil {
		return View{}, err
	}
	if !on {
		return View{}, nil
	}
	return View{on: true, key: r.open(ctx, tenantID, sealed)}, nil
}

func (r *Resolver) open(ctx context.Context, tenantID uuid.UUID, sealed []byte) []byte {
	if len(sealed) == 0 || r.sealer == nil {
		return nil
	}
	now := time.Now()
	r.mu.Lock()
	c, ok := r.keys[tenantID]
	r.mu.Unlock()
	if ok && now.Before(c.until) && hmac.Equal(c.sealed, sealed) {
		return c.key
	}
	key, err := r.sealer.Open(ctx, sealed)
	if err != nil || len(key) != KeyBytes {
		return nil
	}
	r.mu.Lock()
	r.keys[tenantID] = cachedKey{sealed: sealed, key: key, until: now.Add(keyCacheTTL)}
	r.mu.Unlock()
	return key
}
