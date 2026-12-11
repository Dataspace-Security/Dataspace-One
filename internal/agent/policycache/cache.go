// Package policycache holds the agent's local policy bundle.
//
// This is what makes enforcement independent of the network. A device that
// cannot reach the control plane keeps applying the policy it has, indefinitely
// and unchanged; see docs/ARCHITECTURE.md §16 and docs/AGENT_PROTOCOL.md §4.
package policycache

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/privdir"
	"github.com/dataspace-security/dssone/internal/policy"
)

const (
	currentFile  = "bundle.json"
	previousFile = "bundle.prev.json"
	// floorFile is the anti-rollback record (DLP-3); see floorState.
	floorFile = "bundle.floor.json"
)

// floorState is what survives a restart about which bundle versions this
// cache has already moved past (DLP-3).
//
// Without it, load() verified with a floor of 0, so after a restart any
// validly signed bundle on disk was accepted -- including an old one somebody
// copied back into place, which is a rollback to a weaker policy that the
// in-memory check in Install never sees. Floor is the highest version Install
// accepted, lowered only by a deliberate Rollback; Previous is the one older
// version allowed as the fallback bundle.prev.json, which is the escape hatch
// load() has always had for a current file that no longer verifies.
//
// Not tamper-evident: whoever can rewrite this file can rewrite the bundle
// directory anyway. What it stops is an old, genuinely signed bundle being
// accepted on restart.
type floorState struct {
	Floor    int64 `json:"floor"`
	Previous int64 `json:"previous,omitempty"`
}

// There is deliberately no ErrNoBundle here. "No bundle installed" is a state
// this cache reports rather than a failure it returns: Bundle() gives nil,
// Version() gives 0, and load() treats an absent or unusable file as a normal
// first boot. A sentinel would suggest callers should branch on an error they
// will never receive.

// Cache stores and serves the active bundle.
//
// Reads are lock-free through an atomic pointer: the decision loop consults the
// bundle on every intercepted operation and must never block behind a policy
// update.
type Cache struct {
	dir       string
	pinnedKey ed25519.PublicKey

	current atomic.Pointer[policy.Bundle]

	mu        sync.Mutex
	installed time.Time
}

func Open(dir string, pinnedKey ed25519.PublicKey) (*Cache, error) {
	if len(pinnedKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("policycache: pinned key is %d bytes, want %d",
			len(pinnedKey), ed25519.PublicKeySize)
	}
	if err := privdir.Ensure(dir); err != nil {
		return nil, fmt.Errorf("policycache: create directory: %w", err)
	}

	c := &Cache{dir: dir, pinnedKey: pinnedKey}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

// load restores the bundle from disk, re-verifying it.
//
// Re-verifying on every start matters: the bundle has been sitting on a disk a
// local administrator can write to. Trusting it because we wrote it once would
// make the signature decorative.
func (c *Cache) load() error {
	floor, recorded := c.readFloor()
	for _, name := range []string{currentFile, previousFile} {
		body, err := os.ReadFile(filepath.Join(c.dir, name))
		if err != nil {
			continue
		}

		var signed policy.SignedBundle
		if err := json.Unmarshal(body, &signed); err != nil {
			continue
		}
		// DLP-3: verified against the persisted floor, not 0. Verify refuses
		// version <= its argument, hence the -1. The previous file may also be
		// exactly the version recorded as previous, and nothing older.
		bundle, err := signed.Verify(c.pinnedKey, floor.Floor-1)
		if err != nil && name == previousFile && floor.Previous > 0 && signed.Version == floor.Previous {
			bundle, err = signed.Verify(c.pinnedKey, floor.Previous-1)
		}
		if err != nil {
			continue
		}

		c.current.Store(bundle)
		c.mu.Lock()
		c.installed = time.Now()
		c.mu.Unlock()
		// An agent upgraded from before the floor existed starts recording
		// one from what it holds now.
		if !recorded {
			_ = c.writeFloor(floorState{Floor: bundle.Version})
		}
		return nil
	}
	// No usable bundle is not an error. The agent runs with no policy and
	// reports version 0, which is what makes a first-boot agent ask for one.
	return nil
}

// Bundle returns the active bundle, or nil when none is installed.
func (c *Cache) Bundle() *policy.Bundle { return c.current.Load() }

// FeatureOn reports whether a paid add-on capability is effective for this
// device, failing CLOSED.
//
// It returns true only when a verified bundle is installed AND that bundle's
// carried feature set has product->feature set to true. With no bundle (nil),
// a bundle that carries no feature set, or a product/feature the set does not
// mention, it returns false.
//
// The fail-closed-to-verified guarantee is structural, not a second check
// here: this cache only ever Stores a bundle that passed SignedBundle.Verify --
// load() verifies before the first Store and Install() verifies before every
// later Store -- so a *policy.Bundle reachable through Bundle() has already been
// signature-checked. A true from FeatureOn therefore already means "effective
// AND signature verified"; callers need not re-verify.
//
// This gate withholds PAID add-ons only. Core DLP enforcement must never be
// turned off by it (ADR-0004 fail-open): callers gate the add-on, not the
// decision loop.
func (c *Cache) FeatureOn(product, feature string) bool {
	b := c.current.Load()
	if b == nil || b.Features == nil {
		return false
	}
	return b.Features[product][feature]
}

// Version reports what the agent holds, for the policy long-poll and heartbeat.
func (c *Cache) Version() int64 {
	if b := c.current.Load(); b != nil {
		return b.Version
	}
	return 0
}

// Age reports how long since a bundle was installed. A bundle older than the
// tenant's max_policy_age raises a device health alert -- but never disables
// enforcement.
func (c *Cache) Age() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.installed.IsZero() {
		return 0
	}
	return time.Since(c.installed)
}

// Install verifies and activates a bundle.
//
// The order is deliberate: verify the signature, refuse a rollback, self-test
// the evaluator against the new rules, persist, and only then swap. Nothing
// takes effect until every one of those has passed, so a malformed or hostile
// bundle leaves the agent enforcing exactly what it was enforcing before.
func (c *Cache) Install(signed policy.SignedBundle) (*policy.Bundle, error) {
	bundle, err := signed.Verify(c.pinnedKey, c.Version())
	if err != nil {
		return nil, err
	}
	if err := selfTest(bundle); err != nil {
		return nil, fmt.Errorf("policycache: bundle failed self-test: %w", err)
	}

	body, err := json.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("policycache: encode bundle: %w", err)
	}
	held := c.Version()
	if err := c.persist(body); err != nil {
		return nil, err
	}
	// DLP-3: recorded after the bundle is on disk, so a crash between the two
	// leaves a current file at or above the floor rather than below it.
	floor := floorState{Floor: bundle.Version, Previous: held}
	if err := c.writeFloor(floor); err != nil {
		return nil, err
	}

	c.current.Store(bundle)
	c.mu.Lock()
	c.installed = time.Now()
	c.mu.Unlock()

	return bundle, nil
}

// readFloor loads the anti-rollback record; false when there is none yet.
func (c *Cache) readFloor() (floorState, bool) {
	var f floorState
	body, err := os.ReadFile(filepath.Join(c.dir, floorFile))
	if err != nil {
		return f, false
	}
	if err := json.Unmarshal(body, &f); err != nil {
		// Present but unreadable is not "no floor": treating it as 0 would
		// reopen the rollback the file exists to close. Nothing on disk is
		// accepted until the control plane sends a bundle.
		return floorState{Floor: 1<<62 - 1}, true
	}
	return f, true
}

// writeFloor persists the anti-rollback record atomically.
func (c *Cache) writeFloor(f floorState) error {
	body, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("policycache: encode version floor: %w", err)
	}
	path := filepath.Join(c.dir, floorFile)
	temp := path + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil {
		return fmt.Errorf("policycache: write version floor: %w", err)
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("policycache: commit version floor: %w", err)
	}
	return nil
}

// persist writes the new bundle and keeps the previous one for rollback.
func (c *Cache) persist(body []byte) error {
	current := filepath.Join(c.dir, currentFile)
	previous := filepath.Join(c.dir, previousFile)

	// Best effort: on first install there is nothing to keep.
	if _, err := os.Stat(current); err == nil {
		_ = os.Remove(previous)
		_ = os.Rename(current, previous)
	}

	temp := current + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil { // #nosec G703 -- a temp file in the agent's own data directory
		return fmt.Errorf("policycache: write bundle: %w", err)
	}
	if err := os.Rename(temp, current); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("policycache: commit bundle: %w", err)
	}
	return nil
}

// selfTest runs the evaluator over the new bundle with built-in fixtures before
// it is allowed to take effect.
//
// It is not checking that the rules are correct -- it cannot know that. It is
// checking that evaluating them terminates and does not panic, so a bundle that
// would crash the decision loop on the first intercepted file is caught here
// instead, on one synthetic input, before it is installed fleet-wide.
func selfTest(b *policy.Bundle) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("evaluation panicked: %v", v)
		}
	}()

	fixtures := []policy.Input{
		{
			At: time.Now(), Channel: policy.USB, Label: "RESTRICTED",
			Counts:     map[string]int{"aadhaar": 1},
			Confidence: map[string]float64{"aadhaar": 0.95},
			User:       "selftest@localhost", DeviceID: "selftest",
			Destination: policy.Destination{Kind: "removable"},
		},
		{
			At: time.Now(), Channel: policy.Clipboard, Label: "PUBLIC",
			Counts: map[string]int{}, Confidence: map[string]float64{},
		},
		// Empty input: catches conditions that assume a field is populated.
		{At: time.Now()},
	}

	for _, in := range fixtures {
		if d := policy.Evaluate(b, in); d.Verdict == "" {
			return errors.New("evaluation produced an empty verdict")
		}
	}
	return nil
}

// Rollback reactivates the previous bundle.
//
// The escape hatch for a bundle that verifies, self-tests, and then turns out
// to be blocking everyone's work. Recovering has to be possible without the
// network, because the network is one of the things a bad policy can break.
func (c *Cache) Rollback() (*policy.Bundle, error) {
	body, err := os.ReadFile(filepath.Join(c.dir, previousFile))
	if err != nil {
		return nil, fmt.Errorf("policycache: no previous bundle: %w", err)
	}

	var signed policy.SignedBundle
	if err := json.Unmarshal(body, &signed); err != nil {
		return nil, fmt.Errorf("policycache: decode previous bundle: %w", err)
	}
	// Version 0: a rollback is a deliberate move backwards, so the
	// anti-rollback check is the one thing that must not apply here.
	bundle, err := signed.Verify(c.pinnedKey, 0)
	if err != nil {
		return nil, err
	}

	held := c.Version()
	if err := c.persist(body); err != nil {
		return nil, err
	}
	// DLP-3: the floor follows a deliberate rollback down, so the bundle the
	// operator chose is still the one served after a restart.
	floor := floorState{Floor: bundle.Version, Previous: held}
	if err := c.writeFloor(floor); err != nil {
		return nil, err
	}
	c.current.Store(bundle)
	return bundle, nil
}
