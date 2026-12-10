package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The staging store holds everything the two-phase patch flow keeps on disk:
//
//	<DataDir>/patch/staged/<deploymentID>__<sha256>/
//	    payload.bin       the verified installer (absent until the download ends)
//	    payload.bin.part  a download in progress (resumed with Range)
//	    ticket.json       the SignedPatchTicket exactly as the server sent it
//	    state.json        StageState, written atomically (tmp + fsync + rename)
//
// The root is created with SecureStateDir (SYSTEM and Administrators only on
// Windows, 0700 elsewhere), so a standard user can neither plant a payload nor
// edit a state file.
//
// DECISION: staged payloads are hash-checked, NOT encrypted. The installer is
// vendor-signed public software that the OS would write to disk to run anyway,
// and encrypting it would add a key to manage without protecting anything the
// directory ACL does not. What protects the install is Stage.Verify: the payload
// is re-hashed and its size compared with the VERIFIED ticket every time, right
// before the installer runs, so a payload swapped or corrupted after staging is
// caught and installs nothing.

// Target states as the agent tracks (and reports) them. They are the server's
// state names, so a report needs no translation.
const (
	TargetAssigned      = protocol.PatchStateAssigned
	TargetDownloading   = protocol.PatchStateDownloading
	TargetStaged        = protocol.PatchStateStaged
	TargetInstalling    = protocol.PatchStateInstalling
	TargetInstalled     = protocol.PatchStateInstalled
	TargetFailed        = protocol.PatchStateFailed
	TargetDeferred      = protocol.PatchStateDeferred
	TargetPendingReboot = protocol.PatchStatePendingReboot
	// TargetPrestaged is local only: the payload of a deployment that is
	// still waiting for approval is downloaded and matches the signed hash.
	// Nothing installs from it; the approved install ticket for the same
	// deployment and hash turns it into an ordinary assignment (Put), and
	// the hash is checked again before the installer runs.
	TargetPrestaged = "prestaged"
)

const (
	payloadFile = "payload.bin"
	partSuffix  = ".part"
	ticketFile  = "ticket.json"
	stateFile   = "state.json"

	// DefaultStageCap bounds the bytes of staged payloads on one device.
	DefaultStageCap int64 = 10 << 30

	failedRetention    = 7 * 24 * time.Hour
	installedRetention = 24 * time.Hour
	partRetention      = 24 * time.Hour
)

// ErrStagedMismatch means the staged payload no longer matches the size or
// SHA-256 of the verified ticket. It wraps ErrUnverifiedPatch: nothing is
// installed from such a file.
var ErrStagedMismatch = fmt.Errorf("%w: staged payload does not match the signed hash/size", ErrUnverifiedPatch)

var (
	stageDeploymentRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	stageSHARe        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// StageState is the persisted progress of one assignment (state.json).
type StageState struct {
	// State is one of the Target* constants.
	State string `json:"state"`
	// Reported is the last state the server accepted for this target. A new
	// assignment starts at "assigned": the server sets that itself.
	Reported string `json:"reported"`
	// Attempts counts failed download attempts (and the install try).
	Attempts int `json:"attempts"`
	// RetryAfter holds the next attempt back (download backoff, preflight).
	RetryAfter    time.Time `json:"retry_after"`
	DeferredUntil time.Time `json:"deferred_until"`
	DeferCount    int       `json:"defer_count"`
	// PromptedAt is when the end user was last asked; the next prompt is due at
	// the later of the next defer step and PromptedAt plus one step.
	PromptedAt  time.Time `json:"prompted_at"`
	BytesDone   int64     `json:"bytes_done"`
	BytesTotal  int64     `json:"bytes_total"`
	LastError   string    `json:"last_error,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	ExitCode    int       `json:"exit_code,omitempty"`
	Interrupted bool      `json:"interrupted,omitempty"`
	// FromSite is true when the staged payload came from the site mirror,
	// reported once with the staged hop so the server can count site fetches.
	FromSite bool `json:"from_site,omitempty"`
	// Trigger is what started the last install (admin, user, deadline).
	Trigger string `json:"trigger,omitempty"`
	// AdminRequested remembers an admin install request that arrived outside
	// the maintenance window, so the install happens when the window opens.
	AdminRequested    bool   `json:"admin_requested,omitempty"`
	AdminIgnoreWindow bool   `json:"admin_ignore_window,omitempty"`
	TriggerID         string `json:"trigger_id,omitempty"`
	RebootPending     bool   `json:"reboot_pending,omitempty"`
	// FailureClass is the failclass.Class of the last failure, when this
	// agent knew it better than the detail says (PRD 22).
	FailureClass string `json:"failure_class,omitempty"`
	// Scripts are the pre/post-install script outcomes of the last install.
	Scripts []protocol.PatchScriptOutcome `json:"scripts,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	StagedAt  time.Time `json:"staged_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// terminal reports whether the target needs no more local work.
func (s StageState) terminal() bool {
	return s.State == TargetInstalled || s.State == TargetFailed || s.State == TargetPendingReboot
}

// Staged is one assignment's directory.
type Staged struct {
	Dir    string
	Signed protocol.SignedPatchTicket
	State  StageState
	// FetchedFromSite is set by a successful Fetch whose final bytes came
	// from the site mirror. In memory only; copied into State by the caller.
	FetchedFromSite bool
}

// Name is the directory's base name, the stable identity of the item.
func (s *Staged) Name() string { return filepath.Base(s.Dir) }

// PayloadPath is where the verified installer lives once downloaded.
func (s *Staged) PayloadPath() string { return filepath.Join(s.Dir, payloadFile) }

// PartPath is the in-progress download.
func (s *Staged) PartPath() string { return s.PayloadPath() + partSuffix }

// Save persists the state atomically (tmp + fsync + rename). The caller sets
// the fields; Save stamps UpdatedAt.
func (s *Staged) Save(now time.Time) error {
	s.State.UpdatedAt = now
	b, err := json.MarshalIndent(s.State, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.Dir, stateFile), b, 0o600)
}

// ReplaceTicket swaps in a re-issued ticket. The caller has verified it.
func (s *Staged) ReplaceTicket(sig protocol.SignedPatchTicket) error {
	b, err := json.Marshal(sig)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, ticketFile), b, 0o600); err != nil {
		return err
	}
	s.Signed = sig
	return nil
}

// Verify re-hashes payload.bin and compares size and SHA-256 with the VERIFIED
// ticket. It runs before every install; the numbers come from the signed
// ticket, never from state.json or the server's grant.
func (s *Staged) Verify(tk protocol.PatchTicket) error {
	fi, err := os.Stat(s.PayloadPath())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStagedMismatch, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != tk.Size {
		return fmt.Errorf("%w: size %d, ticket says %d", ErrStagedMismatch, fi.Size(), tk.Size)
	}
	n, h, err := manifest.HashFile(s.PayloadPath())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStagedMismatch, err)
	}
	if n != tk.Size || !strings.EqualFold(h, tk.SHA256) {
		return fmt.Errorf("%w: sha256 differs", ErrStagedMismatch)
	}
	return nil
}

// RemovePayload deletes the installer and any partial download, keeping the
// ticket and state (they are the record of what happened).
func (s *Staged) RemovePayload() {
	_ = os.Remove(s.PayloadPath())
	_ = os.Remove(s.PartPath())
}

// Remove deletes the whole directory.
func (s *Staged) Remove() error { return os.RemoveAll(s.Dir) }

// peekTicket decodes a ticket WITHOUT verifying it. It is for bookkeeping only
// (naming a directory, deciding whether to clean it up); no install decision
// may ever use its result. Anything that acts on a ticket calls
// Trust.VerifyTicket.
func peekTicket(sig protocol.SignedPatchTicket) (protocol.PatchTicket, bool) {
	var tk protocol.PatchTicket
	if len(sig.Ticket) == 0 || json.Unmarshal(sig.Ticket, &tk) != nil {
		return tk, false
	}
	return tk, true
}

// StageStore is the on-disk collection of staged assignments.
type StageStore struct {
	Root string
	// CapBytes bounds the staged payload bytes (default DefaultStageCap).
	CapBytes int64
}

// OpenStageStore creates <dataDir>/patch/staged with restricted permissions.
// PatchesDir is the folder, inside the agent's DSSONE folder, where
// downloaded patches wait to install.
const PatchesDir = "Patches"

func OpenStageStore(dataDir string) (*StageStore, error) {
	// Downloaded patches live in <data>/Patches (the DSSONE folder's
	// Patches); agents before kept them in <data>/patch, moved here once.
	patchDir := filepath.Join(dataDir, PatchesDir)
	if _, err := os.Stat(patchDir); errors.Is(err, os.ErrNotExist) {
		if fi, lerr := os.Lstat(filepath.Join(dataDir, "patch")); lerr == nil && fi.IsDir() {
			_ = os.Rename(filepath.Join(dataDir, "patch"), patchDir)
		}
	}
	if err := SecureStateDir(patchDir); err != nil {
		return nil, err
	}
	root := filepath.Join(patchDir, "staged")
	if err := SecureStateDir(root); err != nil {
		return nil, err
	}
	return &StageStore{Root: root, CapBytes: DefaultStageCap}, nil
}

// HasStagedState reports whether any staged assignment exists on disk, without
// creating anything. The agent uses it to decide whether the patch manager must
// run on a device that has no pinned patch key.
func HasStagedState(dataDir string) bool {
	entries, err := os.ReadDir(filepath.Join(dataDir, PatchesDir, "staged"))
	if errors.Is(err, os.ErrNotExist) {
		entries, err = os.ReadDir(filepath.Join(dataDir, "patch", "staged"))
	}
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			return true
		}
	}
	return false
}

// dirName builds the directory name from signed fields and refuses anything
// that could escape the root.
func stageDirName(tk protocol.PatchTicket) (string, error) {
	if !stageDeploymentRe.MatchString(tk.DeploymentID) || tk.DeploymentID == "." || tk.DeploymentID == ".." {
		return "", fmt.Errorf("deployment id %q is not usable as a directory name", tk.DeploymentID)
	}
	sum := strings.ToLower(tk.SHA256)
	if sum == "" {
		// A native-source package has no payload and so no hash; its
		// directory is named by a digest of the signed package instead
		// (VerifyTicket already checked it is a well-formed native one).
		var pkg manifest.Package
		if json.Unmarshal(tk.Package, &pkg) == nil && pkg.Kind == manifest.KindNative {
			d := sha256.Sum256(append([]byte(tk.PackageID+"\x00"), tk.Package...))
			sum = hex.EncodeToString(d[:])
		}
	}
	if !stageSHARe.MatchString(sum) {
		return "", fmt.Errorf("ticket sha256 %q is not a lowercase hex digest", tk.SHA256)
	}
	return tk.DeploymentID + "__" + sum, nil
}

// isPrestage reports whether the item is held under a prestage (download-only)
// ticket. Bookkeeping only: every action re-verifies the ticket.
func (s *Staged) isPrestage() bool {
	tk, ok := peekTicket(s.Signed)
	return ok && tk.Operation == protocol.PatchOpPrestage
}

// PutPrestage records a VERIFIED prestage ticket: a new item in state
// "assigned" that the download loop fetches, or a refreshed ticket for a
// pre-download already held. An item already held under an install ticket is
// left alone: the approval arrived first and the prestage adds nothing. A
// failed pre-download starts over.
func (s *StageStore) PutPrestage(sig protocol.SignedPatchTicket, tk protocol.PatchTicket, now time.Time) (*Staged, error) {
	if tk.Operation != protocol.PatchOpPrestage {
		return nil, ErrNotPrestage
	}
	name, err := stageDirName(tk)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Root, name)
	if cur, err := loadStaged(dir); err == nil {
		if !cur.isPrestage() {
			return cur, nil
		}
		if cur.State.State != TargetFailed {
			if err := cur.ReplaceTicket(sig); err != nil {
				return nil, err
			}
			return cur, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st := &Staged{Dir: dir}
	st.RemovePayload()
	if err := st.ReplaceTicket(sig); err != nil {
		return nil, err
	}
	// Reported "" means the server has heard nothing of this pre-download.
	st.State = StageState{State: TargetAssigned, BytesTotal: tk.Size, CreatedAt: now}
	if err := st.Save(now); err != nil {
		return nil, err
	}
	return st, nil
}

// Put records a VERIFIED ticket as a new assignment (state "assigned") or, when
// the assignment already exists, refreshes its ticket. A failed target that
// the server assigns again starts over. An install that is running, finished,
// or waiting for a restart does not: a duplicate delivery must not start a
// second install.
func (s *StageStore) Put(sig protocol.SignedPatchTicket, tk protocol.PatchTicket, now time.Time) (*Staged, error) {
	name, err := stageDirName(tk)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if cur, err := loadStaged(dir); err == nil && cur.isPrestage() && tk.Operation != protocol.PatchOpPrestage {
		// The approved ticket for a payload downloaded before approval: the
		// item becomes an ordinary assignment. A payload already there is
		// kept and re-hashed by the download loop instead of fetched again
		// (the directory name binds the same deployment and sha256); a
		// partial download resumes. The server's target starts at
		// "assigned", so that is what it last heard.
		if err := cur.ReplaceTicket(sig); err != nil {
			return nil, err
		}
		keep := cur.State.CreatedAt
		cur.State = StageState{State: TargetAssigned, Reported: TargetAssigned, BytesTotal: tk.Size, CreatedAt: keep}
		if err := cur.Save(now); err != nil {
			return nil, err
		}
		return cur, nil
	}
	if cur, err := loadStaged(dir); err == nil && cur.State.State != TargetFailed {
		if err := cur.ReplaceTicket(sig); err != nil {
			return nil, err
		}
		return cur, nil
	}
	st := &Staged{Dir: dir}
	st.RemovePayload()
	if err := st.ReplaceTicket(sig); err != nil {
		return nil, err
	}
	st.State = StageState{State: TargetAssigned, Reported: TargetAssigned, BytesTotal: tk.Size, CreatedAt: now}
	if err := st.Save(now); err != nil {
		return nil, err
	}
	return st, nil
}

func loadStaged(dir string) (*Staged, error) {
	var sig protocol.SignedPatchTicket
	b, err := os.ReadFile(filepath.Join(dir, ticketFile))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &sig); err != nil {
		return nil, fmt.Errorf("%s: %w", ticketFile, err)
	}
	var state StageState
	b, err = os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return nil, fmt.Errorf("%s: %w", stateFile, err)
	}
	return &Staged{Dir: dir, Signed: sig, State: state}, nil
}

// Load reads one item by directory name.
func (s *StageStore) Load(name string) (*Staged, error) {
	if name != filepath.Base(name) || name == "." || name == ".." {
		return nil, fmt.Errorf("bad staged name %q", name)
	}
	return loadStaged(filepath.Join(s.Root, name))
}

// List returns every readable staged item, oldest first. An unreadable
// directory is skipped (and reported through the second return) rather than
// hiding the others.
func (s *StageStore) List() ([]*Staged, []error) {
	entries, err := os.ReadDir(s.Root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []error{err}
	}
	var out []*Staged
	var errs []error
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		st, err := loadStaged(filepath.Join(s.Root, e.Name()))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		out = append(out, st)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].State.CreatedAt.Before(out[j].State.CreatedAt) })
	return out, errs
}

// Find returns the item for a deployment and package.
func (s *StageStore) Find(deploymentID, packageID string) (*Staged, bool) {
	items, _ := s.List()
	for _, it := range items {
		if tk, ok := peekTicket(it.Signed); ok && tk.DeploymentID == deploymentID && tk.PackageID == packageID {
			return it, true
		}
	}
	return nil, false
}

// Cleanup removes what is no longer needed and returns how many directories
// and partial downloads it deleted:
//
//   - every item of a deployment in cancel (the server's Cancel list, which
//     also covers a superseded or revoked package)
//   - items whose ticket validity ended
//   - pre-downloads whose prestage ticket is older than PatchPrestageTTL
//   - failed leftovers older than 7 days, installed ones older than a day
//   - .part files older than 24 hours
//   - then, if staged payloads exceed CapBytes, the oldest items first
//
// An item that is installing is never touched: its outcome is still unknown and
// the boot recovery owns it.
func (s *StageStore) Cleanup(cancel []string, now time.Time) (int, error) {
	cancelled := map[string]bool{}
	for _, d := range cancel {
		cancelled[d] = true
	}
	items, _ := s.List()
	removed := 0
	var keep []*Staged
	for _, it := range items {
		if it.State.State == TargetInstalling {
			keep = append(keep, it)
			continue
		}
		tk, ok := peekTicket(it.Signed)
		drop := false
		switch {
		case !ok:
			drop = true
		case cancelled[tk.DeploymentID]:
			drop = true
		case !tk.NotAfter.IsZero() && now.After(tk.NotAfter):
			drop = true
		case tk.Operation == protocol.PatchOpPrestage && !tk.IssuedAt.IsZero() && now.Sub(tk.IssuedAt) > protocol.PatchPrestageTTL:
			// A pre-download nobody approved in time.
			drop = true
		case it.State.State == TargetFailed && now.Sub(it.State.UpdatedAt) > failedRetention:
			drop = true
		case (it.State.State == TargetInstalled || it.State.State == TargetPendingReboot) && now.Sub(it.State.UpdatedAt) > installedRetention:
			drop = true
		}
		if drop {
			if err := it.Remove(); err == nil {
				removed++
			}
			continue
		}
		if fi, err := os.Stat(it.PartPath()); err == nil && now.Sub(fi.ModTime()) > partRetention {
			if os.Remove(it.PartPath()) == nil {
				removed++
			}
		}
		keep = append(keep, it)
	}

	// Disk cap: oldest first.
	capBytes := s.CapBytes
	if capBytes <= 0 {
		capBytes = DefaultStageCap
	}
	var total int64
	sizes := make(map[string]int64, len(keep))
	for _, it := range keep {
		n := dirPayloadBytes(it)
		sizes[it.Dir] = n
		total += n
	}
	for _, it := range keep { // keep is oldest first
		if total <= capBytes {
			break
		}
		if it.State.State == TargetInstalling {
			continue
		}
		if err := it.Remove(); err == nil {
			total -= sizes[it.Dir]
			removed++
		}
	}
	return removed, nil
}

// dirPayloadBytes is the size of the payload and partial download of an item.
func dirPayloadBytes(it *Staged) int64 {
	var n int64
	for _, p := range []string{it.PayloadPath(), it.PartPath()} {
		if fi, err := os.Stat(p); err == nil {
			n += fi.Size()
		}
	}
	return n
}
