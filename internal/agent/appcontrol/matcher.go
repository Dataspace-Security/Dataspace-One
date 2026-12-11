// Package appcontrol decides which programs may run, and acts on it.
//
// The list arrives in the signed ops document. A rule matches an executable
// by its SHA-256, its full path (a glob), its file name, or who published it:
// the Windows Authenticode signer or certificate thumbprint, the macOS
// Developer ID team, or the Linux package that owns it. A rule blocks or
// allows; the list as a whole is a block list (stop what is listed) or an
// allow list (stop everything not listed, except the operating system's own
// programs, see SystemTrusted).
//
// How a decision is acted on depends on the platform, and the console says
// which (protocol.AppEnforcementStatus):
//
//   - Linux: fanotify exec-permission events. The program does not start.
//   - Windows and macOS: the agent's kernel components are unsigned, so there
//     is no pre-execution hook. The launch monitor (monitor.go) sees each new
//     process and terminates a disallowed one immediately after it starts:
//     "terminate after launch". On Windows a generated AppLocker or WDAC
//     policy (winpolicy.go) can additionally be applied, which the operating
//     system enforces before launch for the rules it can express.
package appcontrol

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// MaxHashBytes: a larger executable is matched by path and name only.
const MaxHashBytes = 256 << 20

// ruleSet is one action's rules, indexed by match kind.
type ruleSet struct {
	sha        map[string]string // sha256 -> rule id
	names      map[string]string // lower-case name -> rule id
	thumbs     map[string]string // upper-case thumbprint -> rule id
	teams      map[string]string // team id -> rule id
	paths      []protocol.AppRule
	publishers []protocol.AppRule
	packages   []protocol.AppRule
}

func newRuleSet() ruleSet {
	return ruleSet{sha: map[string]string{}, names: map[string]string{}, thumbs: map[string]string{}, teams: map[string]string{}}
}

func (r *ruleSet) add(rule protocol.AppRule) {
	switch rule.Match {
	case protocol.AppMatchSHA256:
		r.sha[strings.ToLower(rule.Value)] = rule.ID
	case protocol.AppMatchName:
		r.names[strings.ToLower(rule.Value)] = rule.ID
	case protocol.AppMatchPath:
		r.paths = append(r.paths, rule)
	case protocol.AppMatchThumbprint:
		r.thumbs[strings.ToUpper(rule.Value)] = rule.ID
	case protocol.AppMatchTeamID:
		r.teams[rule.Value] = rule.ID
	case protocol.AppMatchPublisher:
		r.publishers = append(r.publishers, rule)
	case protocol.AppMatchPackage:
		r.packages = append(r.packages, rule)
	}
}

func (r *ruleSet) needHash() bool { return len(r.sha) > 0 }
func (r *ruleSet) needIdentity() bool {
	return len(r.thumbs) > 0 || len(r.teams) > 0 || len(r.publishers) > 0 || len(r.packages) > 0
}

// matchCheap tries the rules that need nothing but the path.
func (r *ruleSet) matchCheap(exe string) (id, kind string) {
	if id, ok := r.names[strings.ToLower(baseName(exe))]; ok {
		return id, protocol.AppMatchName
	}
	for _, p := range r.paths {
		if pathMatch(p.Value, exe) {
			return p.ID, protocol.AppMatchPath
		}
	}
	return "", ""
}

func (r *ruleSet) matchHash(sum string) (id, kind string) {
	if id, ok := r.sha[sum]; ok && sum != "" {
		return id, protocol.AppMatchSHA256
	}
	return "", ""
}

func (r *ruleSet) matchIdentity(id Identity) (string, string) {
	if id.Thumbprint != "" {
		if rid, ok := r.thumbs[strings.ToUpper(id.Thumbprint)]; ok {
			return rid, protocol.AppMatchThumbprint
		}
	}
	if id.TeamID != "" {
		if rid, ok := r.teams[id.TeamID]; ok {
			return rid, protocol.AppMatchTeamID
		}
	}
	if id.Publisher != "" {
		for _, p := range r.publishers {
			if Wildcard(p.Value, id.Publisher) {
				return p.ID, protocol.AppMatchPublisher
			}
		}
	}
	if id.Package != "" {
		for _, p := range r.packages {
			if Wildcard(p.Value, id.Package) {
				return p.ID, protocol.AppMatchPackage
			}
		}
	}
	return "", ""
}

// Matcher is one compiled rule list.
type Matcher struct {
	// Mode is audit, enforce or learning.
	Mode string
	// List is block or allow.
	List  string
	block ruleSet
	allow ruleSet
	// own is the agent's executable: never stopped.
	own string
	// trusted decides the operating system's own programs (allow list).
	trusted func(string) bool
}

// Compile builds a matcher; nil settings (capability off) give nil, and so
// do learning (the launch monitor records every program instead, one
// roll-up per report rather than an event per start) and a block list with
// no block rules -- there is nothing to stop, so the exec gate is not
// installed at all.
func Compile(s *protocol.AppControlSettings) *Matcher {
	if s == nil || s.Mode == protocol.AppControlLearning {
		return nil
	}
	m := &Matcher{Mode: s.Mode, List: s.List, block: newRuleSet(), allow: newRuleSet(), trusted: SystemTrusted}
	switch m.Mode {
	case protocol.AppControlEnforce, protocol.AppControlLearning:
	default:
		m.Mode = protocol.AppControlAudit
	}
	if m.List != protocol.AppListAllow {
		m.List = protocol.AppListBlock
	}
	blocks := 0
	for _, r := range s.Rules {
		if r.Action == protocol.AppRuleAllow {
			m.allow.add(r)
			continue
		}
		m.block.add(r)
		blocks++
	}
	if m.List == protocol.AppListBlock && blocks == 0 {
		return nil
	}
	if exe, err := os.Executable(); err == nil {
		m.own = exe
	}
	return m
}

// NeedsIdentity reports whether deciding may need the signer or package.
func (m *Matcher) NeedsIdentity() bool {
	return m != nil && (m.block.needIdentity() || (m.List == protocol.AppListAllow && m.allow.needIdentity()))
}

// Hit is a decided start that a rule (or the allow list) stopped or would
// have stopped.
type Hit struct {
	RuleID string
	// Match is the rule kind, or "not_allowed" for an allow-list miss.
	Match  string
	Path   string
	SHA256 string
	Size   int64
	// Identity is the signer or package, when it was looked up.
	Identity Identity
	// Authorized: a temporary authorization (exception grant) let it run.
	Authorized bool
}

// MatchNotAllowed is the Hit.Match of a program an allow list does not name.
const MatchNotAllowed = "not_allowed"

// Inputs are what deciding one executable may need beyond its path. Each is
// optional; an input left nil is treated as unknown.
type Inputs struct {
	// Open reads the executable's content (the fanotify event's own
	// descriptor on Linux).
	Open func() (io.ReadSeeker, int64, error)
	// Hashes caches hashes by file identity (see FileKey).
	Hashes *HashCache
	// Identify looks up the signer or owning package.
	Identify func(string) Identity
	// Authorized reports a temporary authorization in force for the rule
	// or the executable's hash.
	Authorized func(ruleID, sha256 string) bool
}

// Decide returns the hit for exe, if a rule (or the allow list) is against
// it, and whether it must be stopped now. Learning and audit stop nothing.
func (m *Matcher) Decide(exe string, in Inputs) (h Hit, hit, stop bool) {
	if m == nil || exe == "" || (m.own != "" && exe == m.own) {
		return Hit{}, false, false
	}
	h, hit = m.match(exe, in)
	if !hit {
		return Hit{}, false, false
	}
	if in.Authorized != nil {
		if h.SHA256 == "" && in.Open != nil {
			h.SHA256, h.Size, _ = in.Hashes.Sum(exe, in.Open)
		}
		if in.Authorized(h.RuleID, h.SHA256) {
			h.Authorized = true
			return h, true, false
		}
	}
	return h, true, m.Mode == protocol.AppControlEnforce
}

// Match decides one executable for the block list alone; kept for the
// callers that predate allow lists.
func (m *Matcher) Match(exe string, open func() (io.ReadSeeker, int64, error), cache *HashCache) (Hit, bool) {
	h, hit, _ := m.Decide(exe, Inputs{Open: open, Hashes: cache})
	return h, hit
}

func (m *Matcher) match(exe string, in Inputs) (Hit, bool) {
	h := Hit{Path: exe}
	// Cheap rules first: a name or path needs no read of the file.
	if id, kind := m.block.matchCheap(exe); id != "" {
		h.RuleID, h.Match = id, kind
		return h, true
	}
	sum := ""
	hashed := false
	hash := func() string {
		if !hashed {
			hashed = true
			if in.Open != nil {
				var ok bool
				var size int64
				sum, size, ok = in.Hashes.Sum(exe, in.Open)
				if ok {
					h.Size = size
				} else {
					sum = ""
				}
			}
		}
		return sum
	}
	if m.block.needHash() {
		if id, kind := m.block.matchHash(hash()); id != "" {
			h.RuleID, h.Match, h.SHA256 = id, kind, sum
			return h, true
		}
	}
	var ident Identity
	identified := false
	identify := func() Identity {
		if !identified {
			identified = true
			if in.Identify != nil {
				ident = in.Identify(exe)
			}
		}
		return ident
	}
	if m.block.needIdentity() {
		if id, kind := m.block.matchIdentity(identify()); id != "" {
			h.RuleID, h.Match, h.Identity, h.SHA256 = id, kind, ident, sum
			return h, true
		}
	}
	if m.List != protocol.AppListAllow {
		return Hit{}, false
	}
	// Allow list: listed, or the operating system's own, runs.
	if id, _ := m.allow.matchCheap(exe); id != "" {
		return Hit{}, false
	}
	if m.trusted != nil && m.trusted(exe) {
		return Hit{}, false
	}
	if m.allow.needHash() {
		if id, _ := m.allow.matchHash(hash()); id != "" {
			return Hit{}, false
		}
	}
	if m.allow.needIdentity() {
		if id, _ := m.allow.matchIdentity(identify()); id != "" {
			return Hit{}, false
		}
	}
	h.Match, h.SHA256, h.Identity = MatchNotAllowed, hash(), ident
	return h, true
}

// pathMatch matches a path rule: a glob on the slash form, case-insensitive
// for Windows-looking paths (a drive letter), exact otherwise.
func pathMatch(pattern, exe string) bool {
	if pattern == exe {
		return true
	}
	if len(pattern) > 1 && pattern[1] == ':' {
		pattern = strings.ToLower(strings.ReplaceAll(pattern, `\`, "/"))
		exe = strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	}
	ok, _ := path.Match(pattern, exe)
	return ok
}

// baseName is the file name of a slash or backslash path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return filepath.Base(p)
}

// Wildcard matches s against a pattern where '*' is any run of characters,
// case-insensitively. Publisher names contain slashes and commas, so
// path.Match's rules do not fit.
func Wildcard(pattern, s string) bool {
	pattern, s = strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(strings.TrimSpace(s))
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, p := range parts[1:] {
		last := i == len(parts)-2
		if last {
			return strings.HasSuffix(s, p)
		}
		j := strings.Index(s, p)
		if j < 0 {
			return false
		}
		s = s[j+len(p):]
	}
	return true
}

// HashCache remembers executables' hashes by file identity (FileKey: the
// device, inode and change time of the file actually read), so a program
// started a thousand times is read once, and a file rewritten in place --
// even with its old size and mtime put back -- is read again.
type HashCache struct {
	mu sync.Mutex
	m  map[FileKey]string
}

const maxCache = 4096

// Sum hashes what open reads, or answers from the cache when the file open
// returned is one already hashed. A hash is cached only when the file's key
// is the same after reading it as before.
func (c *HashCache) Sum(_ string, open func() (io.ReadSeeker, int64, error)) (string, int64, bool) {
	if open == nil {
		return "", 0, false
	}
	r, size, err := open()
	if err != nil {
		return "", size, false
	}
	if cl, ok := r.(io.Closer); ok {
		defer cl.Close()
	}
	key, keyed := readerKey(r)
	if c != nil && keyed {
		c.mu.Lock()
		sum, ok := c.m[key]
		c.mu.Unlock()
		if ok {
			return sum, key.Size, true
		}
	}
	if size > MaxHashBytes {
		return "", size, false
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", size, false
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(r, MaxHashBytes)); err != nil {
		return "", size, false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if c != nil && keyed {
		if after, ok := readerKey(r); ok && after == key {
			c.mu.Lock()
			if c.m == nil || len(c.m) >= maxCache {
				c.m = map[FileKey]string{}
			}
			c.m[key] = sum
			c.mu.Unlock()
		}
	}
	return sum, size, true
}

// OpenFile is an Inputs.Open for a path (the launch monitor has no
// descriptor, only the path of a process already running).
func OpenFile(exe string) func() (io.ReadSeeker, int64, error) {
	return func() (io.ReadSeeker, int64, error) {
		f, err := os.Open(exe) // #nosec G304 -- the executable of a running process, read to hash it
		if err != nil {
			return nil, 0, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, err
		}
		return f, fi.Size(), nil
	}
}
