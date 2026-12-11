package quietfim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Defaults.
const (
	// CheckInterval is how often the watched paths are looked at.
	CheckInterval = 15 * time.Minute
	// ReportInterval is the most often a roll-up is sent.
	ReportInterval = time.Hour
	// MaxDirEntries bounds one watched directory.
	MaxDirEntries = 500
	// maxHashBytes: a bigger file is compared by size and time, not content.
	maxHashBytes = 32 << 20
	// SuppressBefore and SuppressAfter bound a package manager's (or the
	// agent's update's) activity window around a change: a change up to
	// SuppressAfter before a marker was touched, or SuppressBefore after,
	// is taken to be that run's.
	SuppressBefore = 10 * time.Minute
	SuppressAfter  = 30 * time.Minute
)

// StateFile is where the monitor keeps its baseline and roll-up.
const StateFile = "quiet-fim.json"

// Settings says whether FIM is on and what to add to the built-in set.
type Settings func() (enabled bool, extra []string)

// Options configure a Monitor.
type Options struct {
	DataDir  string
	Settings Settings
	// Post sends a roll-up to the control plane.
	Post func(ctx context.Context, r protocol.FIMReport) error
	// GOOS and Getenv pick the built-in set; zero values mean this machine.
	GOOS   string
	Getenv func(string) string
	// Markers are package-manager activity files; nil means the OS's.
	Markers []string
	// AgentFiles are the agent's own service definition files: a change to
	// one is the agent's own install or update, never a finding.
	AgentFiles []string
	// AgentMarkers are touched by the agent's own update (its update state
	// and its executable): changes near them are the update's.
	AgentMarkers []string
	// Watches are the administrator's watched paths with their options
	// (which change kinds to report, whether to scan a changed file); nil
	// means none, and every path then reports every kind, hashes only.
	Watches func() []protocol.FIMWatch
	// Scan counts sensitive data in a file on the device, for a path watched
	// with ScanSensitive; nil means no scanning.
	Scan func(path string) []protocol.MatchSummary
	// Owner names the account owning a file; nil means this OS's reader.
	Owner func(fi fs.FileInfo) string
	// Refused reports whether a Post error is the control plane refusing the
	// report as malformed (a 400). A server older than the permissions kind
	// refuses a whole report that holds one, and retrying the same report
	// would stall FIM reporting until the groups age out; Report then sends
	// it again without them. Nil: never.
	Refused func(error) bool
	Now     func() time.Time
	Log     *slog.Logger
}

type entry struct {
	Sig     string `json:"sig"`
	Missing bool   `json:"missing,omitempty"`
	// Mode is the file's permissions in octal, for permission changes; empty
	// in state written before it was kept, which baselines it silently.
	Mode string `json:"mode,omitempty"`
}

// change is what one recorded change carries beyond its kind.
type change struct {
	before, after         string // signatures either side
	modeBefore, modeAfter string
	owner                 string
	rule                  *protocol.FIMWatch
}

type state struct {
	Files     map[string]entry              `json:"files"`
	Dirs      map[string]bool               `json:"dirs"`
	Groups    map[string]*protocol.FIMGroup `json:"groups"`
	LastCheck time.Time                     `json:"last_check"`
	LastPost  time.Time                     `json:"last_post"`
	PostedDay string                        `json:"posted_day"`
	Dirty     bool                          `json:"dirty"`
}

// Monitor is the quiet FIM loop.
type Monitor struct {
	opt Options
	mu  sync.Mutex
	st  state
}

// New loads the monitor's state.
func New(opt Options) *Monitor {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.GOOS == "" {
		opt.GOOS = runtime.GOOS
	}
	if opt.Getenv == nil {
		opt.Getenv = os.Getenv
	}
	if opt.Markers == nil {
		opt.Markers = PackageManagerMarkers(opt.GOOS, opt.Getenv)
	}
	if opt.Owner == nil {
		opt.Owner = fileOwner
	}
	m := &Monitor{opt: opt}
	m.st = state{Files: map[string]entry{}, Dirs: map[string]bool{}, Groups: map[string]*protocol.FIMGroup{}}
	if opt.DataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(opt.DataDir, StateFile)); err == nil {
			var st state
			if err := json.Unmarshal(raw, &st); err != nil {
				opt.Log.Warn("file integrity state is corrupt; starting a fresh baseline",
					"path", filepath.Join(opt.DataDir, StateFile), "err", err)
			} else {
				if st.Files == nil {
					st.Files = map[string]entry{}
				}
				if st.Dirs == nil {
					st.Dirs = map[string]bool{}
				}
				if st.Groups == nil {
					st.Groups = map[string]*protocol.FIMGroup{}
				}
				m.st = st
			}
		}
	}
	return m
}

// Run checks every CheckInterval and reports at most every ReportInterval,
// while the tenant has FIM on.
func (m *Monitor) Run(ctx context.Context) {
	for {
		m.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(CheckInterval):
		}
	}
}

// Tick is one check and, when due, one report.
func (m *Monitor) Tick(ctx context.Context) {
	enabled, extra := false, []string(nil)
	if m.opt.Settings != nil {
		enabled, extra = m.opt.Settings()
	}
	if !enabled {
		return
	}
	var rules []protocol.FIMWatch
	if m.opt.Watches != nil {
		rules = m.opt.Watches()
		for _, r := range rules {
			extra = append(extra, r.Path)
		}
	}
	m.CheckWith(Watches(m.opt.GOOS, m.opt.Getenv, extra), rules)
	m.Report(ctx, false)
}

// Check looks at every watch once, with no administrator options.
func (m *Monitor) Check(watches []Watch) { m.CheckWith(watches, nil) }

// CheckWith looks at every watch once; rules give a watched path's options.
func (m *Monitor) CheckWith(watches []Watch, rules []protocol.FIMWatch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.opt.Now()
	act := m.activity()
	byPath := map[string]*protocol.FIMWatch{}
	for i := range rules {
		p := strings.TrimSpace(rules[i].Path)
		if len(p) > 1 {
			p = strings.TrimRight(p, `/\`)
		}
		byPath[key(m.opt.GOOS, p)] = &rules[i]
	}
	for _, w := range watches {
		m.checkWatch(w, byPath[key(m.opt.GOOS, w.Path)], now, act)
	}
	m.st.LastCheck = now
	m.saveLocked()
}

type activity struct {
	pm, agent []time.Time
}

func (m *Monitor) activity() activity {
	var a activity
	stamp := func(paths []string) []time.Time {
		var out []time.Time
		for _, p := range paths {
			if fi, err := os.Stat(p); err == nil {
				out = append(out, fi.ModTime())
			}
		}
		return out
	}
	a.pm = stamp(m.opt.Markers)
	a.agent = stamp(m.opt.AgentMarkers)
	return a
}

// Suppression decides whether a change at "at" belongs to a package manager
// run or the agent's own update. Exported for the tests.
func Suppression(path string, at time.Time, pm, agent []time.Time, agentFiles []string) string {
	for _, f := range agentFiles {
		if samePath(f, path) {
			return protocol.FIMSuppressedAgentUpdate
		}
	}
	near := func(ts []time.Time) bool {
		for _, t := range ts {
			if !t.Before(at.Add(-SuppressBefore)) && !t.After(at.Add(SuppressAfter)) {
				return true
			}
		}
		return false
	}
	switch {
	case near(agent):
		return protocol.FIMSuppressedAgentUpdate
	case near(pm):
		return protocol.FIMSuppressedPackageManager
	}
	return ""
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func (m *Monitor) checkWatch(w Watch, rule *protocol.FIMWatch, now time.Time, act activity) {
	fi, err := os.Lstat(w.Path)
	if err != nil {
		if os.IsNotExist(err) {
			m.goneLocked(w, rule, now, act)
		}
		return // unreadable this round (permissions): try again next time
	}
	if fi.IsDir() || (w.Dir && fi.Mode()&fs.ModeSymlink != 0) {
		m.checkDir(w, rule, now, act)
		return
	}
	m.checkFile(w.Path, w.Category, fi, rule, now, act, false)
}

// goneLocked handles a watched path that no longer exists.
func (m *Monitor) goneLocked(w Watch, rule *protocol.FIMWatch, now time.Time, act activity) {
	gone := func(p string, e entry) {
		m.recordLocked(p, protocol.FIMDeleted, w.Category, now, now, act,
			change{before: e.Sig, modeBefore: e.Mode, rule: rule})
		m.st.Files[p] = entry{Sig: e.Sig, Missing: true, Mode: e.Mode}
	}
	if e, ok := m.st.Files[w.Path]; ok && !e.Missing {
		gone(w.Path, e)
	}
	if m.st.Dirs[w.Path] {
		prefix := w.Path + string(filepath.Separator)
		for p, e := range m.st.Files {
			if strings.HasPrefix(p, prefix) && !strings.ContainsRune(p[len(prefix):], filepath.Separator) && !e.Missing {
				gone(p, e)
			}
		}
	}
}

func (m *Monitor) checkDir(w Watch, rule *protocol.FIMWatch, now time.Time, act activity) {
	ents, err := os.ReadDir(w.Path)
	if err != nil {
		return
	}
	truncated := len(ents) > MaxDirEntries
	if truncated {
		ents = ents[:MaxDirEntries]
	}
	known := m.st.Dirs[w.Path]
	present := map[string]bool{}
	for _, de := range ents {
		p := filepath.Join(w.Path, de.Name())
		present[p] = true
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		m.checkFile(p, w.Category, fi, rule, now, act, known)
	}
	if known && !truncated {
		prefix := w.Path + string(filepath.Separator)
		for p, e := range m.st.Files {
			if e.Missing || present[p] || !strings.HasPrefix(p, prefix) ||
				strings.ContainsRune(p[len(prefix):], filepath.Separator) {
				continue
			}
			m.recordLocked(p, protocol.FIMDeleted, w.Category, now, now, act,
				change{before: e.Sig, modeBefore: e.Mode, rule: rule})
			m.st.Files[p] = entry{Sig: e.Sig, Missing: true, Mode: e.Mode}
		}
	}
	m.st.Dirs[w.Path] = true
}

// checkFile compares one file with its baseline. inKnownDir says the file
// is in a directory baselined before, so a file never seen is a new one
// rather than a first sight.
func (m *Monitor) checkFile(path, category string, fi fs.FileInfo, rule *protocol.FIMWatch, now time.Time, act activity, inKnownDir bool) {
	sig := signature(path, fi)
	mode := fileMode(fi)
	at := fi.ModTime()
	// A modification time in the future, or from before the last check
	// (a copy that kept its original time), says nothing about when the
	// change happened; when it was noticed is the honest answer.
	if at.After(now) || (!m.st.LastCheck.IsZero() && at.Before(m.st.LastCheck)) {
		at = now
	}
	prev, seen := m.st.Files[path]
	c := change{before: prev.Sig, after: sig, modeBefore: prev.Mode, modeAfter: mode, rule: rule}
	switch {
	case !seen && !inKnownDir:
		// First sight: the baseline, silently.
	case !seen || prev.Missing:
		c.before, c.modeBefore = "", ""
		c.owner = m.opt.Owner(fi)
		m.recordLocked(path, protocol.FIMCreated, category, at, now, act, c)
	case prev.Sig != sig:
		c.owner = m.opt.Owner(fi)
		m.recordLocked(path, protocol.FIMChanged, category, at, now, act, c)
	case prev.Mode != "" && mode != "" && prev.Mode != mode:
		// Same content, different permissions: the sudoers-made-world-
		// writable change. A mode change does not move the file's time, so
		// when it happened is when it was noticed.
		c.owner = m.opt.Owner(fi)
		m.recordLocked(path, protocol.FIMPermissions, category, now, now, act, c)
	}
	m.st.Files[path] = entry{Sig: sig, Mode: mode}
}

// fileMode is a regular file's permission bits in octal; empty for anything
// else, whose "mode" says nothing an administrator acts on.
func fileMode(fi fs.FileInfo) string {
	if !fi.Mode().IsRegular() {
		return ""
	}
	return fmt.Sprintf("%04o", uint32(fi.Mode().Perm()))
}

// hashOf is a signature when it is a content hash, empty otherwise (a file
// too big to hash, a link, unreadable).
func hashOf(sig string) string {
	if len(sig) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(sig); err != nil {
		return ""
	}
	return sig
}

func signature(path string, fi fs.FileInfo) string {
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		t, _ := os.Readlink(path)
		return "link:" + t
	case fi.IsDir():
		return "dir"
	case !fi.Mode().IsRegular():
		return "special:" + fi.Mode().String()
	case fi.Size() > maxHashBytes:
		return "size:" + strconv.FormatInt(fi.Size(), 10) + "@" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
	}
	// Lstat said regular, but the path may have been swapped for a FIFO
	// since: never block on it while holding the monitor's lock.
	f, err := OpenRegular(path)
	if err != nil {
		return "unreadable"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unreadable"
	}
	return hex.EncodeToString(h.Sum(nil))
}

// errNotRegular is OpenRegular refusing what is not a regular file.
var errNotRegular = errors.New("quietfim: not a regular file")

func groupKey(day, path, kind string) string { return day + "\x00" + kind + "\x00" + path }

func (m *Monitor) recordLocked(path, kind, category string, at, now time.Time, act activity, c change) {
	if c.rule != nil && !protocol.FIMOpAllowed(c.rule.Ops, kind) {
		return // the administrator does not watch this kind on this path
	}
	reason := Suppression(path, at, act.pm, act.agent, m.opt.AgentFiles)
	day := at.UTC().Format("2006-01-02")
	k := groupKey(day, path, kind)
	g := m.st.Groups[k]
	if g == nil {
		g = &protocol.FIMGroup{Day: day, Path: path, Kind: kind, Category: category, FirstAt: at}
		m.st.Groups[k] = g
	}
	g.Count++
	if at.Before(g.FirstAt) {
		g.FirstAt = at
	}
	if at.After(g.LastAt) {
		g.LastAt = at
	}
	if reason != "" {
		g.SuppressedCount++
		g.Suppressed = reason
	}
	// The detail is the latest change's.
	if !at.Before(g.LastAt) || g.Count == 1 {
		g.SHA256Before, g.SHA256After = hashOf(c.before), hashOf(c.after)
		g.ModeBefore, g.ModeAfter = c.modeBefore, c.modeAfter
		if kind == protocol.FIMDeleted {
			g.SHA256After, g.ModeAfter = "", ""
		}
		g.Owner = c.owner
		g.Matches = nil
		if c.rule != nil && c.rule.ScanSensitive && m.opt.Scan != nil &&
			(kind == protocol.FIMCreated || kind == protocol.FIMChanged) {
			g.Matches = m.opt.Scan(path)
		}
	}
	m.st.Dirty = true
	if reason == "" {
		m.opt.Log.Info("watched file changed", "path", path, "kind", kind, "category", category)
	}
}

// Report sends today's and yesterday's groups when one is due: changes since
// the last report and an hour gone, or the day rolled over. force skips the
// hour. Groups older than yesterday are dropped once a report goes.
func (m *Monitor) Report(ctx context.Context, force bool) {
	if m.opt.Post == nil {
		return
	}
	m.mu.Lock()
	now := m.opt.Now()
	today := now.UTC().Format("2006-01-02")
	due := m.st.Dirty && (force || now.Sub(m.st.LastPost) >= ReportInterval || m.st.PostedDay != today)
	if !due {
		m.mu.Unlock()
		return
	}
	report := protocol.FIMReport{Groups: m.recentLocked(now)}
	m.mu.Unlock()

	err := m.opt.Post(ctx, report)
	if err != nil && m.opt.Refused != nil && m.opt.Refused(err) {
		if older, dropped := withoutKind(report, protocol.FIMPermissions); dropped > 0 {
			// An older server: it has no column for a permissions change.
			// What it can store goes; the permission changes stay on this
			// device's log only.
			m.opt.Log.Info("the control plane does not take permission changes; reporting without them",
				"dropped", dropped)
			err = m.opt.Post(ctx, older)
		}
	}
	if err != nil {
		m.opt.Log.Debug("fim roll-up not sent; will retry", "err", err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.st.LastPost, m.st.PostedDay, m.st.Dirty = now, today, false
	yesterday := now.UTC().AddDate(0, 0, -1).Format("2006-01-02")
	for k, g := range m.st.Groups {
		if g.Day < yesterday {
			delete(m.st.Groups, k)
		}
	}
	m.saveLocked()
}

// withoutKind is r without the groups of one kind, and how many it dropped.
func withoutKind(r protocol.FIMReport, kind string) (protocol.FIMReport, int) {
	out := protocol.FIMReport{Groups: make([]protocol.FIMGroup, 0, len(r.Groups))}
	for _, g := range r.Groups {
		if g.Kind != kind {
			out.Groups = append(out.Groups, g)
		}
	}
	return out, len(r.Groups) - len(out.Groups)
}

// recentLocked is today's and yesterday's groups, sorted.
func (m *Monitor) recentLocked(now time.Time) []protocol.FIMGroup {
	yesterday := now.UTC().AddDate(0, 0, -1).Format("2006-01-02")
	out := []protocol.FIMGroup{}
	for _, g := range m.st.Groups {
		if g.Day >= yesterday {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// Groups returns the roll-up held, for tests and status.
func (m *Monitor) Groups() []protocol.FIMGroup {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recentLocked(m.opt.Now())
}

func (m *Monitor) saveLocked() {
	if m.opt.DataDir == "" {
		return
	}
	data, err := json.Marshal(m.st)
	if err != nil {
		return
	}
	path := filepath.Join(m.opt.DataDir, StateFile)
	if err := os.WriteFile(path+".tmp", data, 0o600); err == nil {
		_ = os.Rename(path+".tmp", path)
	}
}
