package appcontrol

import (
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The launch monitor.
//
// Every platform runs it while app control is on. It samples the process
// list (or, on macOS with eslogger available, is fed each exec as it
// happens) and for each process it has not seen before:
//
//   - records it for the learning phase (every program, once per report);
//   - records a privileged launch: a program started through sudo, su,
//     doas, pkexec or run0, or an elevated (administrator) process of a
//     person on Windows;
//   - records a portable launch: a program run from Downloads, a temporary
//     folder or removable media;
//   - where there is no exec gate (Windows, macOS, a Linux machine without
//     fanotify permission events), terminates a program the list does not
//     allow -- after it has started. That is "terminate after launch", and
//     the console says so: the program may have run for up to a sample
//     interval (about a second) before it was stopped.

// MonitorOptions wires the monitor.
type MonitorOptions struct {
	// List returns the processes now running.
	List func() ([]Proc, error)
	// Current is the matcher in force (nil: no list).
	Current func() *Matcher
	// Terminate: kill disallowed programs (no exec gate on this device).
	Terminate bool
	// Kill ends a process.
	Kill       func(pid int32) error
	Identify   func(string) Identity
	Authorized func(ruleID, sha256 string) bool
	Hashes     *HashCache
	// Record is told of every hit, as the exec gate's Record is.
	Record func(h Hit, pid int32, blocked bool)
	// Learning reports whether every launch is recorded now.
	Learning func() bool
	// Removable reports a path on removable media (Windows drive type).
	Removable func(string) bool
	OwnPID    int32
	Now       func() time.Time
}

// Monitor is the launch monitor's state.
type Monitor struct {
	opt  MonitorOptions
	mu   sync.Mutex
	seen map[int32]procKey
	obs  map[string]*protocol.LaunchObserved
	// Dropped counts observations not kept because the roll-up was full.
	Dropped int
}

type procKey struct {
	start int64
	exe   string
}

// NewMonitor builds a monitor.
func NewMonitor(opt MonitorOptions) *Monitor {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Hashes == nil {
		opt.Hashes = &HashCache{}
	}
	return &Monitor{opt: opt, seen: map[int32]procKey{}, obs: map[string]*protocol.LaunchObserved{}}
}

// Tick takes one sample and handles every process not seen before.
func (m *Monitor) Tick() error {
	procs, err := m.opt.List()
	if err != nil {
		return err
	}
	byPID := make(map[int32]Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	m.mu.Lock()
	var fresh []Proc
	alive := make(map[int32]procKey, len(procs))
	for _, p := range procs {
		k := procKey{start: p.Start, exe: p.Exe}
		alive[p.PID] = k
		if old, ok := m.seen[p.PID]; ok && old == k {
			continue
		}
		fresh = append(fresh, p)
	}
	m.seen = alive
	m.mu.Unlock()
	for _, p := range fresh {
		m.handle(p, byPID)
	}
	return nil
}

// Exec handles one process start reported as it happens (eslogger).
func (m *Monitor) Exec(p Proc) {
	m.mu.Lock()
	m.seen[p.PID] = procKey{start: p.Start, exe: p.Exe}
	m.mu.Unlock()
	m.handle(p, nil)
}

func (m *Monitor) handle(p Proc, all map[int32]Proc) {
	if p.Exe == "" || p.PID == m.opt.OwnPID || p.PID <= 0 {
		return
	}
	var mt *Matcher
	if m.opt.Current != nil {
		mt = m.opt.Current()
	}
	in := Inputs{Open: OpenFile(p.Exe), Hashes: m.opt.Hashes, Identify: m.opt.Identify, Authorized: m.opt.Authorized}
	if mt != nil {
		if h, hit, stop := mt.Decide(p.Exe, in); hit {
			killed := false
			if stop && m.opt.Terminate && m.opt.Kill != nil {
				killed = m.opt.Kill(p.PID) == nil
			}
			if m.opt.Record != nil {
				m.opt.Record(h, p.PID, killed)
			}
			if killed {
				return
			}
		}
	}
	parent := ""
	var pp Proc
	if all != nil {
		pp = all[p.PPID]
		parent = pp.Exe
	}
	base := strings.ToLower(baseName(p.Exe))
	if m.opt.Learning != nil && m.opt.Learning() {
		ob := protocol.LaunchObserved{Kind: protocol.LaunchLearned, Path: p.Exe}
		ob.SHA256, _, _ = m.opt.Hashes.Sum(p.Exe, in.Open)
		if m.opt.Identify != nil {
			id := m.opt.Identify(p.Exe)
			ob.Publisher, ob.TeamID, ob.Package = id.Publisher, id.TeamID, id.Package
		}
		m.observe(ob)
	}
	if privileged(p, pp, base) {
		user := p.User
		if all != nil {
			// sudo runs as root: the person is whoever started sudo.
			if gp, ok := all[pp.PPID]; ok && gp.User != "" && pp.Root {
				user = gp.User
			}
		}
		m.observe(protocol.LaunchObserved{Kind: protocol.LaunchPrivileged, Path: p.Exe, User: user, Parent: parent})
	}
	if Portable(p.Exe, m.opt.Removable) {
		ob := protocol.LaunchObserved{Kind: protocol.LaunchPortable, Path: p.Exe, User: p.User, Parent: parent}
		ob.SHA256, _, _ = m.opt.Hashes.Sum(p.Exe, in.Open)
		m.observe(ob)
	}
}

// elevators are the programs that start another as root.
var elevators = map[string]bool{"sudo": true, "su": true, "doas": true, "pkexec": true, "run0": true}

func privileged(p, parent Proc, base string) bool {
	if p.Elevated {
		return true
	}
	if !p.Root || parent.Exe == "" || elevators[base] {
		return false
	}
	return elevators[strings.ToLower(baseName(parent.Exe))]
}

// Portable reports a program run from where installed software does not
// live: a Downloads folder, a temporary folder, or removable media.
func Portable(exe string, removable func(string) bool) bool {
	p := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	for _, frag := range []string{"/downloads/", "/appdata/local/temp/", "/windows/temp/"} {
		if strings.Contains(p, frag) {
			return true
		}
	}
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/folders/",
		"/media/", "/run/media/", "/mnt/", "/volumes/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return removable != nil && removable(exe)
}

func (m *Monitor) observe(ob protocol.LaunchObserved) {
	now := m.opt.Now().UTC()
	k := ob.Kind + "\x00" + ob.Path + "\x00" + ob.SHA256 + "\x00" + ob.User
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.obs[k]; ok {
		cur.Count++
		cur.LastSeen = now
		return
	}
	if len(m.obs) >= protocol.HostReportMaxLaunches {
		m.Dropped++
		return
	}
	ob.Count, ob.FirstSeen, ob.LastSeen = 1, now, now
	m.obs[k] = &ob
}

// Drain returns and forgets the observations since the last call.
func (m *Monitor) Drain() []protocol.LaunchObserved {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]protocol.LaunchObserved, 0, len(m.obs))
	for _, o := range m.obs {
		out = append(out, *o)
	}
	m.obs = map[string]*protocol.LaunchObserved{}
	return out
}

// Restore puts observations back after a failed send, as far as there is
// room.
func (m *Monitor) Restore(obs []protocol.LaunchObserved) {
	for _, ob := range obs {
		k := ob.Kind + "\x00" + ob.Path + "\x00" + ob.SHA256 + "\x00" + ob.User
		m.mu.Lock()
		if cur, ok := m.obs[k]; ok {
			cur.Count += ob.Count
			if ob.FirstSeen.Before(cur.FirstSeen) {
				cur.FirstSeen = ob.FirstSeen
			}
		} else if len(m.obs) < protocol.HostReportMaxLaunches {
			o := ob
			m.obs[k] = &o
		}
		m.mu.Unlock()
	}
}
