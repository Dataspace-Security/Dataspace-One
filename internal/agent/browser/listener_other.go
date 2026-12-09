//go:build !windows

package browser

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// PipeName has no meaning off Windows; it is declared so callers compile.
const PipeName = ""

const socketName = "browser.sock"

// maxSocketPath is under the kernel's sockaddr_un limit -- 104 bytes on
// Darwin, 108 on Linux -- which, exceeded, fails with a bare "invalid
// argument" that says nothing about why.
const maxSocketPath = 100

// # Where the socket lives
//
// A system agent runs as root and keeps its state in a directory only root can
// enter: /var/lib/dataspace-dlp, or /Library/Application Support/Dataspace/DLP.
// The browser's host process runs as the signed-in user. A socket inside the
// state directory is therefore one no user can reach, whatever its own mode,
// and every check the extension made failed open while the console said
// "extension not reporting". So a system agent serves the channel from a
// runtime directory of its own instead:
//
//   - Linux: /run/dssone. systemd creates it for the unit (RuntimeDirectory=),
//     root-owned and 0755, and removes it when the agent stops; the agent
//     creates it itself when started some other way.
//   - macOS: /var/run/dssone. /var/run is where macOS daemons put the sockets
//     users connect to (mDNSResponder, usbmuxd); it is root-owned, cleared at
//     every boot so a socket left by a crash does not outlive it, and its path
//     is short enough for sockaddr_un. /Library/Application Support/Dataspace/run
//     was the alternative and is worse on each count: it persists across
//     reboots, and /Library/Application Support is writable by the admin group,
//     so an admin user who is not root could replace the directory.
//
// The directory is 0755: anybody can traverse it, only root can create,
// rename or remove what is inside, so nobody else can put a socket of their
// own at the path the browser host dials. The socket is 0666: every signed-in
// user's host must be able to connect, and connecting is all the mode grants.
// Who connected is then established per connection from the kernel (see
// Peer), not from anything the caller sends.
//
// A per-user agent -- installed without administrator rights, running as the
// user -- keeps the socket in its data directory as before, 0600, and accepts
// only its own user.

// SystemRuntimeDir is the directory a system agent serves the browser channel
// from.
func SystemRuntimeDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/dssone"
	}
	return "/run/dssone"
}

// SystemEndpoint is the socket a system agent listens on.
func SystemEndpoint() string { return filepath.Join(SystemRuntimeDir(), socketName) }

// EndpointFor is the socket inside a data directory: where a per-user agent
// listens, and where the host looks when told a data directory explicitly.
func EndpointFor(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, socketName)
}

// HostEndpoints lists the sockets the browser host tries, in order.
//
// An explicit data directory (the host's -data-dir flag) is the only place
// looked: that is an operator or a test saying exactly where the agent is.
// Otherwise the system agent's socket comes first, as the system agent wins
// in config.DefaultDataDir; then the user's own install; then the system data
// directory, where agents before this change put it, which is only reachable
// by a host running as root but costs one failed stat to try.
func HostEndpoints(dataDir string) []string {
	return hostEndpoints(dataDir, SystemEndpoint(), config.UserDataDir(), config.SystemDataDir())
}

func hostEndpoints(override, systemEndpoint, userDataDir, systemDataDir string) []string {
	if override != "" {
		return []string{EndpointFor(override)}
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range []string{systemEndpoint, EndpointFor(userDataDir), EndpointFor(systemDataDir)} {
		if e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// listenPlan is where and how an agent opens the channel. Separated from
// Listen so the choice can be tested without being root.
type listenPlan struct {
	path string
	// runtimeDir, when set, is created (or verified) before binding, and must
	// be owned by this process's account; see secureRuntimeDir.
	runtimeDir string
	sockMode   os.FileMode
	// shared accepts every local user. A per-user agent accepts only its own.
	shared bool
}

func planFor(dataDir, systemDataDir, runtimeDir string, euid int) listenPlan {
	isSystemInstall := dataDir != "" && systemDataDir != "" &&
		filepath.Clean(dataDir) == filepath.Clean(systemDataDir)
	switch {
	case euid == 0 && isSystemInstall:
		return listenPlan{
			path:       filepath.Join(runtimeDir, socketName),
			runtimeDir: runtimeDir,
			sockMode:   0o666,
			shared:     true,
		}
	case euid == 0:
		// Root with a data directory of its own choosing: a developer's
		// machine or a test rig. Served to every user as it always was; the
		// host finds it with -data-dir.
		return listenPlan{path: EndpointFor(dataDir), sockMode: 0o666, shared: true}
	default:
		return listenPlan{path: EndpointFor(dataDir), sockMode: 0o600}
	}
}

// Listen opens the browser channel for an agent whose state is in dataDir.
//
// The listener it returns identifies the peer of every connection it accepts
// (PeerOf) and closes, without serving, any connection whose peer it cannot
// identify or, for a per-user agent, that belongs to another user.
func Listen(dataDir string) (net.Listener, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("browser: no data directory to place the socket in")
	}
	return listen(planFor(dataDir, config.SystemDataDir(), SystemRuntimeDir(), os.Geteuid()))
}

func listen(plan listenPlan) (net.Listener, error) {
	if plan.path == "" {
		return nil, fmt.Errorf("browser: no socket path")
	}
	if len(plan.path) > maxSocketPath {
		return nil, fmt.Errorf(
			"browser: socket path %q is %d bytes, over the %d-byte kernel limit; "+
				"use a shorter data directory", plan.path, len(plan.path), maxSocketPath)
	}
	if plan.runtimeDir != "" {
		if err := secureRuntimeDir(plan.runtimeDir, os.Geteuid()); err != nil {
			return nil, err
		}
	}
	if err := clearStale(plan.path); err != nil {
		return nil, err
	}

	ln, err := net.Listen("unix", plan.path)
	if err != nil {
		return nil, fmt.Errorf("browser: listen on %s: %w", plan.path, err)
	}
	if err := os.Chmod(plan.path, plan.sockMode); err != nil {
		ln.Close()
		return nil, fmt.Errorf("browser: set the socket's mode: %w", err)
	}
	return &authListener{
		UnixListener: ln.(*net.UnixListener),
		shared:       plan.shared,
		owner:        uint32(os.Geteuid()),
		log:          slog.Default(),
	}, nil
}

// secureRuntimeDir creates dir, or accepts an existing one, only if it is a
// real directory owned by euid in a parent nobody else can rearrange.
//
// The attack this exists for: before the agent first starts, a local user
// creates /run/dssone (or a symlink by that name) themselves. Were the agent
// to accept it, the user would own the directory the socket is in, could
// replace the socket with one of their own, and would then be sent every other
// user's uploads by their browser hosts. Refusing leaves the browser channel
// unavailable, which the next heartbeat reports; serving from a directory
// somebody else controls would be silent.
func secureRuntimeDir(dir string, euid int) error {
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return fmt.Errorf("browser: runtime directory's parent: %w", err)
	}
	pfi, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("browser: runtime directory's parent: %w", err)
	}
	if owner, ok := ownerOf(pfi); !ok || (owner != 0 && owner != euid) {
		return fmt.Errorf("browser: %s is not owned by root; refusing to serve the browser channel beneath it", parent)
	}
	// World-writable is only acceptable with the sticky bit, which stops
	// anybody else renaming or removing the directory once it is ours.
	// Group-writable is allowed: macOS's /private/var/run is root:daemon 0775.
	if pfi.Mode().Perm()&0o002 != 0 && pfi.Mode()&fs.ModeSticky == 0 {
		return fmt.Errorf("browser: %s is writable by every user; refusing to serve the browser channel beneath it", parent)
	}

	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { // #nosec G301 -- the socket directory users' browsers connect through; the socket checks the peer
		return fmt.Errorf("browser: create %s: %w", dir, err)
	}
	// Lstat, so that a symlink planted at this name is seen as one rather
	// than followed to wherever its owner pointed it.
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("browser: %s: %w", dir, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("browser: %s is not a directory (%v); refusing to serve the browser channel from it", dir, fi.Mode().Type())
	}
	if owner, ok := ownerOf(fi); !ok || owner != euid {
		return fmt.Errorf("browser: %s is owned by uid %d, not %d; refusing to serve the browser channel "+
			"from a directory another account controls -- remove it and restart the agent", dir, owner, euid)
	}
	// Ours, so only we could have set its mode; corrected rather than refused,
	// since a umask or an earlier version may have left it otherwise.
	if fi.Mode().Perm() != 0o755 {
		if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the socket directory users' browsers connect through; the socket checks the peer
			return fmt.Errorf("browser: set the mode of %s: %w", dir, err)
		}
	}
	return nil
}

func ownerOf(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, false
	}
	return int(st.Uid), true
}

// clearStale removes whatever is at path unless a live agent is serving it.
//
// A socket left behind by a killed agent has to be cleared, or every start
// after it fails with "address already in use". A socket a *running* agent is
// serving must not be: unlinking it and binding a new one always succeeds, so
// the second agent would silently take the channel and the first would sit
// accepting on a path nothing can reach any more. The difference is not
// visible from the filesystem, so it is settled by connecting -- but only to a
// socket, found with Lstat: a symlink at this path is removed, never
// followed, so it cannot point the check at somebody else's socket.
func clearStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("browser: inspect %s: %w", path, err)
	}
	if fi.Mode()&fs.ModeSocket != 0 {
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return fmt.Errorf("browser: %s is already being served by another agent", path)
		}
	}
	// os.Remove unlinks the entry itself, whatever it is; it does not follow
	// a symlink to its target.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("browser: clear stale socket: %w", err)
	}
	return nil
}

// authListener identifies the peer of each connection before handing it on.
type authListener struct {
	*net.UnixListener
	shared bool
	owner  uint32
	log    *slog.Logger
}

func (l *authListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		peer, err := peerCredentials(c)
		if err != nil {
			// Refused rather than served as nobody: an event with no account
			// on it would be attributed to the service account, which is the
			// bug this listener exists to fix. The host allows, as it does
			// for every failure.
			c.Close()
			l.log.Warn("browser connection refused: could not identify the connecting process", "err", err)
			continue
		}
		if !l.shared && peer.UID != l.owner {
			c.Close()
			l.log.Warn("browser connection refused: another user's process connected to a per-user agent",
				"uid", peer.UID, "pid", peer.PID)
			continue
		}
		return &peerConn{Conn: c, peer: peer}, nil
	}
}

// Dial connects to the agent's browser channel, and refuses to talk to it
// unless it is served by root or by this user.
//
// The check is the host's half of the squatting defence. The runtime directory
// already stops another user creating a socket where the system agent's
// belongs; this also covers the paths that directory does not -- a per-user
// data directory, an explicit -data-dir -- and means a host never sends a
// user's upload to a process run by some other user, whatever path it was
// given.
func Dial(endpoint string, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("unix", endpoint, timeout)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("browser: %s is not a unix socket", endpoint)
	}
	peer, err := peerCredentials(uc)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("browser: cannot identify the process serving %s: %w", endpoint, err)
	}
	if peer.UID != 0 && int(peer.UID) != os.Getuid() {
		c.Close()
		return nil, fmt.Errorf("browser: %s is served by uid %d, which is neither root nor this user; "+
			"not sending it anything", endpoint, peer.UID)
	}
	return c, nil
}

// peerUser names an identified peer's account from its uid.
func peerUser(p Peer) string { return userName(p.UID) }

// userName resolves a uid to the account name the agent records, the same
// form collectors.CurrentUser gives a per-user agent.
//
// os/user first. The release builds are CGO_ENABLED=0, and on Linux that
// os/user reads /etc/passwd and nothing else, so an account that lives in a
// directory -- AD or LDAP through sssd or winbind, which is most of the managed
// Linux desktops this ships to -- is not found there. getent asks NSS, which
// is where those accounts are. Answers are cached: names change rarely, and a
// directory lookup on every upload would be a directory lookup on every
// upload. A failure is cached briefly, so an unreachable directory costs one
// lookup a minute per user rather than one per connection.
func userName(uid uint32) string {
	now := time.Now()
	nameCache.Lock()
	if e, ok := nameCache.m[uid]; ok && (e.expires.IsZero() || now.Before(e.expires)) {
		nameCache.Unlock()
		return e.name
	}
	nameCache.Unlock()

	name, found := lookupName(uid)
	entry := nameEntry{name: name}
	if !found {
		entry.expires = now.Add(time.Minute)
	}
	nameCache.Lock()
	nameCache.m[uid] = entry
	nameCache.Unlock()
	return name
}

type nameEntry struct {
	name    string
	expires time.Time // zero: does not expire
}

var nameCache = struct {
	sync.Mutex
	m map[uint32]nameEntry
}{m: map[uint32]nameEntry{}}

func lookupName(uid uint32) (string, bool) {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username, true
	}
	if runtime.GOOS == "linux" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "getent", "passwd", id).Output(); err == nil { // #nosec G204 -- getent with a numeric uid from the socket peer
			if name, _, ok := strings.Cut(strings.TrimSpace(string(out)), ":"); ok && name != "" {
				return name, true
			}
		}
	}
	return "uid:" + id, false
}
