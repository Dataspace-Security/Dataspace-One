// Package instance makes sure one agent runs per state directory, and records
// which process it is.
//
// Two agents on one directory share a spool, an identity and a policy cache,
// and each would upload, trim and rewrite what the other is using. With a
// system service that only happened by mistake. A per-user install makes it
// routine: the agent starts at every sign-in, and a second sign-in session or a
// re-run of the installer would start another. So `run` takes an exclusive lock
// for its lifetime, and refuses to start when another process holds it.
//
// The lock is held by the operating system on an open file, so it goes away
// with the process however that ends: there is no stale lock to clean up after
// a crash or a power cut, which a PID file on its own would leave.
package instance

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrRunning is returned by Acquire when another agent holds the directory.
var ErrRunning = errors.New("instance: another agent is already running on this state directory")

const (
	lockFile = "agent.lock"
	pidFile  = "agent.pid"
)

// Lock is a held instance lock.
type Lock struct {
	f   *os.File
	dir string
}

// Acquire takes the lock for dataDir and records this process's ID beside it.
func Acquire(dataDir string) (*Lock, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("instance: create %s: %w", dataDir, err)
	}
	f, err := os.OpenFile(filepath.Join(dataDir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("instance: open lock: %w", err)
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, err
	}
	// Best effort: the PID is for uninstall to find the process, and the lock,
	// not this file, is what decides whether one is running.
	_ = os.WriteFile(filepath.Join(dataDir, pidFile), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	return &Lock{f: f, dir: dataDir}, nil
}

// AcquireWait is Acquire, retried until timeout while another process holds
// the lock. Held and PID take the lock for an instant to look, and an agent
// starting in that instant (at sign-in, say, while an installer checks) must
// not give up on a lock nobody is really keeping.
func AcquireWait(dataDir string, timeout time.Duration) (*Lock, error) {
	deadline := time.Now().Add(timeout)
	for {
		l, err := Acquire(dataDir)
		if !errors.Is(err, ErrRunning) || time.Now().After(deadline) {
			return l, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Release drops the lock. Closing the file is what releases it, which is also
// what happens when the process exits without calling this.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = os.Remove(filepath.Join(l.dir, pidFile))
	_ = l.f.Close()
	l.f = nil
}

// Held reports whether an agent holds the lock for dataDir right now.
func Held(dataDir string) bool {
	if _, err := os.Stat(filepath.Join(dataDir, lockFile)); err != nil {
		return false
	}
	l, err := Acquire(dataDir)
	if errors.Is(err, ErrRunning) {
		return true
	}
	l.Release()
	return false
}

// PID is the process ID the running agent recorded, or 0 if none is running.
func PID(dataDir string) int {
	if !Held(dataDir) {
		return 0
	}
	body, err := os.ReadFile(filepath.Join(dataDir, pidFile))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}
