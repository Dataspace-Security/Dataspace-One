package verdict

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSystemExecDirsResolvesAndDedupes(t *testing.T) {
	links := map[string]string{"/bin": "/usr/bin", "/sbin": "/usr/sbin", "/lib": "/usr/lib", "/lib64": "/usr/lib64"}
	exists := map[string]bool{"/usr/bin": true, "/usr/sbin": true, "/usr/lib": true, "/usr/lib64": true, "/usr/lib/x86_64-linux-gnu": true}
	resolve := func(p string) (string, error) {
		if r, ok := links[p]; ok {
			p = r
		}
		if !exists[p] {
			return "", os.ErrNotExist
		}
		return p, nil
	}
	glob := func(pattern string) ([]string, error) {
		if pattern == "/usr/lib/*-linux-gnu*" {
			return []string{"/usr/lib/x86_64-linux-gnu"}, nil
		}
		if pattern == "/lib/*-linux-gnu*" {
			return []string{"/lib/x86_64-linux-gnu"}, nil // resolves to a missing path here
		}
		return nil, nil
	}
	got := systemExecDirs(resolve, glob, func(string) bool { return true })
	want := []string{"/usr/bin", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/sbin"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestExecIsNotHeldByOwnGate needs root (fanotify permission events). It
// reproduces the live deadlock's precondition: a FAN_OPEN_PERM mark on the
// root mount whose reader never answers. Starting a program must still work,
// while a file outside the system directories stays held.
//
//	go test -c -o /tmp/verdict.test ./internal/agent/verdict
//	sudo /tmp/verdict.test -test.run TestExecIsNotHeldByOwnGate -test.v
func TestExecIsNotHeldByOwnGate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir, err := os.MkdirTemp("/var/tmp", "gate-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	probe := filepath.Join(dir, "probe.txt")
	if err := os.WriteFile(probe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		t.Skipf("fanotify unavailable: %v", err)
	}
	// Closing the group releases anything still held, so the test cannot
	// wedge the machine on failure.
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()

	n := ignoreSystemExecs(fd, unix.FAN_OPEN_PERM)
	if n == 0 {
		t.Fatal("no system directory ignored")
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, unix.FAN_OPEN_PERM, unix.AT_FDCWD, "/var/tmp"); err != nil {
		t.Fatal(err)
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, unix.FAN_OPEN_PERM, unix.AT_FDCWD, "/"); err != nil {
		t.Fatal(err)
	}

	// The deadlock window is exec itself: Go's vfork parent is blocked until
	// the child has opened its program and loader. Start returning proves
	// that window passed without an answer from this process. What the child
	// opens afterwards (ld.so.cache, its libraries) the real gate answers
	// normally, because the parent is free again; this test's gate never
	// answers, so the child is released by closing the group at the end.
	cmd := exec.Command("/usr/bin/true")
	started := make(chan error, 1)
	go func() { started <- cmd.Start() }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("start: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("exec is held by the process's own unanswered gate (the vfork deadlock)")
	}

	held := make(chan error, 1)
	go func() {
		f, err := os.Open(probe)
		if err == nil {
			f.Close()
		}
		held <- err
	}()
	select {
	case <-held:
		t.Fatal("a file outside the system directories was not held by the gate")
	case <-time.After(500 * time.Millisecond):
	}
	unix.Close(fd) // releases the held open and the child
	fd = -1
	<-held
	_ = cmd.Wait()
}
