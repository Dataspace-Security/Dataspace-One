package instance_test

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/instance"
)

func TestOneAgentPerDirectory(t *testing.T) {
	dir := t.TempDir()
	if instance.Held(dir) || instance.PID(dir) != 0 {
		t.Fatal("a fresh directory reports a running agent")
	}
	l, err := instance.Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !instance.Held(dir) {
		t.Error("Held = false while the lock is held")
	}
	if got := instance.PID(dir); got != os.Getpid() {
		t.Errorf("PID = %d, want %d", got, os.Getpid())
	}
	l.Release()
	if instance.Held(dir) || instance.PID(dir) != 0 {
		t.Error("the lock is still reported after Release")
	}
	l2, err := instance.Acquire(dir)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	l2.Release()
}

// The lock is the operating system's, so it must also hold against another
// process, which is the case that matters: a second agent started at sign-in.
func TestASecondProcessIsRefused(t *testing.T) {
	if os.Getenv("INSTANCE_CHILD_DIR") != "" {
		_, err := instance.Acquire(os.Getenv("INSTANCE_CHILD_DIR"))
		if errors.Is(err, instance.ErrRunning) {
			os.Exit(3)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	l, err := instance.Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	cmd := exec.Command(os.Args[0], "-test.run=TestASecondProcessIsRefused")
	cmd.Env = append(os.Environ(), "INSTANCE_CHILD_DIR="+dir)
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("second process: %v, want it refused with ErrRunning", err)
	}
}

// A lock held for a moment, as Held and PID do to look, does not make a
// starting agent give up.
func TestAcquireWaitOutlastsABriefHolder(t *testing.T) {
	dir := t.TempDir()
	l, err := instance.Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(300 * time.Millisecond); l.Release() }()
	l2, err := instance.AcquireWait(dir, 3*time.Second)
	if err != nil {
		t.Fatalf("AcquireWait: %v", err)
	}
	l2.Release()

	held, _ := instance.Acquire(dir)
	defer held.Release()
	start := time.Now()
	if _, err := instance.AcquireWait(dir, 400*time.Millisecond); !errors.Is(err, instance.ErrRunning) {
		t.Fatalf("a lock held throughout: %v, want ErrRunning", err)
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Error("gave up before the timeout")
	}
}
