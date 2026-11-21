package instance_test

import (
	"errors"
	"os"
	"os/exec"
	"testing"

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
