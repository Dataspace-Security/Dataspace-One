package sysroot

import (
	"runtime"
	"testing"
)

func TestPathPrefersTheEnvironment(t *testing.T) {
	t.Setenv("SystemRoot", `D:\WIN`)
	if got := Path(); got != `D:\WIN` {
		t.Fatalf("Path = %q", got)
	}
}

func TestPathFallsBackWhenUnset(t *testing.T) {
	t.Setenv("SystemRoot", "")
	got := Path()
	if runtime.GOOS == "windows" && got == "" {
		t.Fatal("no Windows directory without SystemRoot")
	}
	if runtime.GOOS != "windows" && got != "" {
		t.Fatalf("Path = %q off Windows", got)
	}
}
