package desktop

import "testing"

func TestTheSessionEnvironmentIsKept(t *testing.T) {
	env, display := keepSessionEnv([][]byte{
		[]byte("HOME=/home/p"), []byte("DISPLAY=:0"), []byte("XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth"),
		[]byte("WAYLAND_DISPLAY="), []byte("SECRET_TOKEN=x"), []byte("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"),
	})
	if !display || len(env) != 3 {
		t.Fatalf("env %q display %v", env, display)
	}
	s := Session{Env: env}
	if s.Getenv("DISPLAY") != ":0" || s.Getenv("HOME") != "" {
		t.Fatal("getenv")
	}
	if _, d := keepSessionEnv([][]byte{[]byte("PATH=/usr/bin")}); d {
		t.Fatal("a process with no display counted")
	}
}

func TestExecutableNames(t *testing.T) {
	for in, want := range map[string]string{
		"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT": "ChatGPT",
		"/usr/lib/claude-desktop/claude-desktop (deleted)": "claude-desktop",
	} {
		if got := exeName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
