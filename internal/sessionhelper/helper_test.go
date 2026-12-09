package sessionhelper

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/sessionipc"
)

type fakeClip struct {
	mu      sync.Mutex
	seq     uint32
	text    string
	cleared []uint32
}

func (f *fakeClip) Seq() uint32 { f.mu.Lock(); defer f.mu.Unlock(); return f.seq }
func (f *fakeClip) Text() ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []byte(f.text), f.text != ""
}
func (f *fakeClip) Foreground() string { return "notepad.exe" }
func (f *fakeClip) ClearIf(seq uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if seq != f.seq {
		return false
	}
	f.cleared = append(f.cleared, seq)
	f.text = ""
	return true
}
func (f *fakeClip) copy(s string) { f.mu.Lock(); f.seq++; f.text = s; f.mu.Unlock() }

// fakeAgent blocks any copy containing "SECRET", answering after delay.
func fakeAgent(t *testing.T, delay time.Duration) (string, func() []sessionipc.Message) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var seen []sessionipc.Message
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn := sessionipc.NewConn(c)
				for {
					m, err := conn.Read()
					if err != nil {
						return
					}
					mu.Lock()
					seen = append(seen, m)
					mu.Unlock()
					time.Sleep(delay)
					_ = conn.Write(sessionipc.Message{Type: sessionipc.TypeVerdict, Seq: m.Seq,
						Block: strings.Contains(m.Text, "SECRET"), Notice: "not allowed"})
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []sessionipc.Message {
		mu.Lock()
		defer mu.Unlock()
		return append([]sessionipc.Message(nil), seen...)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out")
}

func TestABlockedCopyIsClearedAndThePersonTold(t *testing.T) {
	addr, seen := fakeAgent(t, 0)
	clip := &fakeClip{}
	var notices []string
	var nmu sync.Mutex
	h := &Helper{Clip: clip, Poll: 5 * time.Millisecond, Retry: 10 * time.Millisecond,
		Dial:   func() (net.Conn, error) { return net.Dial("tcp", addr) },
		Notify: func(s string) { nmu.Lock(); notices = append(notices, s); nmu.Unlock() }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)

	time.Sleep(50 * time.Millisecond)
	clip.copy("hello")
	waitUntil(t, func() bool { return len(seen()) == 1 })
	clip.copy("SECRET 1234")
	waitUntil(t, func() bool { clip.mu.Lock(); defer clip.mu.Unlock(); return len(clip.cleared) == 1 })
	if s := seen(); s[1].Foreground != "notepad.exe" || s[1].Text != "SECRET 1234" {
		t.Fatalf("sent %+v", s[1])
	}
	nmu.Lock()
	defer nmu.Unlock()
	if len(notices) != 1 || notices[0] != "not allowed" {
		t.Fatalf("notices %q", notices)
	}
}

// A newer copy made before the verdict arrives is the person's own work and
// is not cleared.
func TestANewerCopyIsLeftAlone(t *testing.T) {
	addr, seen := fakeAgent(t, 200*time.Millisecond)
	clip := &fakeClip{}
	h := &Helper{Clip: clip, Poll: 5 * time.Millisecond, Retry: 10 * time.Millisecond,
		Dial: func() (net.Conn, error) { return net.Dial("tcp", addr) }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	clip.copy("SECRET")
	waitUntil(t, func() bool { return len(seen()) >= 1 })
	clip.copy("my own newer text")
	time.Sleep(500 * time.Millisecond)
	clip.mu.Lock()
	defer clip.mu.Unlock()
	if len(clip.cleared) != 0 || clip.text != "my own newer text" {
		t.Fatalf("cleared %v, text %q", clip.cleared, clip.text)
	}
}

func TestItReconnectsWhenTheAgentComesBack(t *testing.T) {
	clip := &fakeClip{}
	var addr string
	var amu sync.Mutex
	h := &Helper{Clip: clip, Poll: 5 * time.Millisecond, Retry: 20 * time.Millisecond,
		Dial: func() (net.Conn, error) {
			amu.Lock()
			defer amu.Unlock()
			if addr == "" {
				return nil, net.ErrClosed
			}
			return net.Dial("tcp", addr)
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	time.Sleep(60 * time.Millisecond)
	a, _ := fakeAgent(t, 0)
	amu.Lock()
	addr = a
	amu.Unlock()
	time.Sleep(100 * time.Millisecond)
	clip.copy("SECRET")
	waitUntil(t, func() bool { clip.mu.Lock(); defer clip.mu.Unlock(); return len(clip.cleared) == 1 })
}

func TestOneNoticeAtATime(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	shown := 0
	n := OneAtATime(func(string) { mu.Lock(); shown++; mu.Unlock(); <-release })
	n("a")
	time.Sleep(20 * time.Millisecond)
	n("b")
	n("c")
	close(release)
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if shown != 1 {
		t.Fatalf("shown %d", shown)
	}
}

func dialTCP(addr string) func() (net.Conn, error) {
	return func() (net.Conn, error) { return net.Dial("tcp", addr) }
}
