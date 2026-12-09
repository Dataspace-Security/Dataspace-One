//go:build linux || darwin

package sessionhelper

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTools is a clipboard the read and clear commands act on.
type fakeTools struct {
	mu      sync.Mutex
	content string
	clears  int
}

func (f *fakeTools) run(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Contains(strings.Join(argv, " "), "clear") || argv[0] == "pbcopy" || (argv[0] == "xclip" && argv[len(argv)-1] == "-i") {
		f.content = ""
		f.clears++
		return nil, nil
	}
	if f.content == "" {
		return nil, errors.New("nothing is copied")
	}
	return []byte(f.content), nil
}

func (f *fakeTools) set(s string) { f.mu.Lock(); f.content = s; f.mu.Unlock() }

func TestCommandClipboardCountsChangesAndClearsOnlyThatCopy(t *testing.T) {
	tools := &fakeTools{}
	c := &cmdClipboard{read: []string{"xclip", "-o"}, clear: []string{"xclip", "-i"}, clearIn: []byte{}, run: tools.run}

	s0 := c.Seq()
	if _, ok := c.Text(); ok {
		t.Fatal("an empty clipboard has text")
	}
	tools.set("PAN ABCPS1234K")
	s1 := c.Seq()
	if s1 == s0 {
		t.Fatal("a copy was not counted")
	}
	if text, ok := c.Text(); !ok || string(text) != "PAN ABCPS1234K" {
		t.Fatalf("text %q", text)
	}
	if c.Seq() != s1 {
		t.Fatal("an unchanged clipboard was counted again")
	}
	// Something newer was copied: the older copy is not cleared.
	tools.set("my own newer text")
	if c.ClearIf(s1) {
		t.Fatal("cleared a newer copy")
	}
	s2 := c.Seq()
	if !c.ClearIf(s2) || tools.content != "" || tools.clears != 1 {
		t.Fatalf("not cleared: %q, %d clears", tools.content, tools.clears)
	}
	if c.ClearIf(s2) {
		t.Fatal("cleared twice")
	}
}

// The whole helper over the command clipboard: a blocked copy is cleared.
func TestTheHelperClearsABlockedCopyOnLinuxAndMacOS(t *testing.T) {
	tools := &fakeTools{}
	clip := &cmdClipboard{read: []string{"pbpaste"}, clear: []string{"pbcopy"}, clearIn: []byte{}, run: tools.run}
	addr, _ := fakeAgent(t, 0)
	h := &Helper{Clip: clip, Poll: 5e6, Retry: 1e7, Dial: dialTCP(addr)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	time.Sleep(50 * time.Millisecond) // connected, and the first read taken
	tools.set("SECRET card 4111")
	waitUntil(t, func() bool { tools.mu.Lock(); defer tools.mu.Unlock(); return tools.clears == 1 && tools.content == "" })
}
