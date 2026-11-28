package remotehelper

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// gaps-p8, GB8: Ctrl+Alt+Del and clipboard paste over the control channel,
// behind the same gate as every other key -- the person's grant of control.

type sasInput struct {
	fakeInput
	sas int
}

func (s *sasInput) SecureAttention() error {
	s.mu.Lock()
	s.sas++
	s.mu.Unlock()
	return nil
}

func TestSecureAttentionAndPasteNeedControlAndAreReported(t *testing.T) {
	var mu sync.Mutex
	var actions []protocol.RemoteAction
	authed := make(chan struct{})
	in := &sasInput{}
	b, p := connect(t, "grant-token-2", PeerEvents{
		Authenticated: func() { close(authed) },
		Action: func(kind string, chars int) {
			mu.Lock()
			actions = append(actions, protocol.RemoteAction{Kind: kind, Chars: chars})
			mu.Unlock()
		},
	}, in)
	b.send(t, CtlMessage{T: "hello", Token: "grant-token-2"})
	welcome := b.expect(t, "welcome")
	select {
	case <-authed:
	case <-time.After(10 * time.Second):
		t.Fatal("the token was not accepted")
	}
	feats := strings.Join(welcome.Features, ",")
	if !strings.Contains(feats, FeaturePaste) || !strings.Contains(feats, FeatureSecureAttention) {
		t.Fatalf("welcome features = %v, want sas and paste", welcome.Features)
	}

	// View only: both are refused and nothing reaches the desktop.
	b.send(t, CtlMessage{T: "sas"})
	if m := b.expect(t, "refused"); m.Reason != "no_control" {
		t.Errorf("sas without control: %+v", m)
	}
	b.send(t, CtlMessage{T: "paste", Text: "secret"})
	if m := b.expect(t, "refused"); m.Reason != "no_control" {
		t.Errorf("paste without control: %+v", m)
	}
	in.mu.Lock()
	early := in.sas
	in.mu.Unlock()
	if early != 0 || len(in.snapshot()) != 0 {
		t.Fatalf("input landed without control: sas=%d events=%v", early, in.snapshot())
	}

	p.SetControl(true)
	b.expect(t, "control")
	b.send(t, CtlMessage{T: "sas"})
	if m := b.expect(t, "done"); m.Reason != "sas" {
		t.Errorf("sas: %+v", m)
	}
	// A bell character is dropped; "Hi" and the newline are typed.
	b.send(t, CtlMessage{T: "paste", Text: "Hi\x07\r\n"})
	if m := b.expect(t, "done"); m.Reason != "paste" || m.Chars != 3 {
		t.Errorf("paste: %+v", m)
	}

	in.mu.Lock()
	sas := in.sas
	in.mu.Unlock()
	if sas != 1 {
		t.Errorf("secure attention sent %d times, want 1", sas)
	}
	var keys []int
	for _, e := range in.snapshot() {
		if e.kind == "key" && e.down {
			keys = append(keys, e.a)
		}
	}
	if len(keys) != 3 || keys[0] != 'H' || keys[1] != 'i' || keys[2] != 0xff0d {
		t.Errorf("typed keysyms = %#v", keys)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(actions) != 2 || actions[0].Kind != protocol.RemoteActionSecureAttention ||
		actions[1] != (protocol.RemoteAction{Kind: protocol.RemoteActionPaste, Chars: 3}) {
		t.Errorf("reported actions = %+v", actions)
	}
}

func TestAPlainInputAdvertisesPasteOnly(t *testing.T) {
	p := &Peer{cfg: PeerConfig{Input: &fakeInput{}}}
	if f := p.features(); len(f) != 1 || f[0] != FeaturePaste {
		t.Errorf("features = %v, want paste only", f)
	}
	if f := (&Peer{}).features(); f != nil {
		t.Errorf("no input should advertise nothing, got %v", f)
	}
}

func TestPasteTextIsCleanedAndCapped(t *testing.T) {
	long := strings.Repeat("a", protocol.RemotePasteMax+50)
	if got := PasteText(long); len([]rune(got)) != protocol.RemotePasteMax {
		t.Errorf("cap: %d characters", len([]rune(got)))
	}
	if got := PasteText("a\x00b\x1b[31mc\r\nd\te"); got != "ab[31mc\nd\te" {
		t.Errorf("cleaned = %q", got)
	}
}
