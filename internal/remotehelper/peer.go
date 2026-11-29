package remotehelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/pion/logging"
	"github.com/pion/webrtc/v4"
)

// The peer is the device's end of the WebRTC connection. The technician's
// browser makes the offer with two data channels:
//
//   - "ctl", ordered and reliable: JSON messages both ways -- the grant token
//     first, then input events and control requests from the browser; the
//     screen size, control decisions and goodbyes from here.
//   - "screen", ordered and reliable: the desktop as JPEG frames, each split
//     into chunks with an 8-byte header (frame number, chunk index, chunk
//     count; big-endian uint32, uint16, uint16), because a browser's data
//     channel message is safest kept under 64 KiB.
//
// Why frames on a data channel rather than a video track: a WebRTC video
// track needs a VP8 or H.264 encoder, and every Go one wraps a C library
// (libvpx, x264, OpenH264). That would end the helper being one static,
// cross-compiled binary. JPEG is in the standard library; the price is more
// bandwidth than a video codec for a busy screen, which help-desk work (a
// mostly still desktop, unchanged frames skipped) tolerates. A video track is
// the upgrade path, and the viewer already plays one if it is offered.
//
// Nothing is sent and no input is accepted until the browser has presented
// the grant token whose hash the signed grant carries.

// Data channel labels.
const (
	ChannelControl = "ctl"
	ChannelScreen  = "screen"
)

// FrameHeader is the size of a screen chunk's header.
const FrameHeader = 8

// frameChunk is the payload carried in one screen message.
const frameChunk = 16000

// helloTimeout is how long the browser has to present the token.
const helloTimeout = 20 * time.Second

// maxBuffered is how much may wait on the screen channel before a frame is
// skipped rather than queued behind the others.
const maxBuffered = 1 << 20

// CtlMessage is one control-channel message, either way.
type CtlMessage struct {
	T string `json:"t"`
	// hello
	Token string `json:"token,omitempty"`
	// mouse: x and y are 0..1 across the picture; b is the DOM button
	// (0 left, 1 middle, 2 right); dy the wheel.
	X  float64 `json:"x,omitempty"`
	Y  float64 `json:"y,omitempty"`
	B  int     `json:"b,omitempty"`
	DY float64 `json:"dy,omitempty"`
	// keys: KeyboardEvent.code and .key.
	Code string `json:"code,omitempty"`
	Key  string `json:"key,omitempty"`
	// screen
	W  int `json:"w,omitempty"`
	H  int `json:"h,omitempty"`
	SW int `json:"sw,omitempty"`
	SH int `json:"sh,omitempty"`
	// control
	Granted *bool `json:"granted,omitempty"`
	// bye, error, done, refused
	Reason string `json:"reason,omitempty"`
	// paste: the text to type on the device (gaps-p8).
	Text string `json:"text,omitempty"`
	// done (paste): how many characters were typed.
	Chars int `json:"chars,omitempty"`
	// welcome: the one-off actions this device can perform ("sas",
	// "paste"). A console shows those buttons only when they are listed.
	Features []string `json:"features,omitempty"`
}

// Control-channel features a helper may advertise in its welcome.
const (
	FeatureSecureAttention = "sas"
	FeaturePaste           = "paste"
)

// SecureAttention is an Input that can send Ctrl+Alt+Del.
type SecureAttention interface {
	SecureAttention() error
}

// TextInput is an Input that can type text, choosing the modifiers each
// character needs. It returns how many characters were typed.
type TextInput interface {
	TypeText(text string) (int, error)
}

// PeerEvents are what the peer tells the session.
type PeerEvents struct {
	// Authenticated: the browser presented the right token; the session is
	// active.
	Authenticated func()
	// ControlRequested: the technician asks for control.
	ControlRequested func()
	// Used: a capability was exercised for the first time.
	Used func(capability string)
	// Action: a one-off control action was applied (protocol.RemoteAction*).
	Action func(kind string, chars int)
	// Closed: the peer is gone, and why.
	Closed func(reason string)
}

// PeerConfig configure a Peer.
type PeerConfig struct {
	ICE         protocol.RemoteICEConfig
	TokenSHA256 []byte
	Screen      Screen
	Input       Input
	Events      PeerEvents
	// FPS is the frame rate ceiling; MaxWidth the picture's widest.
	FPS      int
	MaxWidth int
	Quality  int
	Log      *slog.Logger
}

// Peer is one connection.
type Peer struct {
	cfg PeerConfig
	pc  *webrtc.PeerConnection

	mu     sync.Mutex
	ctl    *webrtc.DataChannel
	screen *webrtc.DataChannel

	authed   atomic.Bool
	control  atomic.Bool
	closed   atomic.Bool
	usedView atomic.Bool
	usedCtl  atomic.Bool
	stop     chan struct{}
	once     sync.Once
}

// NewPeer builds the peer connection. Pion's own logging is held to errors:
// below that it can print descriptions and candidates.
func NewPeer(cfg PeerConfig) (*Peer, error) {
	if cfg.FPS <= 0 {
		cfg.FPS = 6
	}
	if cfg.MaxWidth <= 0 {
		cfg.MaxWidth = 1600
	}
	if cfg.Quality <= 0 {
		cfg.Quality = 60
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if len(cfg.TokenSHA256) != sha256.Size {
		return nil, errors.New("remotehelper: no token hash to check the browser against")
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelError
	se := webrtc.SettingEngine{LoggerFactory: lf}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))

	conf := webrtc.Configuration{}
	for _, s := range cfg.ICE.Servers {
		conf.ICEServers = append(conf.ICEServers, webrtc.ICEServer{
			URLs: s.URLs, Username: s.Username, Credential: s.Credential,
		})
	}
	pc, err := api.NewPeerConnection(conf)
	if err != nil {
		return nil, fmt.Errorf("remotehelper: peer connection: %w", err)
	}
	p := &Peer{cfg: cfg, pc: pc, stop: make(chan struct{})}
	pc.OnDataChannel(p.onDataChannel)
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		switch s {
		case webrtc.PeerConnectionStateFailed:
			p.finish("peer_failed")
		case webrtc.PeerConnectionStateClosed:
			p.finish("technician_left")
		}
	})
	return p, nil
}

// Answer takes the browser's offer and returns the complete answer, with
// every candidate gathered (no trickle).
func (p *Peer) Answer(ctx context.Context, offer string) (string, error) {
	if err := p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return "", fmt.Errorf("remotehelper: the offer: %w", err)
	}
	answer, err := p.pc.CreateAnswer(nil)
	if err != nil {
		return "", fmt.Errorf("remotehelper: answer: %w", err)
	}
	gathered := webrtc.GatheringCompletePromise(p.pc)
	if err := p.pc.SetLocalDescription(answer); err != nil {
		return "", fmt.Errorf("remotehelper: answer: %w", err)
	}
	select {
	case <-gathered:
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(15 * time.Second):
		// Send what there is: host candidates are enough on a LAN.
	}
	return p.pc.LocalDescription().SDP, nil
}

func (p *Peer) onDataChannel(dc *webrtc.DataChannel) {
	switch dc.Label() {
	case ChannelControl:
		p.mu.Lock()
		p.ctl = dc
		p.mu.Unlock()
		dc.OnOpen(func() {
			time.AfterFunc(helloTimeout, func() {
				if !p.authed.Load() {
					p.Close("no_token")
				}
			})
		})
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			// A paste carries up to RemotePasteMax characters, so a
			// control message may be larger than an input event.
			if !m.IsString || len(m.Data) > 16384 {
				return
			}
			var msg CtlMessage
			if json.Unmarshal(m.Data, &msg) != nil {
				return
			}
			p.onControl(msg)
		})
		dc.OnClose(func() { p.finish("technician_left") })
	case ChannelScreen:
		p.mu.Lock()
		p.screen = dc
		p.mu.Unlock()
		dc.OnOpen(p.maybeStartFrames)
	default:
		dc.Close()
	}
}

func (p *Peer) send(msg CtlMessage) {
	p.mu.Lock()
	dc := p.ctl
	p.mu.Unlock()
	if dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
		return
	}
	raw, _ := json.Marshal(msg)
	_ = dc.SendText(string(raw))
}

func (p *Peer) onControl(msg CtlMessage) {
	if !p.authed.Load() {
		if msg.T != "hello" {
			return
		}
		sum := sha256.Sum256([]byte(msg.Token))
		if subtle.ConstantTimeCompare(sum[:], p.cfg.TokenSHA256) != 1 {
			p.send(CtlMessage{T: "error", Reason: "bad_token"})
			p.Close("bad_token")
			return
		}
		p.authed.Store(true)
		w, h := p.cfg.Screen.Size()
		sw, sh := scaledSize(w, h, p.cfg.MaxWidth)
		f := false
		p.send(CtlMessage{T: "welcome", Granted: &f, Features: p.features()})
		p.send(CtlMessage{T: "screen", W: sw, H: sh, SW: w, SH: h})
		if p.cfg.Events.Authenticated != nil {
			p.cfg.Events.Authenticated()
		}
		p.maybeStartFrames()
		return
	}
	switch msg.T {
	case "bye":
		p.finish("technician_left")
		p.pc.Close()
	case "control_request":
		if !p.control.Load() && p.cfg.Events.ControlRequested != nil {
			p.cfg.Events.ControlRequested()
		}
	case "mm", "md", "mu", "wh", "kd", "ku":
		p.input(msg)
	case "sas":
		p.secureAttention()
	case "paste":
		p.paste(msg.Text)
	}
}

// features are the one-off actions this desktop's input can perform.
func (p *Peer) features() []string {
	if p.cfg.Input == nil {
		return nil
	}
	out := []string{FeaturePaste}
	if _, ok := p.cfg.Input.(SecureAttention); ok {
		out = append(out, FeatureSecureAttention)
	}
	return out
}

// secureAttention sends Ctrl+Alt+Del, only while the person has granted
// control -- the same gate as every other key.
func (p *Peer) secureAttention() {
	sa, ok := p.cfg.Input.(SecureAttention)
	switch {
	case !p.control.Load():
		p.send(CtlMessage{T: "refused", Reason: "no_control"})
		return
	case !ok:
		p.send(CtlMessage{T: "refused", Reason: "unsupported"})
		return
	}
	if err := sa.SecureAttention(); err != nil {
		p.cfg.Log.Debug("remote secure attention failed", "err", err)
		p.send(CtlMessage{T: "refused", Reason: "failed"})
		return
	}
	p.send(CtlMessage{T: "done", Reason: "sas"})
	if p.cfg.Events.Action != nil {
		p.cfg.Events.Action(protocol.RemoteActionSecureAttention, 0)
	}
}

// paste types text on the device, only while the person has granted
// control. Text only, at most protocol.RemotePasteMax characters.
func (p *Peer) paste(text string) {
	if !p.control.Load() || p.cfg.Input == nil {
		p.send(CtlMessage{T: "refused", Reason: "no_control"})
		return
	}
	text = PasteText(text)
	if text == "" {
		p.send(CtlMessage{T: "refused", Reason: "empty"})
		return
	}
	var typed int
	var err error
	if ti, ok := p.cfg.Input.(TextInput); ok {
		typed, err = ti.TypeText(text)
	} else {
		typed, err = typeByKeysym(p.cfg.Input, text)
	}
	if err != nil {
		p.cfg.Log.Debug("remote paste failed", "err", err, "typed", typed)
	}
	if typed == 0 {
		p.send(CtlMessage{T: "refused", Reason: "failed"})
		return
	}
	p.send(CtlMessage{T: "done", Reason: "paste", Chars: typed})
	if p.cfg.Events.Action != nil {
		p.cfg.Events.Action(protocol.RemoteActionPaste, typed)
	}
	if p.usedCtl.CompareAndSwap(false, true) && p.cfg.Events.Used != nil {
		p.cfg.Events.Used(protocol.RemoteCapControl)
	}
}

// PasteText cleans text for typing: control characters other than tab and
// newline are dropped, CRLF becomes LF, and it is cut at RemotePasteMax
// characters.
func PasteText(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var b strings.Builder
	n := 0
	for _, r := range text {
		if n >= protocol.RemotePasteMax {
			break
		}
		if r == utf8.RuneError || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// RuneKeysym is the X11 keysym that types r.
func RuneKeysym(r rune) uint32 {
	switch {
	case r == '\n':
		return 0xff0d // Return
	case r == '\t':
		return 0xff09 // Tab
	case r >= 0x20 && r <= 0x7e, r >= 0xa0 && r <= 0xff:
		return uint32(r)
	case r > 0xff:
		return 0x01000000 + uint32(r)
	}
	return 0
}

// typeByKeysym is the fallback for an Input with no TextInput: one key per
// character, with no modifiers chosen.
func typeByKeysym(in Input, text string) (int, error) {
	typed := 0
	var firstErr error
	for _, r := range text {
		ks := RuneKeysym(r)
		if ks == 0 {
			continue
		}
		if err := in.Key(ks, true); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_ = in.Key(ks, false)
		typed++
	}
	return typed, firstErr
}

// input applies one event, and only while the person has granted control.
func (p *Peer) input(msg CtlMessage) {
	if !p.control.Load() || p.cfg.Input == nil {
		return
	}
	w, h := p.cfg.Screen.Size()
	x, y := int(clamp01(msg.X)*float64(w-1)+0.5), int(clamp01(msg.Y)*float64(h-1)+0.5)
	var err error
	switch msg.T {
	case "mm":
		err = p.cfg.Input.Move(x, y)
	case "md", "mu":
		b := map[int]int{0: 1, 1: 2, 2: 3}[msg.B]
		if b == 0 {
			return
		}
		if err = p.cfg.Input.Move(x, y); err == nil {
			err = p.cfg.Input.Button(b, msg.T == "md")
		}
	case "wh":
		steps := int(msg.DY / 50)
		if steps == 0 && msg.DY != 0 {
			steps = 1
			if msg.DY < 0 {
				steps = -1
			}
		}
		err = p.cfg.Input.Scroll(steps)
	case "kd", "ku":
		ks := KeysymFor(msg.Code, msg.Key)
		if ks == 0 {
			return
		}
		err = p.cfg.Input.Key(ks, msg.T == "kd")
	}
	if err != nil {
		p.cfg.Log.Debug("remote input failed", "err", err)
		return
	}
	if p.usedCtl.CompareAndSwap(false, true) && p.cfg.Events.Used != nil {
		p.cfg.Events.Used(protocol.RemoteCapControl)
	}
}

func clamp01(v float64) float64 {
	switch {
	case v < 0:
		return 0
	case v > 1:
		return 1
	}
	return v
}

// SetControl records the person's decision and tells the technician.
func (p *Peer) SetControl(granted bool) {
	p.control.Store(granted)
	p.send(CtlMessage{T: "control", Granted: &granted})
}

// Close says goodbye and closes the connection.
func (p *Peer) Close(reason string) {
	p.send(CtlMessage{T: "bye", Reason: reason})
	p.finish(reason)
	go func() {
		// Give the goodbye a moment to leave.
		time.Sleep(200 * time.Millisecond)
		p.pc.Close()
	}()
}

func (p *Peer) finish(reason string) {
	p.once.Do(func() {
		p.closed.Store(true)
		p.control.Store(false)
		close(p.stop)
		if p.cfg.Events.Closed != nil {
			p.cfg.Events.Closed(reason)
		}
	})
}

func (p *Peer) maybeStartFrames() {
	p.mu.Lock()
	dc := p.screen
	p.mu.Unlock()
	if dc == nil || !p.authed.Load() || dc.ReadyState() != webrtc.DataChannelStateOpen {
		return
	}
	if p.usedView.CompareAndSwap(false, true) {
		go p.frames(dc)
		if p.cfg.Events.Used != nil {
			p.cfg.Events.Used(protocol.RemoteCapView)
		}
	}
}

// frames captures and sends the screen until the peer closes.
func (p *Peer) frames(dc *webrtc.DataChannel) {
	tick := time.NewTicker(time.Second / time.Duration(p.cfg.FPS))
	defer tick.Stop()
	var (
		dst      *image.RGBA
		seq      uint32
		lastSent time.Time
		buf      bytes.Buffer
		lastW    int
		lastH    int
	)
	for {
		select {
		case <-p.stop:
			return
		case <-tick.C:
		}
		w, h := p.cfg.Screen.Size()
		if w != lastW || h != lastH {
			sw, sh := scaledSize(w, h, p.cfg.MaxWidth)
			dst = image.NewRGBA(image.Rect(0, 0, sw, sh))
			if lastW != 0 {
				p.send(CtlMessage{T: "screen", W: sw, H: sh, SW: w, SH: h})
			}
			lastW, lastH = w, h
			lastSent = time.Time{}
		}
		if dc.BufferedAmount() > maxBuffered {
			continue
		}
		changed, err := p.cfg.Screen.Capture(dst)
		if err != nil {
			p.cfg.Log.Debug("screen capture failed", "err", err)
			continue
		}
		// Unchanged frames are skipped, but one goes every two seconds so a
		// viewer that lost one is never left with a stale picture for long.
		if !changed && time.Since(lastSent) < 2*time.Second {
			continue
		}
		buf.Reset()
		if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: p.cfg.Quality}); err != nil {
			continue
		}
		seq++
		if err := SendFrame(dc, seq, buf.Bytes()); err != nil {
			return
		}
		lastSent = time.Now()
	}
}

// DataSender is the part of a data channel SendFrame needs.
type DataSender interface{ Send([]byte) error }

// SendFrame splits one encoded frame into chunks and sends them.
func SendFrame(dc DataSender, seq uint32, frame []byte) error {
	count := (len(frame) + frameChunk - 1) / frameChunk
	if count == 0 || count > 0xffff {
		return nil
	}
	msg := make([]byte, FrameHeader+frameChunk)
	for i := 0; i < count; i++ {
		part := frame[i*frameChunk : min((i+1)*frameChunk, len(frame))]
		binary.BigEndian.PutUint32(msg[0:4], seq)
		binary.BigEndian.PutUint16(msg[4:6], uint16(i))
		binary.BigEndian.PutUint16(msg[6:8], uint16(count))
		n := copy(msg[FrameHeader:], part)
		if err := dc.Send(msg[:FrameHeader+n]); err != nil {
			return err
		}
	}
	return nil
}

// scaledSize fits w x h within maxWidth, keeping the shape.
func scaledSize(w, h, maxWidth int) (int, int) {
	if w <= 0 || h <= 0 {
		return 1, 1
	}
	if w <= maxWidth {
		return w, h
	}
	return maxWidth, max(1, h*maxWidth/w)
}
