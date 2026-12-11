package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// The local "open an encrypted file" protocol, the same over the Unix socket
// on Linux and the named pipe on Windows. Both directions are frames,
// [uint32 length][bytes], ended by a frame of length endFrame, so neither end
// needs a half-close (which a Windows byte-mode pipe does not have).
//
// The caller (dssone-agent open, run as the person) sends the .dssenc bytes
// as frames and an end frame; the agent answers with frames of plaintext,
// then an end frame followed by a JSON openStatus. Plaintext arrives before
// the final authentication check: the caller keeps it only when the status
// says ok.
const endFrame = ^uint32(0)

// maxFrame bounds one frame either way.
const maxFrame = 1 << 20

// maxOpensPerUser bounds the openings one user may have in progress at
// once on the local socket: each holds a goroutine and a 30-minute deadline,
// and the socket is open to every local user.
const maxOpensPerUser = 4

// peerLimiter counts connections in progress per peer.
type peerLimiter struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

func newPeerLimiter(max int) *peerLimiter { return &peerLimiter{n: map[string]int{}, max: max} }

// acquire takes a slot for peer, reporting false when it has max already.
func (l *peerLimiter) acquire(peer string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[peer] >= l.max {
		return false
	}
	l.n[peer]++
	return true
}

func (l *peerLimiter) release(peer string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[peer] <= 1 {
		delete(l.n, peer)
		return
	}
	l.n[peer]--
}

type openStatus struct {
	OK    bool   `json:"ok"`
	Name  string `json:"name,omitempty"`
	Error string `json:"error,omitempty"`
}

type frameWriter struct{ w io.Writer }

func (f frameWriter) Write(p []byte) (int, error) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(p))) // #nosec G115 -- at most one 64 KB chunk
	if _, err := f.w.Write(l[:]); err != nil {
		return 0, err
	}
	return f.w.Write(p)
}

func writeEnd(w io.Writer) error {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], endFrame)
	_, err := w.Write(l[:])
	return err
}

// frameReader reads frames until the end frame, then reports io.EOF.
type frameReader struct {
	r    io.Reader
	left uint32
	done bool
}

func (f *frameReader) Read(p []byte) (int, error) {
	for f.left == 0 {
		if f.done {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(f.r, l[:]); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		n := binary.BigEndian.Uint32(l[:])
		if n == endFrame {
			f.done = true
			return 0, io.EOF
		}
		if n > maxFrame {
			return 0, errors.New("frame too large")
		}
		f.left = n
	}
	if uint32(len(p)) > f.left { // #nosec G115 -- a read buffer
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= uint32(n) // #nosec G115 -- n <= len(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func writeStatus(w io.Writer, st openStatus) error {
	if err := writeEnd(w); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(st)
}

// OpenEncrypted asks the running agent at endpoint (the socket path, or the
// pipe name on Windows) to open the encrypted file read from in, writing the
// plaintext to out. It returns the original file name. On any error out
// must be discarded.
func OpenEncrypted(endpoint string, in io.Reader, out io.Writer) (string, error) {
	c, err := dialOpen(endpoint)
	if err != nil {
		return "", fmt.Errorf("the DSS ONE agent is not running here, or this system cannot open encrypted files: %w", err)
	}
	defer c.Close()
	errc := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		_, err := io.CopyBuffer(frameWriter{c}, in, buf)
		if err == nil {
			err = writeEnd(c)
		}
		errc <- err
	}()
	if _, err := io.Copy(out, &frameReader{r: c}); err != nil {
		return "", errors.New("the agent ended the exchange early")
	}
	var st openStatus
	if err := json.NewDecoder(io.LimitReader(c, 4096)).Decode(&st); err != nil {
		return "", errors.New("the agent sent a malformed reply")
	}
	if err := <-errc; err != nil {
		return "", err
	}
	if !st.OK {
		return "", errors.New(st.Error)
	}
	return st.Name, nil
}

// serveOpen answers one opening request from who, as the kernel named them.
func (a *Agent) serveOpen(c net.Conn, who string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Minute))
	in := &frameReader{r: c}
	h, err := filecrypt.Decrypt(frameWriter{c}, in, a.fileKeys)
	// Drain what the caller still sends (a refused file stops the decrypt
	// early), so it is not blocked writing when the status arrives.
	_, _ = io.Copy(io.Discard, io.LimitReader(in, 1<<40))
	st := openStatus{OK: err == nil, Name: h.Name}
	switch {
	case errors.Is(err, filecrypt.ErrUnknownKey):
		st.Error = "this file was encrypted by another organisation, or with a key this device has not received yet"
	case errors.Is(err, filecrypt.ErrNotEncrypted):
		st.Error = "this is not a DSS ONE encrypted file"
	case err != nil:
		st.Error = "the file is damaged or was altered, so it was not opened"
	}
	_ = writeStatus(c, st)
	a.recordOpen(who, h, err)
}

// recordOpen reports each opening attempt: who, which file, whether it opened.
func (a *Agent) recordOpen(who string, h filecrypt.Header, err error) {
	id, _ := uuid.NewV7()
	ev := protocol.Event{
		Schema: protocol.Schema, EventID: id.String(), DeviceID: a.id.DeviceID,
		OccurredAt: time.Now().UTC(), Channel: "file", Operation: "decrypt",
		CorrelationID: id.String(), SourceComponent: "open_socket", OS: decision.AgentOS(),
		Provenance: protocol.ProvenanceObserved,
		Actor:      protocol.Actor{User: who, Process: "dssone-agent open"},
		Object:     protocol.Object{Path: h.Name, Size: h.Size, SHA256: h.SHA256},
		Verdict:    protocol.VerdictSummary{Action: "log"},
	}
	if err != nil {
		ev.Verdict.EncryptError = "open refused: " + err.Error()
	}
	if a.spool == nil {
		return
	}
	if serr := a.spool.Append(ev); serr != nil {
		a.dropped.Add(1)
	}
}
