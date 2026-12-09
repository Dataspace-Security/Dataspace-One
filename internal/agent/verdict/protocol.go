// Package verdict is the user-mode half of the enforcement shim.
//
// The kernel component intercepts an operation, asks this package whether to
// permit it, and applies the answer. ADR-0004 §1 puts the split exactly there:
// the shim parses nothing, matches nothing, and evaluates no policy, because
// all of that is code that reads attacker-influenced content, and a fault in it
// must be able to crash a restartable process rather than a machine.
//
// Everything here is written so that the only failure mode is permitting an
// operation. A DLP agent that wrongly permits a file copy loses a file. A DLP
// agent that wrongly blocks one, or hangs deciding, takes out every endpoint in
// the bank at the same moment -- which is the failure ADR-0004 exists to
// prevent and the one that ends the company.
package verdict

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Wire format.
//
// A fixed header with length-prefixed strings, not JSON. The other end of this
// pipe is kernel-mode code: a parser it can implement in fifty lines with no
// allocation and no recursion is worth far more than a format that is pleasant
// to read in a log. Every field is little-endian, which is what both supported
// architectures already are.
const (
	// Magic marks our frames. It is checked on both sides so that a wrong pipe,
	// a squatting process, or a stream that has lost sync is detected rather
	// than parsed as something plausible.
	Magic uint32 = 0x44535652 // "DSVR"

	// Version is bumped for any change to the layout below. The driver and the
	// service update independently -- a customer reboots between them -- so a
	// mismatched pair is normal and must fail open rather than misparse.
	Version uint16 = 1

	// MaxFrameBytes bounds a single request. Paths are the only thing that can
	// grow, and Windows caps an extended path at 32767 UTF-16 code units; this
	// leaves room for that plus the other fields. A frame claiming more than
	// this is rejected without allocating for it.
	MaxFrameBytes = 128 << 10
)

// Decisions the shim can be told to apply.
//
// Deliberately a smaller set than policy.Verdict. The kernel does not need to
// know the difference between "warn" and "justify" -- both permit the operation
// and hand the user experience to the service -- and every distinction the
// driver does not have to encode is one it cannot get wrong.
const (
	DecisionAllow uint8 = 0
	DecisionDeny  uint8 = 1
)

// Reason codes, for the shim's own logging and for support calls. The service
// records the real detail; this is what a driver can write to an event log
// without a string table.
const (
	ReasonPolicyAllow uint8 = 0
	ReasonPolicyDeny  uint8 = 1
	// ReasonTimeout means the service ran out of its own budget and permitted
	// the operation rather than let the shim's harder deadline expire. See
	// Server.Budget.
	ReasonTimeout uint8 = 2
	// ReasonUnavailable covers every other fail-open: a panic, an overloaded
	// queue, no policy yet, a request we could not parse.
	ReasonUnavailable uint8 = 3
	// ReasonSuppressed means enforcement is switched off for this tenant
	// (ADR-0004 §4). Recorded distinctly because "we chose not to enforce" and
	// "we could not decide" are different facts during an incident.
	ReasonSuppressed uint8 = 4
	// ReasonFailClosed accompanies a deny that was issued because the decision
	// budget expired while an applicable fail-closed blocking policy was in
	// force (policy.Action.FailClosed). The decision byte is what a shim
	// applies; an older shim that does not know this reason treats it as
	// logging-only and still applies the deny.
	ReasonFailClosed uint8 = 5
)

var (
	// ErrNoShim means this platform has no kernel shim to talk to. Declared
	// here rather than beside the non-Windows listener so callers can test for
	// it in code that compiles for every platform.
	ErrNoShim = errors.New("verdict: this platform has no enforcement shim channel")

	ErrBadMagic    = errors.New("verdict: frame is not ours")
	ErrBadVersion  = errors.New("verdict: unsupported protocol version")
	ErrFrameTooBig = errors.New("verdict: frame exceeds the maximum size")
	ErrMalformed   = errors.New("verdict: malformed frame")
)

// Request is one operation the shim is holding open, waiting for an answer.
type Request struct {
	// ID correlates the response. The shim chooses it; we echo it back and
	// never interpret it.
	ID uint64
	// PID and SID identify who is doing this. Both come from the kernel, which
	// is the only place they can be trusted -- a user-mode process asking on
	// its own behalf can claim anything.
	PID uint32
	SID string

	Channel   string
	Operation string
	User      string
	Process   string

	Path string
	Size int64

	DestKind   string
	DestVolume string
	DestSerial string
	// DestDomain names the service a file is going to when that is known
	// from the process (the messaging app). Not on the wire: filled
	// in-process by the Linux app gate.
	DestDomain string

	// DestVID, DestPID and DestEncrypted are the device behind the
	// destination volume: its USB vendor and product and whether the volume
	// is encrypted (nil: unknown). Not on the wire -- the kernel shim does
	// not know them -- but filled in-process by the Linux fanotify enforcer
	// from sysfs, so a device-control rule on a vendor, a product or
	// encryption is decided at open time there.
	DestVID       string
	DestPID       string
	DestEncrypted *bool
}

// Response is the answer the shim applies.
type Response struct {
	ID       uint64
	Decision uint8
	Reason   uint8
}

// requestHeader is the fixed part, before the strings.
//
//	magic    uint32
//	version  uint16
//	_        uint16   reserved, must be zero
//	id       uint64
//	pid      uint32
//	_        uint32   reserved
//	size     int64
//	nstrings uint16
//	_        uint16   reserved
const requestHeaderBytes = 4 + 2 + 2 + 8 + 4 + 4 + 8 + 2 + 2

// responseBytes is the whole response: magic, version, decision, reason, id.
const responseBytes = 4 + 2 + 1 + 1 + 8

// requestStrings is the order strings appear on the wire. Append only: the
// reader tolerates a shorter list from an older driver, so adding a field does
// not require both sides to update together.
var requestStrings = []string{
	"sid", "channel", "operation", "user", "process",
	"path", "dest_kind", "dest_volume", "dest_serial",
}

// EncodeRequest writes a request. Used by tests and by the shim simulator in
// dssonectl; the driver has its own implementation in C.
func EncodeRequest(w io.Writer, r Request) error {
	values := []string{
		r.SID, r.Channel, r.Operation, r.User, r.Process,
		r.Path, r.DestKind, r.DestVolume, r.DestSerial,
	}

	size := requestHeaderBytes
	for _, v := range values {
		size += 4 + len(v)
	}
	if size > MaxFrameBytes {
		return ErrFrameTooBig
	}

	buf := make([]byte, 0, size)
	buf = binary.LittleEndian.AppendUint32(buf, Magic)
	buf = binary.LittleEndian.AppendUint16(buf, Version)
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint64(buf, r.ID)
	buf = binary.LittleEndian.AppendUint32(buf, r.PID)
	buf = binary.LittleEndian.AppendUint32(buf, 0)
	buf = binary.LittleEndian.AppendUint64(buf, uint64(r.Size))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(values)))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	for _, v := range values {
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(v)))
		buf = append(buf, v...)
	}

	_, err := w.Write(buf)
	return err
}

// DecodeRequest reads one request.
//
// Every error it returns is a reason to permit the operation, never to deny it.
// A driver we cannot understand -- newer, older, or corrupt -- must not be able
// to stop work on the machine.
func DecodeRequest(r io.Reader) (Request, error) {
	var head [requestHeaderBytes]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Request{}, err
	}

	if got := binary.LittleEndian.Uint32(head[0:4]); got != Magic {
		return Request{}, fmt.Errorf("%w: got %#08x", ErrBadMagic, got)
	}
	if got := binary.LittleEndian.Uint16(head[4:6]); got != Version {
		return Request{}, fmt.Errorf("%w: got %d, understand %d", ErrBadVersion, got, Version)
	}

	req := Request{
		ID:  binary.LittleEndian.Uint64(head[8:16]),
		PID: binary.LittleEndian.Uint32(head[16:20]),
	}
	// A size past int64 is no real file; read it as unknown (0) rather than
	// let it wrap negative into the event.
	if size := binary.LittleEndian.Uint64(head[24:32]); size <= math.MaxInt64 {
		req.Size = int64(size)
	}

	// A newer driver may send fields we do not know about. Read all of them so
	// the stream stays in sync, and interpret only the ones we understand --
	// that is what lets the driver and the service update on different days.
	// The count is bounded by the frame budget below rather than by itself, so
	// a frame claiming sixty thousand strings runs out of bytes immediately.
	count := int(binary.LittleEndian.Uint16(head[32:34]))

	values := make([]string, 0, min(count, len(requestStrings)))
	remaining := MaxFrameBytes - requestHeaderBytes
	for i := 0; i < count; i++ {
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return Request{}, ErrMalformed
		}
		n := int(binary.LittleEndian.Uint32(lenBuf[:]))
		remaining -= 4 + n
		if n < 0 || remaining < 0 {
			// Checked before allocating, so a frame claiming four gigabytes
			// costs us nothing.
			return Request{}, ErrFrameTooBig
		}
		value := make([]byte, n)
		if _, err := io.ReadFull(r, value); err != nil {
			return Request{}, ErrMalformed
		}
		values = append(values, string(value))
	}

	// Positional, and short lists are fine: an older driver that stops after
	// "path" leaves the destination fields empty, which the policy evaluator
	// already handles.
	get := func(i int) string {
		if i < len(values) {
			return values[i]
		}
		return ""
	}
	req.SID, req.Channel, req.Operation = get(0), get(1), get(2)
	req.User, req.Process, req.Path = get(3), get(4), get(5)
	req.DestKind, req.DestVolume, req.DestSerial = get(6), get(7), get(8)

	return req, nil
}

func EncodeResponse(w io.Writer, resp Response) error {
	buf := make([]byte, 0, responseBytes)
	buf = binary.LittleEndian.AppendUint32(buf, Magic)
	buf = binary.LittleEndian.AppendUint16(buf, Version)
	buf = append(buf, resp.Decision, resp.Reason)
	buf = binary.LittleEndian.AppendUint64(buf, resp.ID)

	_, err := w.Write(buf)
	return err
}

// DecodeResponse reads one response. For tests and for the dssonectl simulator.
func DecodeResponse(r io.Reader) (Response, error) {
	var buf [responseBytes]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return Response{}, err
	}
	if got := binary.LittleEndian.Uint32(buf[0:4]); got != Magic {
		return Response{}, fmt.Errorf("%w: got %#08x", ErrBadMagic, got)
	}
	if got := binary.LittleEndian.Uint16(buf[4:6]); got != Version {
		return Response{}, fmt.Errorf("%w: got %d", ErrBadVersion, got)
	}
	return Response{
		Decision: buf[6],
		Reason:   buf[7],
		ID:       binary.LittleEndian.Uint64(buf[8:16]),
	}, nil
}
