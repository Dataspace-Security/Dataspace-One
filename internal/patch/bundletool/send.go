package bundletool

// Hand a bundle to the one-way transfer boundary (the retired pmctl send),
// then deliver a signed receipt and append it to the sender log.

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/transfer"
)

// DefaultSendTimeout bounds one gateway command invocation (the command
// adapter), re-exported from transfer so CLIs need not import transfer.
const DefaultSendTimeout = transfer.DefaultCommandTimeout

// SendOpts configures a single Send.
type SendOpts struct {
	Via     string        // dropdir | command
	To      string        // dropdir target
	Command string        // command adapter; {file} is replaced; quote paths with spaces
	Timeout time.Duration // command adapter: per invocation (default 2h)
	Key     string        // receipt signing key (file or exec:)
	Pub     string        // public key (required with -key exec:...)
	Log     string        // sender-side receipt log
}

// PostDeliveryError: the bundle itself crossed the boundary; only the
// receipt or the sender log failed afterwards. The packages are delivered
// and must be recorded as done (resending would only create a duplicate).
type PostDeliveryError struct{ Err error }

func (e *PostDeliveryError) Error() string { return "bundle delivered, but " + e.Err.Error() }
func (e *PostDeliveryError) Unwrap() error { return e.Err }

func adapterFor(o SendOpts) (transfer.Adapter, error) {
	switch o.Via {
	case "", "dropdir":
		if o.To == "" {
			return nil, fmt.Errorf("-to is required for the dropdir adapter")
		}
		return transfer.DropDir{Dir: o.To}, nil
	case "command":
		argv, err := SplitArgs(o.Command)
		if err != nil {
			return nil, fmt.Errorf("send command: %w", err)
		}
		if len(argv) == 0 {
			return nil, fmt.Errorf("-command is required for the command adapter")
		}
		return transfer.Command{Argv: argv, Timeout: o.Timeout}, nil
	}
	return nil, fmt.Errorf("unknown adapter %q", o.Via)
}

// Send hands a bundle (or trust/status document) to the transfer adapter,
// then delivers a signed receipt and appends it to the sender log.
func Send(o SendOpts, path string) (transfer.Receipt, error) {
	a, err := adapterFor(o)
	if err != nil {
		return transfer.Receipt{}, err
	}
	rc, err := a.Send(path)
	if err != nil {
		return rc, err
	}
	if o.Key != "" {
		k, err := OpenSigner(o.Key, o.Pub)
		if err != nil {
			return rc, &PostDeliveryError{fmt.Errorf("receipt not signed: %w", err)}
		}
		if err := rc.SignWith(k.KeyID(), k.Sign); err != nil {
			return rc, &PostDeliveryError{fmt.Errorf("receipt not signed: %w", err)}
		}
	}
	if err := a.SendReceipt(rc); err != nil {
		return rc, &PostDeliveryError{fmt.Errorf("receipt failed: %w", err)}
	}
	if o.Log != "" {
		if err := appendLine(o.Log, rc); err != nil {
			return rc, &PostDeliveryError{fmt.Errorf("sender log %s: %w", o.Log, err)}
		}
	}
	return rc, nil
}

// appendLine appends v as one JSON line to path.
func appendLine(path string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
