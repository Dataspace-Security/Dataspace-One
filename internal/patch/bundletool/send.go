package bundletool

// Hand a bundle to the one-way transfer boundary (the retired pmctl send),
// then deliver a signed receipt and append it to the sender log.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/transfer"
)

// DefaultSendTimeout bounds one gateway command invocation (the command
// adapter), re-exported from transfer so CLIs need not import transfer.
const DefaultSendTimeout = transfer.DefaultCommandTimeout

// SendOpts configures a single Send.
type SendOpts struct {
	Via     string        // dropdir | command | api
	To      string        // dropdir target, or the console base URL for api
	Command string        // command adapter; {file} is replaced; quote paths with spaces
	Timeout time.Duration // command adapter: per invocation (default 2h)
	Key     string        // receipt signing key (file or exec:)
	Pub     string        // public key (required with -key exec:...)
	Log     string        // sender-side receipt log
	// TokenFile holds the API token (an admin API key with the patch:intake
	// scope) for the api adapter.
	TokenFile string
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
	case "api":
		return newAPIAdapter(o)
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

// apiAdapter uploads a bundle to the console's intake API
// (POST /api/v1/patch/bundles) over HTTPS with a bearer token: the live path
// for an on-prem acquisition host, next to dropdir and command. It sends only
// .pmb bundles. The server keeps its own record of every upload (bundle row
// and audit event), so the receipt is not sent anywhere: it goes to the
// sender log only.
type apiAdapter struct {
	endpoint string
	token    string
	client   *http.Client
}

func newAPIAdapter(o SendOpts) (transfer.Adapter, error) {
	if o.To == "" {
		return nil, fmt.Errorf("-to is required for the api adapter (the console URL, e.g. https://console.example.com)")
	}
	u, err := url.Parse(o.To)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("-to %q is not a URL", o.To)
	}
	// The token is a bearer credential: never over plain HTTP, except to this
	// machine.
	if u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("-to must be an https:// URL (http:// only for localhost)")
	}
	if o.TokenFile == "" {
		return nil, fmt.Errorf("-token-file is required for the api adapter")
	}
	b, err := os.ReadFile(o.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("read token: %w", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" || strings.ContainsAny(tok, "\r\n") {
		return nil, fmt.Errorf("%s: no token", o.TokenFile)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultSendTimeout
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/patch/bundles"
	u.RawQuery, u.Fragment = "", ""
	return apiAdapter{endpoint: u.String(), token: tok, client: &http.Client{Timeout: timeout}}, nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// apiBundle is the part of the server's Bundle answer the sender reports.
type apiBundle struct {
	BundleID string `json:"bundle_id"`
	State    string `json:"state"`
	Error    string `json:"error"`
}

func (a apiAdapter) Send(bundlePath string) (transfer.Receipt, error) {
	name := filepath.Base(bundlePath)
	if filepath.Ext(name) != ".pmb" {
		return transfer.Receipt{}, errors.New("the api adapter sends .pmb bundles only")
	}
	size, sha, err := manifest.HashFile(bundlePath)
	if err != nil {
		return transfer.Receipt{}, err
	}
	f, err := os.Open(bundlePath)
	if err != nil {
		return transfer.Receipt{}, err
	}
	defer f.Close()
	req, err := http.NewRequest(http.MethodPost, a.endpoint+"?filename="+url.QueryEscape(name), f)
	if err != nil {
		return transfer.Receipt{}, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.client.Do(req)
	if err != nil {
		return transfer.Receipt{}, fmt.Errorf("upload: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res apiBundle
	_ = json.Unmarshal(body, &res)
	switch resp.StatusCode {
	case http.StatusCreated:
	case http.StatusUnprocessableEntity:
		return transfer.Receipt{}, fmt.Errorf("server rejected bundle %s: %s", res.BundleID, res.Error)
	default:
		msg := strings.TrimSpace(string(body))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return transfer.Receipt{}, fmt.Errorf("upload: %s: %s", resp.Status, msg)
	}
	return transfer.Receipt{Adapter: "api", File: name, Destination: a.endpoint, Size: size, SHA256: sha,
		SentAt: time.Now().UTC().Format(time.RFC3339), Result: "validated"}, nil
}

// SendReceipt has nowhere to deliver to: the server records each upload
// itself. The receipt still reaches the sender log.
func (a apiAdapter) SendReceipt(transfer.Receipt) error { return nil }
