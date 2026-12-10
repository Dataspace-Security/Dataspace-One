package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Download half of the two-phase flow. It fetches a payload into
// payload.bin.part with HTTP Range resume, shaped by the ticket's bandwidth
// limit, and only after a final SHA-256 + size check against the VERIFIED TICKET
// renames it to payload.bin.
//
// Trust model: the transport is not trusted. A presigned URL points at an
// object store host the agent cannot know in advance and is fetched with a
// plain TLS client (no device certificate, no redirects); a stream grant goes
// through the mTLS control-plane client. Either way the integrity control is the
// SHA-256 and size in the signed ticket, and the hash/size fields in the
// server's grant are ignored. A mismatch deletes the file.
//
// There is no maintenance-window restriction here: the window gates INSTALL
// only. The bandwidth limit always applies.

// DownloadSource is the control-plane side of a download.
type DownloadSource interface {
	PatchDownloadGrant(ctx context.Context, deploymentID, packageID string) (protocol.PatchDownloadGrant, error)
	// PatchContent opens the stream endpoint from rangeStart; the caller closes
	// the response body.
	PatchContent(ctx context.Context, deploymentID, packageID string, rangeStart int64) (*http.Response, error)
}

// ErrDownloadMismatch: the downloaded bytes do not match the signed hash/size.
var ErrDownloadMismatch = errors.New("patch download: content does not match the signed ticket (possible tampering)")

// errRedirectRefused is returned for any 3xx on a presigned fetch.
var errRedirectRefused = errors.New("patch download: redirect refused")

// errBadRange: the server could not serve the requested byte range, so the
// partial file is discarded and the download restarts from zero.
var errBadRange = errors.New("patch download: range not honoured")

// Retry shaping (vars for tests).
var (
	downloadGrantAttempts = 3
	downloadRetryBase     = 2 * time.Second
)

// Downloader fetches one staged assignment's payload.
type Downloader struct {
	Source DownloadSource
	// Plain is the client for presigned URLs. Nil builds a default: system
	// trust roots, no device certificate, redirects refused.
	Plain *http.Client
	// AllowHTTP permits a plain-http presigned URL. Set it only when the
	// agent's own control-plane URL is http (the insecure-transport lab flag).
	AllowHTTP bool
	Log       *slog.Logger
	// Sleep waits between grant attempts (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
	// Relay fetches from the site's relays (feature 35); nil skips them.
	Relay *RelayClient
	// OnFetched is told of each verified payload, so a device that is
	// itself a relay can serve it to its site.
	OnFetched func(path, sha string)
	// Sources remembers the nearest source per site (sources.go); nil keeps
	// the grant's order. Probe replaces the timed read (tests).
	Sources *SourceMemory
	Probe   ProbeFunc
	// Region is the device's distribution region (signed ops document);
	// nil or a nil answer adds nothing.
	Region func() *protocol.DistributionSettings
}

func (d *Downloader) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}

func (d *Downloader) plain() *http.Client {
	if d.Plain != nil {
		return d.Plain
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 client.ProxyFunc,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (d *Downloader) sleep(ctx context.Context, dur time.Duration) error {
	if d.Sleep != nil {
		return d.Sleep(ctx, dur)
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryJitter spreads retries by up to +50%.
func retryJitter(base time.Duration) time.Duration {
	return base + rand.N(base/2+1) // #nosec G404 -- retry jitter, not a secret
}

// Fetch downloads the payload of st into payload.bin. tk is the VERIFIED ticket;
// progress (may be nil) receives the bytes on disk. A grant is requested afresh
// per attempt and the same grant is never tried more than downloadGrantAttempts
// times in one call, with jittered backoff in between. On success payload.bin
// exists and matches the ticket.
func (d *Downloader) Fetch(ctx context.Context, st *Staged, tk protocol.PatchTicket, progress func(done int64)) error {
	if !protocol.OperationHasPayload(tk.Operation) {
		return errors.New("patch download: this ticket has no payload")
	}
	var lastErr error
	restart := false
	for attempt := 0; attempt < downloadGrantAttempts; attempt++ {
		if attempt > 0 {
			if err := d.sleep(ctx, retryJitter(downloadRetryBase<<(attempt-1))); err != nil {
				return err
			}
		}
		if restart {
			_ = os.Remove(st.PartPath())
			restart = false
		}
		grant, err := d.Source.PatchDownloadGrant(ctx, tk.DeploymentID, tk.PackageID)
		if err != nil {
			// A refused or unknown grant will not get better by asking again
			// within seconds; let the caller back off.
			return err
		}
		_, err = d.transfer(ctx, st, tk, grant, progress)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A mismatch has already deleted the file. A range the server could
		// not honour means the partial is unusable: start over.
		if errors.Is(err, errBadRange) {
			restart = true
		}
		d.log().Warn("patch download attempt failed", "deployment", tk.DeploymentID, "package", tk.PackageID,
			"attempt", attempt+1, "err", err)
	}
	return lastErr
}

// transfer runs one attempt against one grant. progressed reports whether any
// new bytes arrived.
func (d *Downloader) transfer(ctx context.Context, st *Staged, tk protocol.PatchTicket, grant protocol.PatchDownloadGrant, progress func(int64)) (progressed bool, err error) {
	part := st.PartPath()
	var have int64
	if fi, serr := os.Stat(part); serr == nil && fi.Mode().IsRegular() && fi.Size() < tk.Size {
		have = fi.Size()
	} else if serr == nil {
		_ = os.Remove(part) // complete-looking or oversized partial: not trustworthy
	}

	dctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	resp, src, err := d.openGrant(dctx, tk, grant, have)
	if err != nil {
		return false, err
	}
	fromSite := src == sourceSite
	defer resp.Body.Close()

	flags := os.O_CREATE | os.O_WRONLY
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if !rangeStartsAt(resp.Header.Get("Content-Range"), have) {
			return false, fmt.Errorf("%w: server answered a different range than asked (%q)", errBadRange, resp.Header.Get("Content-Range"))
		}
		flags |= os.O_APPEND
	case http.StatusOK:
		flags |= os.O_TRUNC // the whole object again
		have = 0
	case http.StatusRequestedRangeNotSatisfiable:
		return false, fmt.Errorf("%w: not satisfiable at %d", errBadRange, have)
	default:
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return false, errRedirectRefused
		}
		return false, fmt.Errorf("patch download: server answered %s", resp.Status)
	}

	out, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return false, err
	}

	// Stall guard: abort when no data arrives for downloadIdleTimeout (the
	// partial file is kept and resumed).
	idle := time.AfterFunc(downloadIdleTimeout, func() { cancel(errStalled) })
	defer idle.Stop()
	body := &idleReader{r: resp.Body, t: idle, d: downloadIdleTimeout}

	remaining := tk.Size - have
	cw := &progressWriter{w: out, done: have, report: progress}
	_, copyErr := io.Copy(cw, throttle(dctx, io.LimitReader(body, remaining+1), tk.Policy.BandwidthKbps))
	closeErr := out.Close()
	progressed = cw.done > have
	if copyErr != nil {
		if errors.Is(context.Cause(dctx), errStalled) {
			return progressed, fmt.Errorf("patch download stalled: no data for %s (will resume)", downloadIdleTimeout)
		}
		return progressed, copyErr
	}
	if closeErr != nil {
		return progressed, closeErr
	}

	// Final check against the SIGNED ticket, whatever the transport said.
	n, h, herr := manifest.HashFile(part)
	if herr != nil {
		return progressed, herr
	}
	switch {
	case n < tk.Size:
		return progressed, io.ErrUnexpectedEOF // short: keep the partial and resume
	case n != tk.Size || !strings.EqualFold(h, tk.SHA256):
		_ = os.Remove(part)
		if src == sourceRelay {
			// A relay that returns the wrong bytes is dropped for this
			// attempt; the next source is tried.
			d.log().Warn("a patch relay served bytes that do not match the signed ticket; not using it", "deployment", tk.DeploymentID)
			grant.Relays = nil
			return d.transfer(ctx, st, tk, grant, progress)
		}
		if grant.MirrorURL != "" {
			// A mirror that returns the wrong bytes must not pin the site.
			// The same attempt continues from the central grant.
			grant.MirrorURL = ""
			return d.transfer(ctx, st, tk, grant, progress)
		}
		return progressed, ErrDownloadMismatch
	}
	if err := os.Rename(part, st.PayloadPath()); err != nil {
		return progressed, err
	}
	syncDir(st.Dir)
	// Only a whole object from the mirror counts as a site fetch; a resume
	// that mixed sources is attributed to wherever the last bytes came from.
	st.FetchedFromSite = fromSite
	if d.OnFetched != nil {
		d.OnFetched(st.PayloadPath(), strings.ToLower(tk.SHA256))
	}
	return progressed, nil
}

// Where a payload came from.
const (
	sourceRelay   = "relay"
	sourceSite    = "site"
	sourceCentral = "central"
)

// openGrant fetches the package. The site's relays are tried first, then a
// site mirror when the grant names one; a transport error or a non-success
// status falls back to the next, and finally to the central grant. The bytes
// are still checked against the ticket. src says where they came from.
func (d *Downloader) openGrant(ctx context.Context, tk protocol.PatchTicket, grant protocol.PatchDownloadGrant, from int64) (resp *http.Response, src string, err error) {
	grant = d.withRegion(grant, tk.SHA256)
	cands := d.grantSources(tk, grant)
	// The nearest source first (sources.go); measured only before a fresh
	// download, never in the middle of a resume.
	cands = d.orderSources(ctx, grant.Site, grant.Preferred, cands, from == 0)
	for i, c := range cands {
		resp, src, err = c.open(ctx, from)
		if err == nil && (src == sourceCentral || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent) {
			return resp, src, nil
		}
		if resp != nil && err == nil {
			resp.Body.Close()
		}
		if i == len(cands)-1 {
			return resp, src, err
		}
		d.log().Debug("patch source not used", "source", c.key, "err", err)
	}
	return nil, sourceCentral, fmt.Errorf("patch download: no source in the grant")
}

// grantSources lists the grant's sources in their usual order: the site's
// relays and peers, then a site mirror, then the central address (the
// vendor's URL for a vendor-addressed package). A failed source falls
// through to the next.
func (d *Downloader) grantSources(tk protocol.PatchTicket, grant protocol.PatchDownloadGrant) []sourceCand {
	var cands []sourceCand
	if d.Relay != nil {
		for _, ep := range grant.Relays {
			ep := ep
			cands = append(cands, sourceCand{key: protocol.SourceRelay + ":" + ep.DeviceID,
				open: func(ctx context.Context, from int64) (*http.Response, string, error) {
					resp, err := d.Relay.Get(ctx, ep, strings.ToLower(tk.SHA256), from)
					return resp, sourceRelay, err
				}})
		}
	}
	if grant.MirrorURL != "" {
		cands = append(cands, sourceCand{key: protocol.SourceMirror,
			open: func(ctx context.Context, from int64) (*http.Response, string, error) {
				resp, err := d.fetchPresigned(ctx, grant.MirrorURL, from)
				return resp, sourceSite, err
			}})
	}
	central := protocol.SourceCentral
	if grant.Mode == protocol.PatchGrantAgent {
		central = protocol.SourceVendor
	}
	cands = append(cands, sourceCand{key: central,
		open: func(ctx context.Context, from int64) (*http.Response, string, error) {
			switch grant.Mode {
			case protocol.PatchGrantPresigned, protocol.PatchGrantAgent:
				// agent: the approved vendor address. presigned: the one fleet
				// copy. Neither carries the device certificate. The ticket's
				// hash decides.
				resp, err := d.fetchPresigned(ctx, grant.URL, from)
				return resp, sourceCentral, err
			case protocol.PatchGrantStream:
				resp, err := d.Source.PatchContent(ctx, tk.DeploymentID, tk.PackageID, from)
				return resp, sourceCentral, err
			}
			return nil, sourceCentral, fmt.Errorf("patch download: unknown grant mode %q", grant.Mode)
		}})
	return cands
}

// fetchPresigned GETs a presigned URL with the plain client. It requires https
// (unless AllowHTTP), carries no device credentials and refuses redirects.
func (d *Downloader) fetchPresigned(ctx context.Context, raw string, from int64) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("patch download: unusable presigned URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && d.AllowHTTP) {
		return nil, fmt.Errorf("patch download: refusing %s presigned URL (https required)", u.Scheme)
	}
	if isBlockedPresignedHost(u.Hostname()) {
		return nil, fmt.Errorf("patch download: refusing link-local or unspecified host %q", u.Hostname())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if from > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-")
	}
	c := *d.plain()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, errRedirectRefused
	}
	return resp, nil
}

// isBlockedPresignedHost blocks link-local / cloud-metadata (169.254.0.0/16,
// fe80::/10) and unspecified addresses while still permitting enterprise LAN
// distribution points and localhost test servers.
func isBlockedPresignedHost(host string) bool {
	if strings.EqualFold(host, "metadata.google.internal") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// rangeStartsAt reports whether a Content-Range header ("bytes 10-99/100")
// begins at want. An absent header is accepted: some stores omit it on 206.
func rangeStartsAt(h string, want int64) bool {
	if h == "" {
		return true
	}
	rest, ok := strings.CutPrefix(h, "bytes ")
	if !ok {
		return false
	}
	startStr, _, ok := strings.Cut(rest, "-")
	if !ok {
		return false
	}
	start, err := strconv.ParseInt(strings.TrimSpace(startStr), 10, 64)
	return err == nil && start == want
}

// progressWriter counts bytes written and reports them.
type progressWriter struct {
	w      io.Writer
	done   int64
	report func(int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.done += int64(n)
	if p.report != nil {
		p.report(p.done)
	}
	return n, err
}

// withRegion fills the grant from the device's distribution region where
// the grant names none of its own: the region's relays when there is no
// site relay, and the region's object store (<base>/<sha256>) when there is
// no site mirror. Only for a fleet copy -- a vendor-addressed grant (agent
// mode) is fetched from the vendor, and the region's store holds the
// server's objects, not the vendor's. The ticket's hash decides either way.
func (d *Downloader) withRegion(grant protocol.PatchDownloadGrant, sha string) protocol.PatchDownloadGrant {
	if d.Region == nil {
		return grant
	}
	reg := d.Region()
	if reg == nil {
		return grant
	}
	if len(grant.Relays) == 0 {
		for _, r := range reg.Relays {
			ip := net.ParseIP(r.Address)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || r.Port <= 0 || r.Port > 65535 {
				continue
			}
			grant.Relays = append(grant.Relays, protocol.RelayEndpoint{
				URL: "https://" + net.JoinHostPort(ip.String(), strconv.Itoa(r.Port)), DeviceID: r.DeviceID})
		}
	}
	if grant.MirrorURL == "" && grant.Mode != protocol.PatchGrantAgent && reg.ObjectStoreURL != "" {
		if u, err := url.Parse(strings.TrimRight(reg.ObjectStoreURL, "/") + "/" + strings.ToLower(sha)); err == nil &&
			u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" {
			grant.MirrorURL = u.String()
		}
	}
	return grant
}
