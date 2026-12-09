// Package client is the agent's side of the control-plane protocol.
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	enrollPath        = "/api/agent/v1/enroll"
	renewPath         = "/api/agent/v1/certificate/renew"
	reidentifyPath    = "/api/agent/v1/identity/reidentify"
	neighborsPath     = "/api/agent/v1/neighbors"
	recoverPath       = "/api/agent/v1/certificate/recover"
	heartbeatPath     = "/api/agent/v1/heartbeat"
	policyPath        = "/api/agent/v1/policy"
	eventsPath        = "/api/agent/v1/events"
	findingsPath      = "/api/agent/v1/findings"
	softwarePath      = "/api/agent/v1/software"
	vulnCataloguePath = "/api/agent/v1/vuln-catalogue"
	vulnFindingsPath  = "/api/agent/v1/vuln-findings"
	commandsPath      = "/api/agent/v1/commands"
	approvalsPath     = "/api/agent/v1/approvals"

	// policyTimeout must exceed the server's long-poll hold, or every poll
	// looks like a failure to the agent and like a client disconnect to the
	// server.
	policyTimeout = 6 * time.Minute
	shortTimeout  = 30 * time.Second
	// commandsTimeout must exceed the server's commandPollTimeout (30s) for
	// the same reason policyTimeout must exceed policy's hold.
	commandsTimeout = time.Minute
)

var (
	// ErrUnauthorized means the certificate was rejected: revoked, superseded,
	// or the device was removed. Re-enrollment is the only recovery, and it
	// needs an operator, so the agent reports and stops retrying rather than
	// hammering the control plane forever.
	ErrUnauthorized = errors.New("client: control plane rejected our certificate")
	ErrNoNewPolicy  = errors.New("client: no new policy")
	// ErrApprovalNotFound means the control plane does not recognise this
	// approval request id for this device. In practice this should not
	// happen -- the id came from RequestApproval's own response -- so a
	// caller sees it as a reason to stop polling that id, not to retry.
	ErrApprovalNotFound = errors.New("client: approval request not found")
)

// maxRetryAfter bounds what a server (or anything between us and it) can make
// the agent wait. A hint is advice about pacing, not a licence to park the
// spool for a day.
const maxRetryAfter = 15 * time.Minute

// RateLimitedError is a 429 from the control plane. Nothing was stored; the
// batch is still in the spool and should be retried after RetryAfter. It is
// not ErrUnauthorized and is not a reason to stop.
type RateLimitedError struct {
	// RetryAfter is the server's hint, zero when it sent none or sent garbage.
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("client: rate limited by control plane, retry after %s", e.RetryAfter)
	}
	return "client: rate limited by control plane"
}

// parseRetryAfter reads a Retry-After header: delta-seconds or an HTTP-date.
// It clamps to [0, maxRetryAfter] and returns 0 for an absent or malformed
// value, so a hostile or broken header can only ever make the agent wait a
// bounded time.
func parseRetryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.ParseInt(h, 10, 64); err == nil {
		if secs > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(h); err == nil {
		d = t.Sub(now)
	} else {
		return 0
	}
	if d < 0 {
		return 0
	}
	if d > maxRetryAfter {
		return maxRetryAfter
	}
	return d
}

// Client talks to the control plane over mTLS.
type Client struct {
	base *url.URL
	http *http.Client
	// stream shares http's transport (same mTLS identity and connection pool)
	// but has no overall timeout and never follows a redirect: it carries
	// patch payload downloads, which legitimately run for many minutes.
	stream *http.Client
	// insecure mirrors the agent's insecure-transport flag; the patch
	// downloader reads it through InsecureTransport.
	insecure bool
}

// New builds a client authenticated by the device's certificate.
func New(serverURL string, id config.Identity, insecure bool) (*Client, error) {
	base, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("client: parse server url: %w", err)
	}

	cert, err := tls.X509KeyPair(id.CertificatePEM, id.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("client: load device certificate: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Deliberately not InsecureSkipVerify by default: the agent's uplink
		// carries file paths and detector results, and an endpoint that accepts
		// any server certificate can be pointed at anything on a hostile
		// network.
		InsecureSkipVerify: insecure,
	}

	transport := &http.Transport{
		Proxy:               ProxyFunc,
		TLSClientConfig:     tlsCfg,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		base: base,
		http: &http.Client{
			Timeout:   policyTimeout + time.Minute,
			Transport: transport,
		},
		stream: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		insecure: insecure,
	}, nil
}

// InsecureTransport reports whether this client was built with certificate
// verification off (lab/test only). The patch downloader uses it to decide
// whether a plain-http control plane is acceptable.
func (c *Client) InsecureTransport() bool { return c.insecure }

// BaseIsHTTP reports whether the control-plane URL itself is plain http.
func (c *Client) BaseIsHTTP() bool { return c.base.Scheme == "http" }

// --- Enrollment -----------------------------------------------------------

// MachineInfo is what the installer knows about the endpoint.
type MachineInfo struct {
	MachineID    string
	Hostname     string
	OS           string
	OSVersion    string
	AgentVersion string
	// Instance: a VDI desktop or cloud instance (PRD 32); nil otherwise.
	Instance *protocol.Instance
}

// Enroll exchanges an enrollment token for a device identity.
//
// The private key is generated here and never leaves the machine; only a
// certificate request does. That is the whole point of enrolling with a CSR
// rather than being handed a key: the control plane cannot impersonate an
// endpoint even if it wanted to.
func Enroll(ctx context.Context, serverURL, token string, info MachineInfo, insecure bool) (config.Identity, error) {
	key, csrDER, err := generateKeyAndCSR(info.Hostname)
	if err != nil {
		return config.Identity{}, err
	}

	body, err := json.Marshal(protocol.EnrollRequest{
		EnrollmentToken: token,
		MachineID:       info.MachineID,
		Hostname:        info.Hostname,
		OS:              info.OS,
		OSVersion:       info.OSVersion,
		AgentVersion:    info.AgentVersion,
		Instance:        info.Instance,
		CSR:             csrDER,
	})
	if err != nil {
		return config.Identity{}, err
	}

	httpClient := &http.Client{
		Timeout: shortTimeout,
		Transport: &http.Transport{
			Proxy:           ProxyFunc,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+enrollPath, bytes.NewReader(body))
	if err != nil {
		return config.Identity{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return config.Identity{}, fmt.Errorf("client: enroll: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		// Many machines behind one address can trip the per-address enrolment
		// throttle on a busy rollout day. Typed so EnrollWithRetry can wait it out.
		return config.Identity{}, &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	if resp.StatusCode != http.StatusCreated {
		return config.Identity{}, fmt.Errorf("client: enroll rejected: %s", statusDetail(resp))
	}

	var out protocol.EnrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return config.Identity{}, fmt.Errorf("client: decode enrollment response: %w", err)
	}

	return identityFrom(out, key, info.MachineID)
}

// RenewCertificate obtains a fresh certificate over the existing one.
//
// A new key pair each time, not a re-certification of the old one: renewal that
// reuses the key means a key compromised once stays valid for the life of the
// device, and the short certificate lifetime buys nothing.
func (c *Client) RenewCertificate(ctx context.Context, current config.Identity) (config.Identity, error) {
	key, csrDER, err := generateKeyAndCSR(current.DeviceID)
	if err != nil {
		return config.Identity{}, err
	}

	var out protocol.EnrollResponse
	if err := c.postJSON(ctx, renewPath, map[string]any{"csr": csrDER}, &out, shortTimeout); err != nil {
		return config.Identity{}, err
	}
	return adoptRenewal(current, out, key)
}

// Reidentify asks for a device of this machine's own (PRD 32), presenting the
// identity it holds -- one copied from the machine it was enrolled on. The
// answer is a new identity: a new device id and certificate in the same
// tenant, checked like a renewal before anything is kept. The pinned keys
// carry over; the tenant is the same, and re-pinning on this path would let
// it change policy trust.
func (c *Client) Reidentify(ctx context.Context, current config.Identity, info MachineInfo) (config.Identity, error) {
	key, csrDER, err := generateKeyAndCSR(info.Hostname)
	if err != nil {
		return config.Identity{}, err
	}
	var out protocol.EnrollResponse
	req := protocol.EnrollRequest{
		MachineID: info.MachineID, Hostname: info.Hostname, OS: info.OS,
		OSVersion: info.OSVersion, AgentVersion: info.AgentVersion, CSR: csrDER,
	}
	if err := c.postJSON(ctx, reidentifyPath, req, &out, shortTimeout); err != nil {
		return config.Identity{}, err
	}
	if out.DeviceID == "" || out.DeviceID == current.DeviceID {
		return config.Identity{}, fmt.Errorf("%w: the server did not issue a new device", ErrRenewalRejected)
	}
	next, err := adoptRenewal(current, out, key)
	if err != nil {
		return config.Identity{}, err
	}
	next.MachineID = info.MachineID
	next.EnrolledAt = time.Now().UTC()
	return next, nil
}

// adoptRenewal turns the server's answer to a renewal or a recovery into the
// identity to keep, checking it first. The two share it because both replace the
// only credential the agent has, so both must satisfy the same rule: nothing is
// written to disk until it has been shown to work.
func adoptRenewal(current config.Identity, out protocol.EnrollResponse, key *ecdsa.PrivateKey) (config.Identity, error) {
	renewed, err := identityFrom(out, key, current.MachineID)
	if err != nil {
		return config.Identity{}, err
	}

	// Check the answer before the caller can act on it. Renewal replaces the
	// only credential the agent has and there is no second way in -- renewal is
	// itself an mTLS call -- so a certificate that does not work is an endpoint
	// somebody has to visit. See renewal.go.
	ca, err := verifyRenewal(current, renewed, key)
	if err != nil {
		return config.Identity{}, err
	}
	renewed.CAPEM = ca

	// Renewal does not re-deliver the pinned signing key; keep the one the
	// enrollment established. Accepting a new one here would turn every
	// renewal into an opportunity to re-pin policy trust.
	renewed.BundleSigningKey = current.BundleSigningKey
	// The patch signing keys are pinned the same way, for the same reason.
	renewed.PatchSigningKeys = current.PatchSigningKeys
	renewed.PatchKeySeq = current.PatchKeySeq
	renewed.EnrolledAt = current.EnrolledAt
	return renewed, nil
}

// ErrRecoveryRefused means the control plane will not recover this device's
// certificate: it was revoked, retired or replaced. Time alone never causes it.
// Trying again changes nothing; a person has to enrol the machine again.
var ErrRecoveryRefused = errors.New("client: certificate recovery refused")

// RecoverCertificate gets a new certificate for a device whose own has expired.
//
// Renewal cannot: it is an mTLS call and an expired certificate fails the
// handshake, so a laptop that was dark for longer than the certificate's life
// used to need a person to enrol it again. Here the device connects without a
// client certificate, as enrolment does, presents the expired one as data, and
// proves it still holds its private key by signing the request with it. The new
// certificate is for a new key, as in renewal, and is checked the same way
// before the caller may keep it.
func RecoverCertificate(ctx context.Context, serverURL string, current config.Identity, insecure bool) (config.Identity, error) {
	oldKey, err := parseECKey(current.KeyPEM)
	if err != nil {
		return config.Identity{}, fmt.Errorf("client: recover: %w", err)
	}
	certBlock, _ := pem.Decode(current.CertificatePEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return config.Identity{}, errors.New("client: recover: the stored certificate is unreadable")
	}

	newKey, csrDER, err := generateKeyAndCSR(current.DeviceID)
	if err != nil {
		return config.Identity{}, err
	}
	proof, err := ecdsa.SignASN1(rand.Reader, oldKey, protocol.RecoveryDigest(certBlock.Bytes, csrDER))
	if err != nil {
		return config.Identity{}, fmt.Errorf("client: recover: sign: %w", err)
	}
	body, err := json.Marshal(protocol.RecoverRequest{Certificate: certBlock.Bytes, CSR: csrDER, Proof: proof})
	if err != nil {
		return config.Identity{}, err
	}

	// A transport of its own, closed on the way out: it is built per attempt, and
	// a keep-alive connection left idle in each would pile up for as long as the
	// device keeps retrying.
	transport := &http.Transport{
		Proxy:           ProxyFunc,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Timeout: shortTimeout, Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(serverURL, "/")+recoverPath, bytes.NewReader(body))
	if err != nil {
		return config.Identity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return config.Identity{}, fmt.Errorf("client: recover: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden:
		return config.Identity{}, ErrRecoveryRefused
	case resp.StatusCode != http.StatusOK:
		// 429, 5xx: the server was reached and did not answer for this device,
		// which is not a verdict on it. The caller tries again later.
		return config.Identity{}, fmt.Errorf("client: recover: %s", statusDetail(resp))
	}
	var out protocol.EnrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return config.Identity{}, fmt.Errorf("client: decode recovery response: %w", err)
	}
	return adoptRenewal(current, out, newKey)
}

func parseECKey(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("the stored private key is unreadable")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the stored private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the stored private key is not an ECDSA key")
	}
	return key, nil
}

func identityFrom(resp protocol.EnrollResponse, key *ecdsa.PrivateKey, machineID string) (config.Identity, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return config.Identity{}, fmt.Errorf("client: marshal private key: %w", err)
	}

	return config.Identity{
		DeviceID:         resp.DeviceID,
		CertificatePEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.Certificate}),
		KeyPEM:           pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		CAPEM:            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.CAChain}),
		BundleSigningKey: resp.SigningPublicKey,
		PatchSigningKeys: resp.PatchSigningKeys,
		PatchKeySeq:      resp.PatchKeySeq,
		EnrolledAt:       time.Now().UTC(),
		MachineID:        machineID,
	}, nil
}

func generateKeyAndCSR(commonName string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("client: generate key: %w", err)
	}
	// The server discards this subject and assigns its own, so it is only a
	// label for anyone inspecting the request.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("client: create certificate request: %w", err)
	}
	return key, csrDER, nil
}

// --- Steady state ---------------------------------------------------------

// Heartbeat reports liveness and returns the server's instructions.
type HeartbeatResponse struct {
	ServerTime       time.Time `json:"server_time"`
	RenewCertificate bool      `json:"renew_certificate"`
	CertNotAfter     time.Time `json:"cert_not_after"`
	// EnforcementDisabled is the kill switch. The agent stops applying
	// verdicts and keeps reporting, so the incident that caused the switch to
	// be thrown is still visible while it is being dealt with.
	EnforcementDisabled bool   `json:"enforcement_disabled"`
	EnforcementReason   string `json:"enforcement_reason,omitempty"`
	// EnforcementUnknown: the server could not read the switch this time, so
	// the two fields above say nothing and the agent keeps its stance.
	EnforcementUnknown bool `json:"enforcement_unknown,omitempty"`
	// AgentUpdate is an agent version this device's ring has been offered;
	// see internal/agent/selfupdate.
	AgentUpdate *protocol.AgentUpdate `json:"agent_update,omitempty"`
	// Settings is a newer signed settings document, when the server has one.
	// Verified by internal/agent/tamper before anything in it is used.
	Settings *protocol.SignedAgentSettings `json:"settings,omitempty"`
	// HeartbeatSeconds is the interval the control plane wants this agent to
	// beat at; zero from a server that predates it.
	HeartbeatSeconds int `json:"heartbeat_seconds,omitempty"`
	// NetworkObserver: an administrator designated this device to report
	// its neighbours for network discovery (PRD 33).
	NetworkObserver bool `json:"network_observer,omitempty"`
	// UpdateRequired is set while this agent's version is below the
	// minimum the control plane supports.
	UpdateRequired *protocol.UpdateRequired `json:"update_required,omitempty"`
}

func (c *Client) Heartbeat(ctx context.Context, hb protocol.Heartbeat) (HeartbeatResponse, error) {
	var out HeartbeatResponse
	err := c.postJSON(ctx, heartbeatPath, hb, &out, shortTimeout)
	return out, err
}

// Policy long-polls for a bundle newer than `since`.
//
// Returns ErrNoNewPolicy on the server's 204, which is the ordinary outcome and
// not a failure: the agent keeps enforcing what it holds.
func (c *Client) Policy(ctx context.Context, since int64) (policy.SignedBundle, error) {
	target := *c.base
	target.Path = policyPath
	target.RawQuery = "since=" + strconv.FormatInt(since, 10)

	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return policy.SignedBundle{}, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return policy.SignedBundle{}, fmt.Errorf("client: policy poll: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNoContent:
		return policy.SignedBundle{}, ErrNoNewPolicy
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return policy.SignedBundle{}, ErrUnauthorized
	default:
		return policy.SignedBundle{}, fmt.Errorf("client: policy poll: %s", statusDetail(resp))
	}

	var signed policy.SignedBundle
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&signed); err != nil {
		return policy.SignedBundle{}, fmt.Errorf("client: decode bundle: %w", err)
	}
	return signed, nil
}

// Upload sends a batch of events and returns the per-event acknowledgement.
func (c *Client) Upload(ctx context.Context, batch protocol.EventBatch) (protocol.BatchAck, error) {
	var ack protocol.BatchAck
	header, err := c.postJSONHeader(ctx, eventsPath, batch, &ack, shortTimeout)
	if err != nil {
		return ack, err
	}
	// A 200 carrying Retry-After is the server's soft backpressure: the batch
	// was stored in full and the next one should be paced.
	if v := header.Get("Retry-After"); v != "" {
		ack.Backpressure = true
		ack.RetryAfter = parseRetryAfter(v, time.Now())
	}
	return ack, nil
}

// Commands long-polls for operator commands newer than `since`. Always
// answers 200, unlike Policy's 204 -- an empty batch still carries a cursor
// the agent needs for its next poll, so there is no "no new commands" error
// to distinguish the way ErrNoNewPolicy does.
func (c *Client) Commands(ctx context.Context, since time.Time) (protocol.CommandBatch, error) {
	target := *c.base
	target.Path = commandsPath
	if !since.IsZero() {
		target.RawQuery = "since=" + since.UTC().Format(time.RFC3339Nano)
	}

	ctx, cancel := context.WithTimeout(ctx, commandsTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return protocol.CommandBatch{}, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return protocol.CommandBatch{}, fmt.Errorf("client: command poll: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return protocol.CommandBatch{}, ErrUnauthorized
	default:
		return protocol.CommandBatch{}, fmt.Errorf("client: command poll: %s", statusDetail(resp))
	}

	var batch protocol.CommandBatch
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&batch); err != nil {
		return protocol.CommandBatch{}, fmt.Errorf("client: decode command batch: %w", err)
	}
	return batch, nil
}

// PostCommandResult answers one command.
func (c *Client) PostCommandResult(ctx context.Context, commandID string, result protocol.CommandResult) error {
	return c.postJSON(ctx, commandsPath+"/"+commandID+"/result", result, nil, shortTimeout)
}

// RequestApproval files a remote-approval request for one browser/AI-prompt
// operation an `approve` policy stopped, or, if one is already pending for
// the exact same content, gets that request back -- see
// store.CreateApprovalRequest's dedupe behaviour.
func (c *Client) RequestApproval(ctx context.Context, req protocol.ApprovalRequest) (protocol.ApprovalStatusResponse, error) {
	var resp protocol.ApprovalStatusResponse
	err := c.postJSON(ctx, approvalsPath, req, &resp, shortTimeout)
	return resp, err
}

// ApprovalStatus polls one previously filed request. Not a long-poll, unlike
// Commands: an `approve` verdict is answered by retry, not by holding a
// connection open for a decision that may be minutes or hours away -- see
// internal/server/agentapi/approvals.go.
func (c *Client) ApprovalStatus(ctx context.Context, id string) (protocol.ApprovalStatusResponse, error) {
	target := *c.base
	target.Path = approvalsPath + "/" + id

	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return protocol.ApprovalStatusResponse{}, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return protocol.ApprovalStatusResponse{}, fmt.Errorf("client: approval status: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return protocol.ApprovalStatusResponse{}, ErrUnauthorized
	case http.StatusNotFound:
		return protocol.ApprovalStatusResponse{}, ErrApprovalNotFound
	default:
		return protocol.ApprovalStatusResponse{}, fmt.Errorf("client: approval status: %s", statusDetail(resp))
	}

	var out protocol.ApprovalStatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return protocol.ApprovalStatusResponse{}, fmt.Errorf("client: decode approval status response: %w", err)
	}
	return out, nil
}

// ErrExceptionsUnavailable means the control plane does not serve exceptions
// documents (no key encryption key, or an older server).
var ErrExceptionsUnavailable = errors.New("client: the control plane does not serve exceptions")

// Exceptions fetches this device's signed exceptions document, or nil when
// the one it holds (seq) is still current. The caller verifies it.
func (c *Client) Exceptions(ctx context.Context, seq int64) (*protocol.SignedExceptionGrants, error) {
	target := *c.base
	target.Path = protocol.ExceptionsPath
	target.RawQuery = "seq=" + strconv.FormatInt(seq, 10)

	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client: exceptions: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNoContent:
		return nil, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrUnauthorized
	case http.StatusNotFound, http.StatusServiceUnavailable:
		return nil, ErrExceptionsUnavailable
	default:
		return nil, fmt.Errorf("client: exceptions: %s", statusDetail(resp))
	}
	var out protocol.SignedExceptionGrants
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("client: decode exceptions: %w", err)
	}
	return &out, nil
}

func (c *Client) postJSON(ctx context.Context, path string, in, out any, timeout time.Duration) error {
	_, err := c.postJSONHeader(ctx, path, in, out, timeout)
	return err
}

// postJSONHeader is postJSON that also returns the response headers, for the
// callers (Upload) that act on Retry-After. A 429 becomes *RateLimitedError.
func (c *Client) postJSONHeader(ctx context.Context, path string, in, out any, timeout time.Duration) (http.Header, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("client: encode request: %w", err)
	}

	target := *c.base
	target.Path = path

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client: %s: %w", path, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return nil, ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	case resp.StatusCode >= 300:
		return nil, &statusError{code: resp.StatusCode, msg: fmt.Sprintf("client: %s: %s", path, statusDetail(resp))}
	}

	if out == nil {
		return resp.Header, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return nil, fmt.Errorf("client: decode %s response: %w", path, err)
	}
	return resp.Header, nil
}

// statusError is a refusal by status, worded as before; IsBadRequest reads
// its code.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// IsBadRequest reports whether err is the control plane refusing a request
// as malformed (400): the request itself must change before a retry can
// succeed.
func IsBadRequest(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusBadRequest
}

// statusDetail renders a failure without dumping an unbounded response body
// into the agent's log.
func statusDetail(resp *http.Response) string {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if len(body) == 0 {
		return resp.Status
	}
	return fmt.Sprintf("%s: %s", resp.Status, bytes.TrimSpace(body))
}

// PublishFindings uploads one batch of discovery results.
//
// Not spooled, unlike events. A finding is a statement about the present and
// the next scan re-derives it, so a failure here costs a rescan rather than a
// fact nobody will ever know. See the discovery package comment.
func (c *Client) PublishFindings(ctx context.Context, batch protocol.FindingBatch) error {
	var ack protocol.FindingAck
	return c.postJSON(ctx, findingsPath, batch, &ack, shortTimeout)
}

// PublishSoftware uploads one device's complete software inventory.
//
// Not spooled, unlike events, and for the same reason PublishFindings is not:
// the next report re-derives the whole picture, so a failure here costs a
// retry at the next interval rather than a fact nobody will ever know.
func (c *Client) PublishSoftware(ctx context.Context, report protocol.SoftwareReport) error {
	var ack protocol.SoftwareReportAck
	return c.postJSON(ctx, softwarePath, report, &ack, shortTimeout)
}

// VulnCatalogue downloads the signed catalogue. A 204 means the workspace has
// not imported one; the agent keeps the last catalogue that verified.
func (c *Client) VulnCatalogue(ctx context.Context) ([]byte, error) {
	target := *c.base
	target.Path = vulnCataloguePath
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client: vulnerability catalogue: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("client: vulnerability catalogue: %s", statusDetail(resp))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	return body, nil
}

// PublishVulnFindings replaces this device's findings. An empty list clears them.
func (c *Client) PublishVulnFindings(ctx context.Context, findings []protocol.VulnFinding) error {
	if findings == nil {
		findings = []protocol.VulnFinding{}
	}
	var ack struct {
		Accepted int `json:"accepted"`
	}
	return c.postJSON(ctx, vulnFindingsPath, protocol.VulnFindingReport{Findings: findings}, &ack, shortTimeout)
}

// ReportNeighbors sends a network observer's neighbour table.
func (c *Client) ReportNeighbors(ctx context.Context, report protocol.NeighborReport) error {
	return c.postJSON(ctx, neighborsPath, report, nil, shortTimeout)
}

// ReportNetworkScan sends a designated scanner's run (PRD 33).
func (c *Client) ReportNetworkScan(ctx context.Context, report protocol.NetworkScanReport) error {
	return c.postJSON(ctx, protocol.NetworkScanPath, report, nil, shortTimeout)
}
