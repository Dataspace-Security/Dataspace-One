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
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	enrollPath    = "/api/agent/v1/enroll"
	renewPath     = "/api/agent/v1/certificate/renew"
	heartbeatPath = "/api/agent/v1/heartbeat"
	policyPath    = "/api/agent/v1/policy"
	eventsPath    = "/api/agent/v1/events"
	findingsPath  = "/api/agent/v1/findings"
	softwarePath  = "/api/agent/v1/software"
	commandsPath  = "/api/agent/v1/commands"
	approvalsPath = "/api/agent/v1/approvals"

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

// Client talks to the control plane over mTLS.
type Client struct {
	base *url.URL
	http *http.Client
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

	return &Client{
		base: base,
		http: &http.Client{
			Timeout: policyTimeout + time.Minute,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}, nil
}

// --- Enrollment -----------------------------------------------------------

// MachineInfo is what the installer knows about the endpoint.
type MachineInfo struct {
	MachineID    string
	Hostname     string
	OS           string
	OSVersion    string
	AgentVersion string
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
		CSR:             csrDER,
	})
	if err != nil {
		return config.Identity{}, err
	}

	httpClient := &http.Client{
		Timeout: shortTimeout,
		Transport: &http.Transport{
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
	renewed.EnrolledAt = current.EnrolledAt
	return renewed, nil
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
	err := c.postJSON(ctx, eventsPath, batch, &ack, shortTimeout)
	return ack, err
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

func (c *Client) postJSON(ctx context.Context, path string, in, out any, timeout time.Duration) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("client: encode request: %w", err)
	}

	target := *c.base
	target.Path = path

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("client: %s: %w", path, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return ErrUnauthorized
	case resp.StatusCode >= 300:
		return fmt.Errorf("client: %s: %s", path, statusDetail(resp))
	}

	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return fmt.Errorf("client: decode %s response: %w", path, err)
	}
	return nil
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
