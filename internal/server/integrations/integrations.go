// Package integrations reads from the tools a security team already runs
// beside DSS One, and in one narrow case acts through them (PRD Part D 20):
//
//   - EDR: Microsoft Defender for Endpoint, CrowdStrike Falcon and
//     SentinelOne. Their hosts, each host's risk and its open alerts are read
//     on a schedule and matched to DSS One devices, so a device page and an
//     incident show what the EDR thinks of the machine, and the EDR's risk
//     feeds an event's risk score. Containment (isolate, contain, disconnect
//     from the network) can be requested through the EDR; every request
//     waits for a second person (change approval, edr.response) and is
//     audited. Nothing else is ever written to an EDR.
//   - Hypervisors: VMware vCenter and Proxmox VE, read through their APIs,
//     and Hyper-V, read from agents on the hosts (Get-VM, reported as
//     inventory). VMs are matched to devices; VMware Tools versions are
//     reported. Inventory only: nothing is powered, moved or patched.
//   - Monitoring: Zabbix. DSS One's own health pushed to a Zabbix server or
//     proxy with the Zabbix sender protocol (and readable by a Zabbix HTTP
//     agent item from the API).
//
// Every connection is to an address a tenant typed, so every one goes
// through siem.Reach's dialer, the address policy that cannot be raced by
// DNS: public addresses only in the multi-tenant service, the customer's own
// network allowed in the customer-hosted edition. Redirects are refused, as
// everywhere else that policy is used. Credentials are the connection's
// sealed secret, opened for the call and never logged or echoed in an error.
package integrations

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// Kinds.
const (
	KindMDE         = "mde"
	KindCrowdStrike = "crowdstrike"
	KindSentinelOne = "sentinelone"
	KindVCenter     = "vcenter"
	KindProxmox     = "proxmox"
	KindHyperV      = "hyperv"
	KindZabbix      = "zabbix"
)

// Kinds lists every kind, in the order the console shows them.
var Kinds = []string{KindMDE, KindCrowdStrike, KindSentinelOne, KindVCenter, KindProxmox, KindHyperV, KindZabbix}

// Asset kinds, as tool_assets.asset_kind stores them.
const (
	AssetEDRHost        = "edr_host"
	AssetVM             = "vm"
	AssetContainer      = "container"
	AssetHypervisorHost = "hypervisor_host"
)

// Containment actions.
const (
	ActionIsolate = "isolate"
	ActionRelease = "release"
)

// Bounds on one read.
const (
	MaxAssets = 50000
	maxPages  = 200
	maxBody   = 16 << 20
)

// ValidKind reports whether the schema accepts a kind.
func ValidKind(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// IsEDR reports whether a kind is an EDR, which has hosts with risk and can
// contain one.
func IsEDR(kind string) bool {
	return kind == KindMDE || kind == KindCrowdStrike || kind == KindSentinelOne
}

// NeedsSecret reports whether a kind has a credential. Hyper-V is read from
// agents and the Zabbix sender protocol has none.
func NeedsSecret(kind string) bool { return kind != KindHyperV && kind != KindZabbix }

// VendorName is a kind as a person reads it.
func VendorName(kind string) string {
	switch kind {
	case KindMDE:
		return "Microsoft Defender for Endpoint"
	case KindCrowdStrike:
		return "CrowdStrike Falcon"
	case KindSentinelOne:
		return "SentinelOne"
	case KindVCenter:
		return "VMware vCenter"
	case KindProxmox:
		return "Proxmox VE"
	case KindHyperV:
		return "Hyper-V"
	case KindZabbix:
		return "Zabbix"
	}
	return kind
}

// ActionName is what an action is called in a vendor's own console.
func ActionName(kind, action string) string {
	if action == ActionRelease {
		switch kind {
		case KindCrowdStrike:
			return "lift containment"
		case KindSentinelOne:
			return "reconnect to network"
		}
		return "release from isolation"
	}
	switch kind {
	case KindCrowdStrike:
		return "network contain"
	case KindSentinelOne:
		return "disconnect from network"
	}
	return "isolate"
}

// Config is a connection's non-secret settings. Which fields apply depends
// on the kind; Parse says which are required.
type Config struct {
	// MDE: the Entra directory (tenant) id and the app registration's client
	// id; the secret is the client secret. CrowdStrike: the API client id;
	// the secret is the client secret.
	DirectoryID string `json:"directory_id,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	// vCenter: the user name (the secret is its password).
	Username string `json:"username,omitempty"`
	// Proxmox: the API token id, user@realm!tokenname (the secret is the
	// token's UUID value).
	TokenID string `json:"token_id,omitempty"`
	// vCenter and Proxmox: a CA certificate (PEM) for an internal
	// certificate. Verification is never switched off.
	CAPEM string `json:"ca_pem,omitempty"`
	// Zabbix: the host name in Zabbix the items belong to.
	ZabbixHost string `json:"zabbix_host,omitempty"`
}

var (
	guidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	plainRe    = regexp.MustCompile(`^[\p{L}\p{N} _.@\\\-]{1,128}$`)
	clientIDRe = regexp.MustCompile(`^[A-Za-z0-9_\-]{8,128}$`)
	tokenIDRe  = regexp.MustCompile(`^[A-Za-z0-9_.\-]+@[A-Za-z0-9_.\-]+![A-Za-z0-9_.\-]+$`)
	zbxHostRe  = regexp.MustCompile(`^[A-Za-z0-9 _.\-]{1,128}$`)
)

// Parse checks a kind's settings and returns them normalised.
func Parse(kind string, raw json.RawMessage) (Config, error) {
	var c Config
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &c); err != nil {
			return c, errors.New("integrations: the settings are not valid JSON")
		}
	}
	c.DirectoryID, c.ClientID = strings.TrimSpace(c.DirectoryID), strings.TrimSpace(c.ClientID)
	c.Username, c.TokenID = strings.TrimSpace(c.Username), strings.TrimSpace(c.TokenID)
	c.ZabbixHost, c.CAPEM = strings.TrimSpace(c.ZabbixHost), strings.TrimSpace(c.CAPEM)
	switch kind {
	case KindMDE:
		if !guidRe.MatchString(c.DirectoryID) || !guidRe.MatchString(c.ClientID) {
			return c, errors.New("integrations: Defender needs the Entra directory id and the app registration's client id (both GUIDs)")
		}
		c = Config{DirectoryID: c.DirectoryID, ClientID: c.ClientID}
	case KindCrowdStrike:
		if !clientIDRe.MatchString(c.ClientID) {
			return c, errors.New("integrations: CrowdStrike needs the API client's id")
		}
		c = Config{ClientID: c.ClientID}
	case KindSentinelOne, KindHyperV:
		c = Config{}
	case KindVCenter:
		if !plainRe.MatchString(c.Username) {
			return c, errors.New("integrations: vCenter needs the read-only user's name, like svc-dssone@vsphere.local")
		}
		c = Config{Username: c.Username, CAPEM: c.CAPEM}
	case KindProxmox:
		if !tokenIDRe.MatchString(c.TokenID) {
			return c, errors.New("integrations: Proxmox needs the API token id, user@realm!tokenname")
		}
		c = Config{TokenID: c.TokenID, CAPEM: c.CAPEM}
	case KindZabbix:
		if !zbxHostRe.MatchString(c.ZabbixHost) {
			return c, errors.New("integrations: Zabbix needs the host name the template is linked to")
		}
		c = Config{ZabbixHost: c.ZabbixHost}
	default:
		return c, fmt.Errorf("integrations: unknown kind %q", kind)
	}
	if c.CAPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) {
		return c, errors.New("integrations: the CA certificate is not PEM")
	}
	return c, nil
}

// CheckAddress checks a connection's address for its kind: an https URL
// for the APIs, host:port for the Zabbix sender, nothing for Hyper-V. The
// address policy itself is applied at connect time by the dialer; the API
// layer also refuses literal blocked addresses at save time.
//
// Defender and Falcon are clouds with known hosts, and the address is held
// to them: a saved connection cannot carry a client secret anywhere else.
func CheckAddress(kind, raw string, reach siem.Reach) (host string, err error) {
	raw = strings.TrimSpace(raw)
	switch kind {
	case KindHyperV:
		if raw != "" {
			return "", errors.New("integrations: Hyper-V is read from agents on the hosts and has no address")
		}
		return "", nil
	case KindZabbix:
		h, port, err := net.SplitHostPort(raw)
		if err != nil || h == "" || strings.ContainsAny(raw, "/@?#") {
			return "", errors.New("integrations: the Zabbix server or proxy is host:port (the trapper port, usually 10051)")
		}
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			return "", errors.New("integrations: the Zabbix port is a number")
		}
		return h, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("integrations: the address is an https URL with no user name, query or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && reach == siem.ReachPrivate) {
		return "", errors.New("integrations: the address must be https")
	}
	h := strings.ToLower(u.Hostname())
	switch kind {
	case KindMDE:
		if !hasSuffix(h, ".microsoft.com", ".microsoft.us") {
			return "", errors.New("integrations: the Defender API is https://api.security.microsoft.com (or a regional or government Defender API host)")
		}
	case KindCrowdStrike:
		if !hasSuffix(h, ".crowdstrike.com", ".crowdstrike.mil") {
			return "", errors.New("integrations: the Falcon API is your cloud's API host, like https://api.crowdstrike.com or https://api.eu-1.crowdstrike.com")
		}
	}
	return h, nil
}

func hasSuffix(h string, suffixes ...string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

// Conn is one connection, ready to use: its address, settings and opened
// credential.
type Conn struct {
	Kind   string
	URL    string
	Config Config
	Secret []byte
	Reach  siem.Reach

	// loginBase replaces https://login.microsoftonline.com. Tests only.
	loginBase string
	// now is the clock. Tests only.
	now func() time.Time
}

func (c Conn) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Asset is one thing a connection read.
type Asset struct {
	ExternalID string
	Kind       string
	Hostname   string
	Serial     string
	MAC        string
	IP         string
	OS         string
	State      string
	// Risk is none, low, medium, high or critical; "" when the tool says
	// nothing about risk (hypervisors).
	Risk       string
	OpenAlerts int
	Details    map[string]any
}

// Alert is one open EDR alert, summarised for the device page: no
// evidence, no command lines, just what the EDR calls it.
type Alert struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   string    `json:"status,omitempty"`
	At       time.Time `json:"at,omitempty"`
}

// maxAlertsPerHost bounds the alerts kept on one host's record.
const maxAlertsPerHost = 10

// Read lists what a connection knows. Hyper-V and Zabbix have nothing to
// read through this package (Hyper-V is read from agent inventory by the
// caller; Zabbix only receives).
func Read(ctx context.Context, c Conn) ([]Asset, error) {
	if NeedsSecret(c.Kind) && len(c.Secret) == 0 {
		return nil, errors.New("integrations: no credential")
	}
	switch c.Kind {
	case KindMDE:
		return readMDE(ctx, c)
	case KindCrowdStrike:
		return readCrowdStrike(ctx, c)
	case KindSentinelOne:
		return readSentinelOne(ctx, c)
	case KindVCenter:
		return readVCenter(ctx, c)
	case KindProxmox:
		return readProxmox(ctx, c)
	}
	return nil, fmt.Errorf("integrations: %s has nothing to read", VendorName(c.Kind))
}

// Test makes one harmless authenticated request and says in a sentence
// what it proved. Nothing is created or changed on the far side, except
// for Zabbix, where the test is one value of the dssone.ping item.
func Test(ctx context.Context, c Conn) (string, error) {
	if NeedsSecret(c.Kind) && len(c.Secret) == 0 {
		return "", errors.New("integrations: no credential")
	}
	switch c.Kind {
	case KindMDE:
		return testMDE(ctx, c)
	case KindCrowdStrike:
		return testCrowdStrike(ctx, c)
	case KindSentinelOne:
		return testSentinelOne(ctx, c)
	case KindVCenter:
		return testVCenter(ctx, c)
	case KindProxmox:
		return testProxmox(ctx, c)
	case KindZabbix:
		return testZabbix(ctx, c)
	}
	return "", fmt.Errorf("integrations: %s has no remote test", VendorName(c.Kind))
}

// Respond contains a host through its EDR, or releases it. The caller has
// already had the request approved by a second person; this is the call
// alone. It returns the vendor's reference for the action, when it gives one.
func Respond(ctx context.Context, c Conn, externalID, action, comment string) (string, error) {
	if !IsEDR(c.Kind) {
		return "", fmt.Errorf("integrations: %s cannot contain a host", VendorName(c.Kind))
	}
	if action != ActionIsolate && action != ActionRelease {
		return "", fmt.Errorf("integrations: unknown action %q", action)
	}
	if strings.TrimSpace(externalID) == "" || len(externalID) > 300 {
		return "", errors.New("integrations: no host id")
	}
	if len(c.Secret) == 0 {
		return "", errors.New("integrations: no credential")
	}
	switch c.Kind {
	case KindMDE:
		return respondMDE(ctx, c, externalID, action, comment)
	case KindCrowdStrike:
		return respondCrowdStrike(ctx, c, externalID, action)
	case KindSentinelOne:
		return respondSentinelOne(ctx, c, externalID, action)
	}
	return "", nil
}

// --- HTTP ---------------------------------------------------------------------

// httpClient is a guarded client: the reach policy at connect time, no
// redirects, and the connection's own CA when it has one.
func httpClient(c Conn) *http.Client {
	tr := &http.Transport{
		DialContext:         c.Reach.DialContext(5 * time.Second),
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if c.Config.CAPEM != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(c.Config.CAPEM))
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// apiError is a request that got an answer other than success.
type apiError struct {
	Status int
	Vendor string
	Reason string
}

func (e *apiError) Error() string {
	s := fmt.Sprintf("integrations: %s answered %d %s", e.Vendor, e.Status, http.StatusText(e.Status))
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// do sends one request and decodes a JSON answer into out (nil to ignore
// it). A transport error is returned without its URL, which can carry a
// query; a refusal names the status and the vendor's own short reason.
func do(ctx context.Context, hc *http.Client, vendor, method, u string, hdr http.Header, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", siem.Vendor+"-"+siem.Product)
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("integrations: could not reach %s: %w", vendor, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("integrations: %s answer unreadable: %w", vendor, err)
	}
	if len(raw) > maxBody {
		return fmt.Errorf("integrations: a %s answer was larger than 16 MB", vendor)
	}
	if resp.StatusCode/100 != 2 {
		return &apiError{Status: resp.StatusCode, Vendor: vendor, Reason: shortReason(raw)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("integrations: %s answered with something that is not the expected JSON", vendor)
		}
	}
	return nil
}

// shortReason pulls a vendor's message out of the common error shapes:
// {"error":{"message"}} (Graph, MDE), {"errors":[{"message"}]} (Falcon,
// SentinelOne), {"error_description"} (OAuth), {"message"}.
func shortReason(raw []byte) string {
	var r struct {
		Error any `json:"error"`
		Errs  []struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"errors"`
		Desc    string `json:"error_description"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	var s string
	switch e := r.Error.(type) {
	case map[string]any:
		if m, ok := e["message"].(string); ok {
			s = m
		}
	case string:
		s = e
	}
	if s == "" && len(r.Errs) > 0 {
		s = strings.TrimSpace(r.Errs[0].Message + " " + r.Errs[0].Detail)
	}
	if s == "" {
		s = r.Desc
	}
	if s == "" {
		s = r.Message
	}
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// sameOrigin reports whether next stays on base's scheme and host, for
// following a vendor's next-page link.
func sameOrigin(next, base string) bool {
	n, err1 := url.Parse(next)
	b, err2 := url.Parse(base)
	return err1 == nil && err2 == nil && n.Scheme == b.Scheme && n.Host == b.Host
}

func baseOf(raw string) string { return strings.TrimRight(strings.TrimSpace(raw), "/") }

// RiskRank orders risk words, for taking the worst.
func RiskRank(r string) int {
	switch r {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "none":
		return 1
	}
	return 0
}

func worse(a, b string) string {
	if RiskRank(b) > RiskRank(a) {
		return b
	}
	return a
}

// normalSeverity maps a vendor's severity word onto ours.
func normalSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high", "malicious":
		return "high"
	case "medium", "suspicious":
		return "medium"
	case "low":
		return "low"
	case "informational", "info", "none", "":
		return "none"
	}
	return "low"
}

// NormalizeMAC is a MAC as aa:bb:cc:dd:ee:ff, or "".
func NormalizeMAC(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "-", ":")
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return ""
	}
	return hw.String()
}
