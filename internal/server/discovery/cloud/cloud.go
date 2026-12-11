// Package cloud reads machine lists from identity and cloud providers for
// discovery (PRD 33): Entra ID devices, Azure VMs, AWS EC2 instances and GCP
// Compute instances.
//
// Every read is a list of names and a few attributes, made with credentials
// the workspace gives read-only scopes. Hosts are the providers' own and are
// not configurable: a saved connection cannot be pointed at anything else,
// and a provider's next-page link is followed only when it stays on the same
// host. Nothing here writes to a provider.
package cloud

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery"
)

// Kinds.
const (
	KindEntra = "entra"
	KindAzure = "azure"
	KindAWS   = "aws"
	KindGCP   = "gcp"
)

// MaxAssets bounds one read; MaxPages the requests it may make.
const (
	MaxAssets = 100000
	MaxPages  = 500
	maxBody   = 32 << 20
)

// Config is a connection's non-secret settings. Which fields apply depends on
// the kind; Validate says which are required.
type Config struct {
	// Entra and Azure: the directory (tenant) id and the app registration's
	// client id. The secret is the client secret.
	DirectoryID string `json:"directory_id,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	// Azure: subscriptions to read; empty reads every one the app can see.
	Subscriptions []string `json:"subscriptions,omitempty"`
	// AWS: the access key id (the secret is the secret access key) and the
	// regions to read; empty reads every region enabled for the account.
	AccessKeyID string   `json:"access_key_id,omitempty"`
	Regions     []string `json:"regions,omitempty"`
	// GCP: projects to read. The secret is the service account's JSON key.
	Projects []string `json:"projects,omitempty"`
	// LDAP (on-premises AD): the directory's address, where to search, who
	// binds (the secret is the password), and optionally a CA for an internal
	// certificate. ldap:// needs StartTLS.
	LDAPURL  string `json:"ldap_url,omitempty"`
	BaseDN   string `json:"base_dn,omitempty"`
	BindDN   string `json:"bind_dn,omitempty"`
	StartTLS bool   `json:"start_tls,omitempty"`
	CAPEM    string `json:"ca_pem,omitempty"`
	// SyncGroups (Entra, LDAP): also sync security groups for policy
	// scoping; GroupPrefix limits it to groups whose name starts so.
	SyncGroups  bool   `json:"sync_groups,omitempty"`
	GroupPrefix string `json:"group_prefix,omitempty"`
	// SCCM: the administration service's address
	// (https://<SMS Provider>/AdminService) and the read-only account
	// (DOMAIN\account); the secret is its password. CAPEM, when set,
	// verifies an internal certificate.
	SCCMURL  string `json:"sccm_url,omitempty"`
	SCCMUser string `json:"sccm_user,omitempty"`
}

// Validate checks a connection's settings for its kind.
func (c Config) Validate(kind string) error {
	switch kind {
	case KindEntra, KindAzure:
		if !isGUID(c.DirectoryID) || !isGUID(c.ClientID) {
			return errors.New("cloud: directory_id and client_id must be the app registration's GUIDs")
		}
		for _, s := range c.Subscriptions {
			if !isGUID(s) {
				return fmt.Errorf("cloud: %q is not a subscription id", s)
			}
		}
	case KindAWS:
		if len(c.AccessKeyID) < 16 || len(c.AccessKeyID) > 128 || !alnum(c.AccessKeyID) {
			return errors.New("cloud: access_key_id is required")
		}
		for _, r := range c.Regions {
			if !regionOK(r) {
				return fmt.Errorf("cloud: %q is not an AWS region", r)
			}
		}
	case KindLDAP:
		return c.checkLDAP()
	case KindSCCM:
		return c.checkSCCM()
	case KindGCP:
		if len(c.Projects) == 0 {
			return errors.New("cloud: at least one GCP project is required")
		}
		for _, p := range c.Projects {
			if !projectOK(p) {
				return fmt.Errorf("cloud: %q is not a GCP project id", p)
			}
		}
	default:
		return fmt.Errorf("cloud: unknown source %q", kind)
	}
	return nil
}

// Reader reads one provider. The zero value uses the providers' real hosts;
// tests replace base.
type Reader struct {
	HTTP *http.Client
	// base overrides provider hosts, by key (login, graph, arm, ec2, oauth2,
	// compute). Unexported: only this package's tests set it.
	base map[string]string
	now  func() time.Time
	// ldapTLS replaces the LDAP TLS settings. Tests only.
	ldapTLS *tls.Config
	// sccmBasic lets the SCCM negotiator answer a Basic challenge. Tests
	// only: they stand in for an NTLM server with a Basic one, and a real
	// read answers NTLM or Negotiate challenges and nothing else.
	sccmBasic bool
}

func (r *Reader) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func (r *Reader) host(key, real string) string {
	if v, ok := r.base[key]; ok {
		return v
	}
	return real
}

func (r *Reader) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Read lists a provider's machines.
func (r *Reader) Read(ctx context.Context, kind string, cfg Config, secret []byte) ([]discovery.Asset, error) {
	if err := cfg.Validate(kind); err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("cloud: no credential")
	}
	switch kind {
	case KindEntra:
		return r.readEntra(ctx, cfg, string(secret))
	case KindAzure:
		return r.readAzure(ctx, cfg, string(secret))
	case KindAWS:
		return r.readAWS(ctx, cfg, string(secret))
	case KindGCP:
		return r.readGCP(ctx, cfg, secret)
	case KindLDAP:
		return r.readLDAP(ctx, cfg, string(secret))
	case KindSCCM:
		return r.readSCCM(ctx, cfg, string(secret))
	}
	return nil, fmt.Errorf("cloud: unknown source %q", kind)
}

// getJSON GETs u with the header set and decodes into out. A non-2xx answer
// is an error naming the status only: provider error bodies can echo
// request details.
func (r *Reader) getJSON(ctx context.Context, c *http.Client, u string, hdr http.Header, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("cloud: request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxBody {
		return errors.New("cloud: a page was larger than 32 MB")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cloud: %s answered %s", req.URL.Host, resp.Status)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("cloud: %s answered with something that is not the expected list", req.URL.Host)
	}
	return nil
}

// sameHost reports whether next stays on base's host and scheme.
func sameHost(next, base string) bool {
	n, err1 := url.Parse(next)
	b, err2 := url.Parse(base)
	return err1 == nil && err2 == nil && n.Scheme == b.Scheme && n.Host == b.Host
}

// scrub drops the URL from a transport error, which can carry a token or
// a query.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}

func alnum(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}

func regionOK(s string) bool {
	if len(s) < 6 || len(s) > 30 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func projectOK(s string) bool {
	if len(s) < 6 || len(s) > 30 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// NewReaderWithHosts is a Reader whose provider hosts are replaced, by key
// (login, graph, arm, ec2, oauth2, compute). For tests that stand up fake
// providers; nothing reachable from a request sets it.
func NewReaderWithHosts(c *http.Client, hosts map[string]string) *Reader {
	return &Reader{HTTP: c, base: hosts}
}
