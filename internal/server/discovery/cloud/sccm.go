package cloud

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/go-ntlmssp"
	"github.com/dataspace-security/dssone/internal/server/discovery"
)

// KindSCCM is Microsoft Configuration Manager (SCCM / MECM), read through its
// administration service: the REST API every site with an SMS Provider has
// had since 1810, at https://<provider>/AdminService. It answers OData over
// HTTPS and signs in with Windows authentication (NTLM or Negotiate), so the
// connection is a read-only domain account and its password; the account
// needs only the "Read-only Analyst" security role in Configuration Manager.
//
// The address is the administrator's own server, so unlike the cloud
// providers it is configurable -- but only as https://, with the server's
// certificate verified (against the system roots or the connection's CA),
// and a next-page link is followed only on the same host.
const KindSCCM = "sccm"

// sccmSystemQuery lists the discovered systems, with the attributes the
// estate keeps. SMS_R_System is every resource Configuration Manager knows,
// client installed or not.
const sccmSystemQuery = "/wmi/SMS_R_System?$select=ResourceId,Name,OperatingSystemNameandVersion," +
	"IPAddresses,MACAddresses,ADSiteName,ResourceDomainORWorkgroup,Obsolete,Decommissioned"

// checkSCCM validates an SCCM connection.
func (c Config) checkSCCM() error {
	if _, err := sccmBase(c.SCCMURL); err != nil {
		return err
	}
	u := strings.TrimSpace(c.SCCMUser)
	if u == "" || len(u) > 256 || strings.ContainsAny(u, "\r\n\x00") {
		return errors.New("cloud: sccm_user is required (DOMAIN\\account or account@domain)")
	}
	if c.CAPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) {
		return errors.New("cloud: ca_pem is not a PEM certificate")
	}
	return nil
}

// sccmBase is the administration service's root, https://host[:port]/AdminService.
func sccmBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("cloud: sccm_url must be https://<SMS Provider>/AdminService")
	}
	p := strings.TrimRight(u.Path, "/")
	switch {
	case p == "":
		p = "/AdminService"
	case !strings.EqualFold(p, "/AdminService"):
		return "", errors.New("cloud: sccm_url must be https://<SMS Provider>/AdminService")
	}
	return "https://" + u.Host + p, nil
}

// sccmSystem is one SMS_R_System row.
type sccmSystem struct {
	ResourceID     int64    `json:"ResourceId"`
	Name           string   `json:"Name"`
	OS             string   `json:"OperatingSystemNameandVersion"`
	IPAddresses    []string `json:"IPAddresses"`
	MACAddresses   []string `json:"MACAddresses"`
	ADSiteName     string   `json:"ADSiteName"`
	Domain         string   `json:"ResourceDomainORWorkgroup"`
	Obsolete       *int     `json:"Obsolete"`
	Decommissioned *int     `json:"Decommissioned"`
}

// sccmOSName turns ConfigMgr's "Microsoft Windows NT Workstation 10.0" into
// something the OS breakdown reads ("Windows 10.0", "Windows Server 10.0").
func sccmOSName(s string) string {
	s = strings.TrimSpace(s)
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "windows nt server"), strings.Contains(l, "windows nt advanced server"):
		return "Windows Server " + lastField(s)
	case strings.Contains(l, "windows nt workstation"):
		return "Windows " + lastField(s)
	}
	return s
}

func lastField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// readSCCM lists the systems Configuration Manager knows, leaving out
// records it has marked obsolete or decommissioned.
func (r *Reader) readSCCM(ctx context.Context, cfg Config, password string) ([]discovery.Asset, error) {
	base, err := sccmBase(cfg.SCCMURL)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(cfg.CAPEM))
		tlsCfg.RootCAs = pool
	}
	// Windows authentication: the negotiator answers the server's NTLM or
	// Negotiate challenge with the account's credentials. It does not answer
	// a Basic challenge (go-ntlmssp's default since GO-2026-5543): a server
	// that offers only Basic would receive the password in clear text.
	inner := &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}
	c := &http.Client{Timeout: 60 * time.Second, Transport: ntlmssp.Negotiator{RoundTripper: inner, AllowBasicAuth: r.sccmBasic},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	user := strings.TrimSpace(cfg.SCCMUser)

	var out []discovery.Asset
	next := base + sccmSystemQuery
	for page := 0; next != "" && page < MaxPages; page++ {
		if !sameHost(next, base) {
			return nil, errors.New("cloud: SCCM's next page pointed at another host")
		}
		var body struct {
			Value    []sccmSystem `json:"value"`
			NextLink string       `json:"@odata.nextLink"`
		}
		if err := r.getSCCM(ctx, c, next, user, password, &body); err != nil {
			return nil, err
		}
		for _, s := range body.Value {
			if (s.Obsolete != nil && *s.Obsolete == 1) || (s.Decommissioned != nil && *s.Decommissioned == 1) {
				continue
			}
			out = append(out, discovery.Asset{
				SourceRef: "sccm:" + strconv.FormatInt(s.ResourceID, 10),
				Hostname:  s.Name, OS: sccmOSName(s.OS),
				IPAddress: firstIPv4(s.IPAddresses), MACAddress: first(s.MACAddresses),
				Location: s.ADSiteName,
			})
			if len(out) >= MaxAssets {
				return out, nil
			}
		}
		next = body.NextLink
	}
	return out, nil
}

// getSCCM is getJSON with Windows authentication: the credentials ride as
// Basic on the request, which the negotiator turns into NTLM or Negotiate.
func (r *Reader) getSCCM(ctx context.Context, c *http.Client, u, user, password string, out any) error {
	hdr := http.Header{}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(user, password)
	hdr.Set("Authorization", req.Header.Get("Authorization"))
	if err := r.getJSON(ctx, c, u, hdr, out); err != nil {
		if strings.Contains(err.Error(), "401") {
			return errors.New("cloud: SCCM refused the account (check sccm_user, the password, and its Read-only Analyst role)")
		}
		return err
	}
	return nil
}

func first(v []string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func firstIPv4(v []string) string {
	for _, s := range v {
		s = strings.TrimSpace(s)
		if strings.Count(s, ".") == 3 && !strings.Contains(s, ":") {
			return s
		}
	}
	return first(v)
}
