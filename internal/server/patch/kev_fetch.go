package patch

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// KEVFeedURL is CISA's Known Exploited Vulnerabilities catalogue. A variable
// so tests can point it at a local server.
var KEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// kevClient fetches over verified TLS 1.2+ with the system roots, no
// proxies beyond the environment's, and a hard deadline.
var kevClient = &http.Client{
	Timeout: 60 * time.Second,
	Transport: &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	},
}

// FetchKEV downloads the catalogue from CISA and imports it, recording the
// source. CISA does not sign the file; fetching it straight from cisa.gov
// over verified TLS, rather than trusting a hand-carried copy, is the
// provenance available. Air-gapped deployments keep uploading the file.
func (s *Service) FetchKEV(ctx context.Context, tenantID uuid.UUID, actor string, allowShrink bool) (KEVImport, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, KEVFeedURL, nil)
	if err != nil {
		return KEVImport{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := kevClient.Do(req)
	if err != nil {
		return KEVImport{}, errf(ErrUnavailable, "could not reach CISA: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return KEVImport{}, errf(ErrUnavailable, "CISA answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxKEVBytes+1))
	if err != nil {
		return KEVImport{}, errf(ErrUnavailable, "reading the CISA feed failed: %v", err)
	}
	if len(raw) > MaxKEVBytes {
		return KEVImport{}, errf(ErrInvalid, "the CISA feed is larger than %d bytes", MaxKEVBytes)
	}
	return s.ImportKEVFrom(ctx, tenantID, actor, raw, KEVSourceCISA, allowShrink)
}
