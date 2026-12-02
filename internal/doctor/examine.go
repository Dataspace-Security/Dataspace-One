package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

// Options selects what this run looks at. Fix enables the two repairs:
// the agent service, and automatic time.
type Options struct {
	DataDir string
	Fix     bool
	// Sites probes the download hosts the acquisition client is allowed
	// to use. The agent on a device does not need that probe.
	Sites bool
}

// Report is the whole run.
type Report struct {
	Findings []Finding
	Repaired []string
}

// Examine gathers the facts, repairs when asked, and gathers again so a
// repair that worked is reported as fixed.
func Examine(ctx context.Context, opt Options) (Report, error) {
	facts, err := gather(ctx, opt)
	if err != nil {
		return Report{}, err
	}
	findings := Assess(facts)
	if !opt.Fix {
		return Report{Findings: findings}, nil
	}
	var repaired []string
	seen := map[string]bool{}
	facts.Repairs = map[string]error{}
	for _, f := range findings {
		if f.Repair == "" || seen[f.Repair] {
			continue
		}
		seen[f.Repair] = true
		err := applyRepair(f.Repair)
		facts.Repairs[f.Repair] = err
		if err == nil {
			repaired = append(repaired, f.Repair)
		}
	}
	if len(seen) == 0 {
		return Report{Findings: findings}, nil
	}
	again, err := gather(ctx, opt)
	if err != nil {
		return Report{}, err
	}
	again.Repairs = facts.Repairs
	return Report{Findings: Assess(again), Repaired: repaired}, nil
}

func gather(ctx context.Context, opt Options) (Facts, error) {
	facts := Facts{Now: time.Now()}
	if ref, name, err := referenceTime(ctx); err == nil {
		facts.Reference = ref
		facts.ReferenceName = name
	}
	if opt.DataDir != "" {
		id, err := config.LoadIdentity(opt.DataDir)
		if err == nil && len(id.CertificatePEM) > 0 {
			facts.HasIdentity = true
			leaf, err := leafFromPEM(id.CertificatePEM)
			if err != nil {
				return Facts{}, err
			}
			facts.Leaf = leaf
		}
	}
	if svc, ok := readService(); ok {
		facts.Service = &svc
	}
	if tm, ok := readTime(); ok {
		facts.Time = &tm
	}
	if opt.Sites {
		facts.Sites = probeSites(ctx)
	}
	return facts, nil
}

func leafFromPEM(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("doctor: device certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("doctor: device certificate: %w", err)
	}
	return leaf, nil
}

func referenceTime(ctx context.Context) (time.Time, string, error) {
	const host = "cdn.winget.microsoft.com"
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		return time.Time{}, "", err
	}
	resp, err := probeClient().Do(req)
	if err != nil {
		return time.Time{}, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	date := resp.Header.Get("Date")
	if date == "" {
		return time.Time{}, "", errors.New("no Date header")
	}
	when, err := http.ParseTime(date)
	if err != nil {
		return time.Time{}, "", err
	}
	return when, host, nil
}

func probeSites(ctx context.Context) []SiteFact {
	var out []SiteFact
	for _, host := range acquire.DefaultSourceHosts {
		if strings.Contains(host, "*") {
			continue
		}
		out = append(out, probeSite(ctx, host))
	}
	return out
}

func probeSite(ctx context.Context, host string) SiteFact {
	fact := SiteFact{Host: host}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(cctx, host); err != nil {
		fact.DNS = err
		fact.Err = err
		return fact
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		fact.Err = err
		return fact
	}
	resp, err := probeClient().Do(req)
	if err != nil {
		var ua x509.UnknownAuthorityError
		if errors.As(err, &ua) {
			fact.TLS = UnknownAuthorityError{Err: err}
		} else if isTLS(err) {
			fact.TLS = err
		}
		fact.Err = err
		return fact
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	fact.Status = resp.StatusCode
	return fact
}

func probeClient() *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isTLS(err error) bool {
	var rec tls.RecordHeaderError
	var proto *tls.CertificateVerificationError
	return errors.As(err, &rec) || errors.As(err, &proto) || strings.Contains(err.Error(), "tls:")
}
