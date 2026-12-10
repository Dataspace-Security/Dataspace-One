package licensing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
)

// Offline licence renewal (PRD 36, P2). An air-gapped deployment cannot
// fetch a licence, so the renewal is two files carried by a person:
//
//  1. the deployment writes a renewal request (RenewalRequest): its id, the
//     licence it holds, seats bought and in use. It holds no secret; it is
//     what the vendor needs to issue a licence bound to this deployment.
//  2. the vendor returns a licence file, which an owner uploads (Renew).
//     It must verify under the same vendor key, be bound to this
//     deployment (or unbound), and run later than the licence in force.
//     It takes effect at once and is stored, so a restart keeps it even
//     when the -license file on disk is still the old one.

// cur is the licence in force.
func (s *Service) cur() license.License {
	return *s.licPtr.Load()
}

// RenewalRequest is the file an operator sends to the vendor.
type RenewalRequest struct {
	Format      string    `json:"format"`
	Deployment  string    `json:"deployment"`
	LicenseID   string    `json:"license_id"`
	Customer    string    `json:"customer"`
	Edition     string    `json:"edition"`
	ExpiresAt   time.Time `json:"expires_at"`
	SeatsMax    int       `json:"seats_max"`
	SeatsUsed   int       `json:"seats_used"`
	GeneratedAt time.Time `json:"generated_at"`
}

// RenewalRequestFormat names the request file's format.
const RenewalRequestFormat = "dssone-licence-renewal-request/1"

// ErrUnlicensed is a renewal on a deployment that runs without a licence.
var ErrUnlicensed = errors.New("licensing: this deployment runs without a licence")

// Request builds the renewal request.
func (s *Service) Request(ctx context.Context) (RenewalRequest, error) {
	if s == nil {
		return RenewalRequest{}, ErrUnlicensed
	}
	st, err := s.State(ctx)
	if err != nil {
		return RenewalRequest{}, err
	}
	return RenewalRequest{Format: RenewalRequestFormat, Deployment: s.deploymentID.String(), LicenseID: st.ID,
		Customer: st.Customer, Edition: st.Edition, ExpiresAt: st.ExpiresAt, SeatsMax: st.SeatsMax,
		SeatsUsed: st.SeatsUsed, GeneratedAt: s.now().UTC()}, nil
}

// ErrRenewalRefused is a renewal file that is not acceptable; the message
// says why.
var ErrRenewalRefused = errors.New("licensing: renewal refused")

// check verifies a renewal token against the licence in force.
func (s *Service) check(token string) (license.License, error) {
	lic, err := license.Parse(s.pub, strings.TrimSpace(token))
	if err != nil {
		return license.License{}, fmt.Errorf("%w: the file does not verify under the vendor key", ErrRenewalRefused)
	}
	if lic.Deployment != "" && lic.Deployment != s.deploymentID.String() {
		return license.License{}, fmt.Errorf("%w: it is issued for deployment %s, this is %s", ErrRenewalRefused, lic.Deployment, s.deploymentID)
	}
	if cur := s.cur(); !lic.ExpiresAt.After(cur.ExpiresAt) {
		return license.License{}, fmt.Errorf("%w: it expires %s, which is not later than the licence in force (%s)",
			ErrRenewalRefused, lic.ExpiresAt.UTC().Format("2006-01-02"), cur.ExpiresAt.UTC().Format("2006-01-02"))
	}
	return lic, nil
}

// Renew verifies and installs a renewal, storing it for restarts.
func (s *Service) Renew(ctx context.Context, token, uploadedBy string) (State, error) {
	if s == nil {
		return State{}, ErrUnlicensed
	}
	lic, err := s.check(token)
	if err != nil {
		return State{}, err
	}
	if err := s.db.PutLicenseRenewal(ctx, lic.ID, strings.TrimSpace(token), lic.ExpiresAt, uploadedBy, s.now().UTC()); err != nil {
		return State{}, err
	}
	s.licPtr.Store(&lic)
	return s.State(ctx)
}

// LoadStoredRenewal installs the newest stored renewal that verifies, is
// bound to this deployment and runs later than the licence loaded from the
// file. Called once at start-up after Load. A stored renewal that no longer
// verifies (the vendor key changed) is skipped, not fatal: the file licence
// is still a licence.
func (s *Service) LoadStoredRenewal(ctx context.Context) (bool, error) {
	if s == nil {
		return false, nil
	}
	tokens, err := s.db.LicenseRenewals(ctx)
	if err != nil {
		return false, err
	}
	for _, tok := range tokens {
		if lic, err := s.check(tok); err == nil {
			s.licPtr.Store(&lic)
			return true, nil
		}
	}
	return false, nil
}
