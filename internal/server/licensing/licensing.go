// Package licensing is the running deployment's side of the licence: loading
// it, judging it against a clock that cannot be trusted, and refusing the one
// operation a lapsed or exhausted licence should refuse.
//
// # What a licence problem is allowed to break
//
// Nothing that protects data. Not ingest, not policy evaluation, not the agents
// already in the field, not the console, not an existing endpoint being
// rebuilt. A DLP deployment that stops watching because an invoice is late has
// turned a billing dispute into a security incident, and the customer is right
// to be furious about it.
//
// What it refuses is *growth*: enrolling a machine that is not already a device
// here. That is the operation that consumes the thing being sold, it is the one
// an operator performs deliberately, and refusing it leaves everything already
// protected exactly as protected as it was.
//
// The seat cap therefore has a deliberate hole in it -- a machine id already
// known to the deployment is admitted even when the fleet is over its cap or the
// licence has lapsed, because that is a reinstalled laptop and turning it away
// would disarm an endpoint the customer has already paid for. Retiring a device
// is how a seat is handed back.
package licensing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Grace is how long past expiry a deployment keeps enrolling new machines.
//
// A renewal that is being negotiated, a purchase order stuck in a bank's
// procurement, a licence file emailed to somebody on leave: all of these are
// ordinary, none of them are a reason for a fleet rollout to stop on the day
// after expiry. Thirty days is long enough that the warning in the console has
// been seen by somebody and short enough that it is not a second licence term.
const Grace = 30 * 24 * time.Hour

// ClockTolerance is how far the local clock may sit behind the highest time this
// deployment has ever seen before it is called backwards rather than merely
// imprecise. NTP corrections, a virtual machine resuming, a leap second: hours,
// not days.
const ClockTolerance = 24 * time.Hour

// clockInterval is how often the high-water mark is stamped. Rolling the clock
// back loses at most this much ground, and it is a single UPDATE of one row.
const clockInterval = time.Hour

var (
	// ErrRefused is the parent of every licence refusal, and the thing callers
	// match on. It exists so that "the licence says no" and "the database is
	// down" are distinguishable at the call site: one is an operator's problem
	// and a rejected enrollment, the other is a 500 and a retry. Collapsing them
	// would mean a database blip quietly reading as an unlicensed fleet.
	ErrRefused = errors.New("licensing: refused")

	// The refusals themselves. They reach the enrollment service, which turns
	// them into its own opaque rejection for the agent and an audit record for
	// the operator. The agent is never told which one it was; the operator
	// always is.
	ErrSeatsExhausted = fmt.Errorf("%w: no licence seats available", ErrRefused)
	ErrExpired        = fmt.Errorf("%w: licence has expired", ErrRefused)
	ErrNotYetValid    = fmt.Errorf("%w: licence is not valid yet", ErrRefused)

	// ErrWrongDeployment is a licence issued for a different installation. Not a
	// refusal in the above sense: it is fatal at load, never at a request.
	ErrWrongDeployment = errors.New("licensing: licence is bound to another deployment")
)

// Service holds the loaded licence and answers questions about it.
//
// A nil *Service is the unlicensed deployment and every method on it is safe:
// it reports itself unlicensed and enforces nothing. That is the multi-tenant
// service, where we are the operator and entitlement is a billing system's
// problem, and it is every development build.
type Service struct {
	db     *store.DB
	licPtr atomic.Pointer[license.License]
	// pub verifies a renewal uploaded while running.
	pub []byte
	now func() time.Time

	// deploymentID is what the licence was checked against at load.
	deploymentID uuid.UUID

	// highWater is the furthest forward this deployment has ever seen the clock.
	// Read on every status computation, written by Run.
	highWater atomicTime
}

// Options assemble the service.
type Options struct {
	// Token is the licence file's contents.
	Token string
	// PublicKey verifies it.
	PublicKey []byte
	// Deployment is this installation's identity, from store.EstablishDeployment.
	Deployment store.Deployment
	Now        func() time.Time
}

// Load verifies a licence and binds it to this deployment.
//
// Every failure here is fatal to a deployment that requires a licence, and that
// is the intent: a licence the server cannot read is not a licence, and starting
// anyway on the grounds that it "looks like a configuration problem" is how an
// installation runs unlicensed for a year.
func Load(db *store.DB, opt Options) (*Service, error) {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	lic, err := license.Parse(opt.PublicKey, opt.Token)
	if err != nil {
		return nil, err
	}
	if lic.Deployment != "" && lic.Deployment != opt.Deployment.ID.String() {
		return nil, fmt.Errorf("%w: issued for %s, this is %s",
			ErrWrongDeployment, lic.Deployment, opt.Deployment.ID)
	}
	s := &Service{db: db, now: now, deploymentID: opt.Deployment.ID, pub: append([]byte(nil), opt.PublicKey...)}
	s.licPtr.Store(&lic)
	s.highWater.set(opt.Deployment.ClockHighWater)
	return s, nil
}

// State is the licence as the console and the operator see it.
type State struct {
	Licensed bool `json:"licensed"`

	ID         string    `json:"id,omitempty"`
	Customer   string    `json:"customer,omitempty"`
	Edition    string    `json:"edition,omitempty"`
	Deployment string    `json:"deployment"`
	Bound      bool      `json:"bound"`
	Note       string    `json:"note,omitempty"`
	NotBefore  time.Time `json:"not_before,omitzero"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`

	Status license.Status `json:"status,omitempty"`
	// InGrace is an expired licence still inside the window in which new
	// enrollments are allowed. Distinct from Status so the console can say
	// "expired, enrollment stops on the 14th" rather than just "expired".
	InGrace     bool      `json:"in_grace"`
	GraceEndsAt time.Time `json:"grace_ends_at,omitzero"`

	SeatsUsed int  `json:"seats_used"`
	SeatsMax  int  `json:"seats_max"`
	OverSeats bool `json:"over_seats"`

	// ClockBehind means the machine's clock is meaningfully behind the furthest
	// forward this deployment has ever seen. Surfaced rather than hidden: it is
	// either a misconfigured host, which the operator wants to know about, or
	// somebody trying to extend a licence, which we want on a page they can see.
	ClockBehind bool      `json:"clock_behind"`
	EffectiveAt time.Time `json:"effective_at,omitzero"`
}

// DLPGrant is the v2-shaped DLP entitlement this licence carries, for the
// on-prem price/entitlement source selector in the api layer (Phase 5). It
// maps the loaded dslic1 licence through License.ToDLPGrant so a private-
// edition deployment has a Grant to read features, seats and prices from
// without a live catalogue -- the signed licence is the authority on-prem.
//
// The second return is false on the unlicensed deployment (a nil *Service, or
// one with no licence): the caller then uses the DB catalogue instead.
func (s *Service) DLPGrant() (license.Grant, bool) {
	if s == nil {
		return license.Grant{}, false
	}
	return s.cur().ToDLPGrant(), true
}

// GrantFor returns the entitlement grant this licence carries for a product, so
// the on-prem authority covers the patcher product and not only DLP. For
// product "dlp" it returns the same grant DLPGrant does, derived from the
// loaded dslic1 licence via ToDLPGrant. For any other product it returns false:
// the currently loaded licence is a dslic1 document, which carries only the DLP
// grant, so a patcher grant is reported absent until a dslic2 licence that
// carries one is loaded. A nil *Service -- the unlicensed deployment -- reports
// false for every product, matching DLPGrant's nil-safety, so the caller falls
// back to the DB catalogue.
func (s *Service) GrantFor(product string) (license.Grant, bool) {
	if s == nil {
		return license.Grant{}, false
	}
	switch product {
	case license.ProductDLP:
		return s.cur().ToDLPGrant(), true
	default:
		return license.Grant{}, false
	}
}

// State computes the licence's standing, including live seat usage.
func (s *Service) State(ctx context.Context) (State, error) {
	if s == nil {
		return State{Licensed: false}, nil
	}
	effective := s.effectiveNow()
	lic := s.cur()
	st := State{
		Licensed:    true,
		ID:          lic.ID,
		Customer:    lic.Customer,
		Edition:     lic.Edition,
		Deployment:  s.deploymentID.String(),
		Bound:       lic.Deployment != "",
		Note:        lic.Note,
		NotBefore:   lic.NotBefore,
		ExpiresAt:   lic.ExpiresAt,
		Status:      lic.StatusAt(effective),
		SeatsMax:    lic.MaxDevices,
		GraceEndsAt: lic.ExpiresAt.Add(Grace),
		ClockBehind: s.now().Add(ClockTolerance).Before(s.highWater.get()),
		EffectiveAt: effective,
	}
	st.InGrace = st.Status == license.StatusExpired && effective.Before(st.GraceEndsAt)

	used, _, err := s.db.SeatUsage(ctx, uuid.Nil, "")
	if err != nil {
		return State{}, err
	}
	st.SeatsUsed = used
	st.OverSeats = used > lic.MaxDevices
	return st, nil
}

// CheckEnrollment decides whether this machine may enrol.
//
// The order matters and is the substance of the policy. A machine id already
// known here is admitted first, before anything else is consulted: it occupies a
// seat it already occupies, and it is a laptop being rebuilt. Only a genuinely
// new machine is measured against the licence.
func (s *Service) CheckEnrollment(ctx context.Context, tenantID uuid.UUID, machineID string) error {
	if s == nil {
		return nil
	}
	used, known, err := s.db.SeatUsage(ctx, tenantID, machineID)
	if err != nil {
		return err
	}
	if known {
		return nil
	}

	effective := s.effectiveNow()
	lic := s.cur()
	switch lic.StatusAt(effective) {
	case license.StatusNotYetValid:
		// An operator who installed next year's licence early. Not a forgery and
		// not a lapse, and saying so is the difference between a phone call and
		// an afternoon.
		return fmt.Errorf("%w: valid from %s", ErrNotYetValid, lic.NotBefore.Format(time.RFC3339))
	case license.StatusExpired:
		if effective.After(lic.ExpiresAt.Add(Grace)) {
			return fmt.Errorf("%w: expired %s, grace ended %s", ErrExpired,
				lic.ExpiresAt.Format(time.RFC3339),
				lic.ExpiresAt.Add(Grace).Format(time.RFC3339))
		}
	}

	if used >= lic.MaxDevices {
		return fmt.Errorf("%w: %d of %d in use; retire a device to free a seat",
			ErrSeatsExhausted, used, lic.MaxDevices)
	}
	return nil
}

// effectiveNow is the later of the wall clock and the furthest forward this
// deployment has ever seen it. Expiry is judged against this, so moving the
// clock back does not revive a lapsed licence -- it only stops time.
func (s *Service) effectiveNow() time.Time {
	now := s.now()
	if high := s.highWater.get(); high.After(now) {
		return high
	}
	return now
}

// Run stamps the clock high-water mark and refreshes the licence gauges.
//
// Safe on every replica: the write is `greatest(...)` on one row, so two
// replicas racing produce the same answer in either order. Stopping it does not
// stop enforcement -- the licence is still judged, against a high-water mark
// that stops advancing.
func (s *Service) Run(ctx context.Context, log *slog.Logger, reg *metrics.Registry) {
	if s == nil {
		return
	}
	t := time.NewTicker(clockInterval)
	defer t.Stop()
	for {
		s.tick(ctx, log, reg)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) tick(ctx context.Context, log *slog.Logger, reg *metrics.Registry) {
	high, err := s.db.AdvanceClock(ctx, s.now())
	if err != nil {
		if ctx.Err() == nil {
			log.Error("licence: advance clock", "err", err)
		}
		return
	}
	s.highWater.set(high)

	st, err := s.State(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Error("licence: read state", "err", err)
		}
		return
	}
	s.publish(reg, st)

	if st.ClockBehind {
		log.Warn("licence: system clock is behind the highest time this deployment has seen",
			"clock", s.now().Format(time.RFC3339),
			"high_water", high.Format(time.RFC3339),
			"note", "licence expiry is judged against the high-water mark")
	}
	switch {
	case st.Status == license.StatusExpired && !st.InGrace:
		log.Error("licence: expired; new devices can no longer enrol",
			"expired_at", st.ExpiresAt.Format(time.RFC3339), "license_id", st.ID)
	case st.Status == license.StatusExpired:
		log.Warn("licence: expired; enrollment stops when the grace period ends",
			"grace_ends_at", st.GraceEndsAt.Format(time.RFC3339), "license_id", st.ID)
	case st.OverSeats:
		log.Warn("licence: more devices than seats",
			"used", st.SeatsUsed, "seats", st.SeatsMax, "license_id", st.ID)
	}
}

// publish writes the gauges. No label carries a customer name: a scrape is an
// infrastructure surface and the metrics registry refuses identifying labels
// anyway, so the licence's identity lives in the API and the log, not here.
func (s *Service) publish(reg *metrics.Registry, st State) {
	reg.Gauge(metrics.LicenseSeatsUsed, "Devices occupying a licence seat.", nil, float64(st.SeatsUsed))
	reg.Gauge(metrics.LicenseSeatsMax, "Licence seat count.", nil, float64(st.SeatsMax))
	reg.Gauge(metrics.LicenseExpiry, "Licence expiry, as a Unix timestamp.", nil,
		float64(st.ExpiresAt.Unix()))
	var valid float64
	if st.Status == license.StatusValid {
		valid = 1
	}
	reg.Gauge(metrics.LicenseValid, "1 when the licence is inside its term.", nil, valid)
}
