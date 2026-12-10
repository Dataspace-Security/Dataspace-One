package insights

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PatchSource is the patch control plane's state, the same interface the
// reports read. Nil when the patch plane is not configured; everything that
// needs it is then left out, and says so.
type PatchSource interface {
	PatchState(ctx context.Context, tenantID uuid.UUID, group string) (patch.PatchState, error)
}

// Notifier sends the platform-anomaly operator alert.
type Notifier interface {
	Emit(ctx context.Context, tenantID uuid.UUID, kind notify.Kind, p notify.Payload)
}

// Interval is how often the analytics pass runs. Behaviour, which reads
// four weeks of events, runs at most every BehaviourEvery per tenant.
const (
	Interval       = time.Hour
	BehaviourEvery = 6 * time.Hour
	// installHistory is how far back deployment risk looks.
	installHistory = 180 * 24 * time.Hour
)

// Options configure a Service.
type Options struct {
	Patches  PatchSource
	Notifier Notifier
	Log      *slog.Logger
	Now      func() time.Time
}

// Service runs the analytics. Safe on every replica: findings and
// proposals are upserts on unique keys, and an alert is claimed by the
// update that marks it told.
type Service struct {
	db      *store.DB
	patches PatchSource
	notify  Notifier
	log     *slog.Logger
	now     func() time.Time

	mu            sync.Mutex
	lastBehaviour map[uuid.UUID]time.Time
}

// New builds a Service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{db: db, patches: opt.Patches, notify: opt.Notifier, log: opt.Log, now: opt.Now,
		lastBehaviour: map[uuid.UUID]time.Time{}}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// SetPatches installs the patch control plane (main builds it later).
func (s *Service) SetPatches(p PatchSource) {
	if s != nil {
		s.patches = p
	}
}

// SetNotifier installs the notification service.
func (s *Service) SetNotifier(n Notifier) {
	if s != nil {
		s.notify = n
	}
}

// ErrNoPatchPlane is returned by the reads that need the patch plane.
var ErrNoPatchPlane = errors.New("insights: the patch control plane is not configured")

func (s *Service) patchState(ctx context.Context, tenantID uuid.UUID) (patch.PatchState, bool, error) {
	if s.patches == nil {
		return patch.PatchState{}, false, nil
	}
	st, err := s.patches.PatchState(ctx, tenantID, "")
	if err != nil {
		return patch.PatchState{}, false, err
	}
	return st, true, nil
}

// Priorities is every missing patch with its contextual priority, and the
// weekly plan.
func (s *Service) Priorities(ctx context.Context, tenantID uuid.UUID) ([]PriorityRow, WeeklyPlan, error) {
	now := s.now().UTC()
	st, ok, err := s.patchState(ctx, tenantID)
	if err != nil {
		return nil, WeeklyPlan{}, err
	}
	if !ok {
		return nil, WeeklyPlan{}, ErrNoPatchPlane
	}
	rows, err := s.priorities(ctx, tenantID, st, now)
	if err != nil {
		return nil, WeeklyPlan{}, err
	}
	return rows, Plan(rows, now), nil
}

func (s *Service) priorities(ctx context.Context, tenantID uuid.UUID, st patch.PatchState, now time.Time) ([]PriorityRow, error) {
	devices, err := s.db.InsightDevices(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	epss, err := s.db.EPSSDeltas(ctx, tenantID, now.AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	outcomes, err := s.db.VendorInstallOutcomes(ctx, tenantID, now.Add(-installHistory))
	if err != nil {
		return nil, err
	}
	return Prioritise(PriorityInput{Patch: st, Devices: devices, EPSS: epss, Outcomes: outcomes, Now: now}), nil
}

// Exposure scores data at rest.
func (s *Service) Exposure(ctx context.Context, tenantID uuid.UUID, limit int) ([]ExposureRow, ExposureSummary, error) {
	findings, err := s.db.ExposureFindings(ctx, tenantID, limit)
	if err != nil {
		return nil, ExposureSummary{}, err
	}
	dir, err := s.db.DirectoryAddresses(ctx, tenantID)
	if err != nil {
		return nil, ExposureSummary{}, err
	}
	rows, sum := AnalyseExposure(findings, dir, s.now().UTC())
	return rows, sum, nil
}

// Executive builds the executive dashboard over the last days.
func (s *Service) Executive(ctx context.Context, tenantID uuid.UUID, days int) (Executive, error) {
	if days <= 0 || days > 365 {
		days = ExecDays
	}
	now := s.now().UTC()
	from := now.AddDate(0, 0, -days)
	in := ExecInput{From: from, To: now}
	var err error
	if in.Risk, err = s.db.IncidentDays(ctx, tenantID, from); err != nil {
		return Executive{}, err
	}
	if in.MTTR, err = s.db.IncidentMTTR(ctx, tenantID, from, now); err != nil {
		return Executive{}, err
	}
	if in.Patch, err = s.db.PatchComplianceDays(ctx, tenantID, from); err != nil {
		return Executive{}, err
	}
	hist, err := s.db.ComplianceHistory(ctx, tenantID, days)
	if err != nil {
		return Executive{}, err
	}
	for _, h := range hist {
		if !h.TakenOn.Before(dayOf(from)) {
			in.Controls = append(in.Controls, h)
		}
	}
	if in.SLAWeeks, err = s.db.SLABreachWeeks(ctx, tenantID, now.AddDate(0, 0, -7*12), now); err != nil {
		return Executive{}, err
	}
	if in.Departments, err = s.db.CompareUnits(ctx, tenantID, "department", from); err != nil {
		return Executive{}, err
	}
	if in.Locations, err = s.db.CompareUnits(ctx, tenantID, "location", from); err != nil {
		return Executive{}, err
	}
	if st, ok, err := s.patchState(ctx, tenantID); err == nil && ok {
		in.PatchState = &st
	}
	return BuildExecutive(in), nil
}

// PassResult is what one pass over a tenant found.
type PassResult struct {
	Behaviour    int  `json:"behaviour"`
	BehaviourRan bool `json:"behaviour_ran"`
	Platform     int  `json:"platform"`
	Optimization int  `json:"optimization"`
	Proposals    int  `json:"proposals_new"`
	Alerted      int  `json:"alerted"`
	// PatchPlane is false when the patch plane is absent, so the patch
	// parts were skipped.
	PatchPlane bool `json:"patch_plane"`
}

// explanation is the stored shape of a finding's explanation.
type explanation struct {
	Summary      string        `json:"summary"`
	Contributors []Contributor `json:"contributors"`
	Draft        *Draft        `json:"draft,omitempty"`
}

func toStored(f Finding) store.InsightFinding {
	ex, _ := json.Marshal(explanation{Summary: f.Summary, Contributors: f.Contributors, Draft: f.Draft})
	return store.InsightFinding{Area: f.Area, Kind: f.Kind, SubjectKind: f.SubjectKind, SubjectID: f.SubjectID,
		SubjectLabel: f.SubjectLabel, Severity: f.Severity, Score: f.Score, Title: f.Title, Explanation: ex, DedupeKey: f.Key}
}

// DraftOf reads the one-click draft a stored recommendation offers.
func DraftOf(f store.InsightFinding) (Draft, bool) {
	var ex explanation
	if err := json.Unmarshal(f.Explanation, &ex); err != nil || ex.Draft == nil {
		return Draft{}, false
	}
	return *ex.Draft, true
}

// persist records an area's findings. resolve marks open ones the pass did
// not raise again as resolved (platform and optimisation: the condition
// went away). Behaviour indicators are kept for review whatever happens
// next; a person closes them.
func (s *Service) persist(ctx context.Context, tenantID uuid.UUID, area string, fs []Finding, resolve bool, now time.Time) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows := make([]store.InsightFinding, 0, len(fs))
		keys := make([]string, 0, len(fs))
		for _, f := range fs {
			rows = append(rows, toStored(f))
			keys = append(keys, f.Key)
		}
		if _, err := s.db.UpsertInsightFindingsTx(ctx, tx, tenantID, rows, now); err != nil {
			return err
		}
		if resolve {
			if _, err := s.db.ResolveMissingInsightFindingsTx(ctx, tx, area, keys, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) behaviourDue(tenantID uuid.UUID, now time.Time, force bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && now.Sub(s.lastBehaviour[tenantID]) < BehaviourEvery {
		return false
	}
	s.lastBehaviour[tenantID] = now
	return true
}

// SweepTenant runs every analytics pass for one tenant. force runs the
// behaviour pass even if it ran recently (the console's "run now").
func (s *Service) SweepTenant(ctx context.Context, tenantID uuid.UUID, force bool) (PassResult, error) {
	now := s.now().UTC()
	var res PassResult
	devices, err := s.db.InsightDevices(ctx, tenantID)
	if err != nil {
		return res, err
	}
	byID := map[uuid.UUID]store.InsightDevice{}
	for _, d := range devices {
		byID[d.ID] = d
	}

	if s.behaviourDue(tenantID, now, force) {
		data, err := s.db.BehaviourSince(ctx, tenantID, now.AddDate(0, 0, -BaselineDays))
		if err != nil {
			return res, fmt.Errorf("behaviour: %w", err)
		}
		inds := AnalyseBehaviour(BehaviourInput{Data: data, Devices: byID, Now: now})
		fs := make([]Finding, 0, len(inds))
		for _, in := range inds {
			fs = append(fs, FromIndicator(in))
		}
		if err := s.persist(ctx, tenantID, AreaBehaviour, fs, false, now); err != nil {
			return res, err
		}
		res.Behaviour, res.BehaviourRan = len(fs), true
	}

	since := now.AddDate(0, 0, -PlatformDays)
	var pin PlatformInput
	pin.Now = now
	if pin.Checkins, err = s.db.CheckinsBySiteDay(ctx, tenantID, since, now); err != nil {
		return res, err
	}
	if pin.Refused, err = s.db.RefusedEventsByDay(ctx, tenantID, since, now); err != nil {
		return res, err
	}
	if pin.InstallFailures, err = s.db.InstallFailuresByPackageDay(ctx, tenantID, since, now); err != nil {
		return res, err
	}
	plat := DetectPlatformAnomalies(pin)
	if err := s.persist(ctx, tenantID, AreaPlatform, plat, true, now); err != nil {
		return res, err
	}
	res.Platform = len(plat)

	st, havePatch, err := s.patchState(ctx, tenantID)
	if err != nil {
		s.log.Warn("insights: patch state unavailable; patch parts skipped", "tenant", tenantID, "err", err)
		havePatch = false
	}
	res.PatchPlane = havePatch
	oin := OptimizeInput{Devices: devices, Now: now, HasPatchData: havePatch, Patch: st}
	if havePatch {
		if oin.LastInstall, err = s.db.LastSuccessfulInstalls(ctx, tenantID); err != nil {
			return res, err
		}
	}
	if oin.Relays, err = s.db.RelaySites(ctx, tenantID); err != nil {
		return res, err
	}
	opt := Recommend(oin)
	if err := s.persist(ctx, tenantID, AreaOptimization, opt, true, now); err != nil {
		return res, err
	}
	res.Optimization = len(opt)

	rin := RemediationInput{Devices: byID}
	if havePatch {
		if rin.Priorities, err = s.priorities(ctx, tenantID, st, now); err != nil {
			return res, err
		}
	}
	if rin.USB, err = s.db.UsbExfilCounts(ctx, tenantID, now.AddDate(0, 0, -7)); err != nil {
		return res, err
	}
	if rin.Grants, err = s.db.ActiveExceptionGrants(ctx, tenantID, now); err != nil {
		return res, err
	}
	props := ProposeRemediations(rin)
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, p := range props {
			added, err := s.db.InsertProposalTx(ctx, tx, tenantID, p, now)
			if err != nil {
				return err
			}
			if added {
				res.Proposals++
				// A rule's draft is audited like a person's: it is the
				// start of a change, and the trail should say who began it.
				if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
					TenantID: tenantID, ActorEmail: "system",
					Action: "remediation.propose", TargetType: "remediation_proposal", TargetID: p.DedupeKey,
					Detail: mustJSON(map[string]any{"rule": p.Rule, "action": p.Action, "risk_level": p.RiskLevel,
						"target": p.TargetLabel}),
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}

	alerted, err := s.alert(ctx, tenantID, now)
	res.Alerted = alerted
	return res, err
}

// alert tells operators about platform anomalies nobody was told about.
func (s *Service) alert(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	var claimed []store.InsightFinding
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		claimed, err = s.db.ClaimInsightNotificationsTx(ctx, tx, AreaPlatform, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	if s.notify == nil {
		return len(claimed), nil
	}
	for _, f := range claimed {
		var ex explanation
		_ = json.Unmarshal(f.Explanation, &ex)
		s.notify.Emit(ctx, tenantID, notify.PlatformAnomaly, notify.Payload{
			Title: f.Title, Body: ex.Summary, Link: "/insights?tab=platform",
		})
	}
	return len(claimed), nil
}

// Run sweeps every tenant with live devices each Interval until ctx ends.
func (s *Service) Run(ctx context.Context, tenants func(context.Context) ([]uuid.UUID, error), pass func(error)) {
	tick := time.NewTicker(Interval)
	defer tick.Stop()
	for {
		ids, err := tenants(ctx)
		var first error
		if err == nil {
			for _, t := range ids {
				if ctx.Err() != nil {
					return
				}
				if _, err := s.SweepTenant(ctx, t, false); err != nil {
					s.log.Warn("insights pass failed", "tenant", t, "err", err)
					if first == nil {
						first = err
					}
				}
			}
		} else {
			first = err
		}
		if pass != nil {
			pass(first)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
