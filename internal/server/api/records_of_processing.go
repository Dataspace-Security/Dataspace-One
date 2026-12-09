package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Records of processing (PRD 38, DPDP): the employee-monitoring record a
// workspace keeps of what it processes about its people, generated from
// what the workspace has actually configured -- never typed in, so it
// cannot drift from the product's behaviour.
//
//	GET /api/v1/privacy/records-of-processing              JSON
//	GET /api/v1/privacy/records-of-processing?format=csv   CSV, audited
//
// Read-only. Any member may read it: it describes the workspace's own
// settings, and every row names where in the console that setting lives.

// RecordOfProcessing is the generated record.
type RecordOfProcessing struct {
	GeneratedAt time.Time `json:"generated_at"`
	Workspace   string    `json:"workspace"`
	// Purpose and DataSubjects are the product's, fixed: what DSS ONE is for
	// and whom it observes.
	Purpose      string `json:"purpose"`
	DataSubjects string `json:"data_subjects"`

	Monitoring   recordMonitoring `json:"monitoring"`
	Evidence     recordEvidence   `json:"evidence"`
	Retention    recordRetention  `json:"retention"`
	Identity     recordIdentity   `json:"identity"`
	Exclusions   recordExclusions `json:"exclusions"`
	Transparency recordNotice     `json:"transparency"`
}

type recordMonitoring struct {
	// Channels are the data-movement paths at least one enabled policy can
	// act on. EveryChannel is true when some enabled policy names none, so
	// it applies to every channel the agent reports.
	Channels        []string `json:"channels"`
	EveryChannel    bool     `json:"every_channel"`
	EnabledPolicies int      `json:"enabled_policies"`
	ManagedDevices  int      `json:"managed_devices"`
	// DataCategories are what the agent records about an operation.
	DataCategories []string `json:"data_categories"`
}

type recordEvidence struct {
	// Modes counts enabled policies by the evidence they keep: none, hash,
	// redacted.
	Modes map[string]int `json:"modes"`
	// AITranscripts says prompt and response text is kept for AI events.
	AITranscripts bool `json:"ai_transcripts"`
	// EvidenceViewers are the members granted "view match evidence".
	EvidenceViewers []string `json:"evidence_viewers"`
}

type recordRetention struct {
	EventDays    int  `json:"event_days"`
	EvidenceDays int  `json:"evidence_days"`
	IncidentDays int  `json:"incident_days"`
	LakeDays     int  `json:"lake_days"`
	Default      bool `json:"is_default"`
}

type recordIdentity struct {
	Pseudonymised     bool `json:"pseudonymised"`
	RevealNeedsTwo    bool `json:"reveal_needs_two_people"`
	RevealWindowHours int  `json:"reveal_window_hours,omitempty"`
	// WhoCanReveal are the members who may ask for or approve a reveal
	// (incident.triage). Under four-eyes any two different ones are needed.
	WhoCanReveal []string `json:"who_can_reveal"`
	// SeeNamesDirectly are members whose role shows real names without a
	// reveal (people.identify); empty under four-eyes, where it shows none.
	SeeNamesDirectly []string `json:"see_names_directly"`
}

type recordExclusions struct {
	Paths   []string            `json:"paths"`
	Hosts   []string            `json:"hosts"`
	Windows []policy.TimeWindow `json:"windows"`
}

type recordNotice struct {
	NoticePublished bool   `json:"notice_published"`
	Contact         string `json:"contact,omitempty"`
}

// recordDataCategories is what an event holds, from protocol.Event: fixed
// by the product, listed so the record is complete.
var recordDataCategories = []string{
	"user account name", "device name and identifier", "time of the operation",
	"channel and operation (copy, upload, print...)", "file path, size and content hash",
	"destination (device, site, recipient domain)", "what was detected (detector names and counts)",
	"policy decision and any justification the person gave",
}

func (s *Server) recordOfProcessing(r *http.Request, tenantID uuid.UUID) (RecordOfProcessing, error) {
	ctx := r.Context()
	rec := RecordOfProcessing{
		GeneratedAt: time.Now().UTC(),
		Purpose: "Preventing the loss of personal and confidential data from company devices, " +
			"and keeping those devices patched and secure.",
		DataSubjects: "Employees and contractors who use devices managed by this workspace.",
	}
	if t, err := s.db.GetTenant(ctx, tenantID); err == nil {
		rec.Workspace = t.Name
	}

	// Monitoring: what the enabled policies can act on.
	policies, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return rec, err
	}
	rec.Monitoring.EnabledPolicies = len(policies)
	rec.Evidence.Modes = map[string]int{}
	channels := map[string]bool{}
	for _, p := range policies {
		var doc struct {
			Match  policy.Condition `json:"match"`
			Action policy.Action    `json:"action"`
		}
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			continue
		}
		reaches := 0
		for ch := range validPolicyChannels {
			if conditionCanReachChannel(doc.Match, ch) {
				channels[string(ch)] = true
				reaches++
			}
		}
		if reaches == len(validPolicyChannels) {
			rec.Monitoring.EveryChannel = true
		}
		mode := string(doc.Action.CaptureEvidence)
		if mode == "" {
			mode = string(policy.EvidenceNone)
		}
		rec.Evidence.Modes[mode]++
	}
	rec.Monitoring.Channels = sortedKeys(channels)
	if devices, err := s.db.ListDevices(ctx, tenantID); err == nil {
		rec.Monitoring.ManagedDevices = len(devices)
	}
	rec.Monitoring.DataCategories = recordDataCategories
	if rec.Evidence.AITranscripts, err = s.db.AITranscript(ctx, tenantID); err != nil {
		return rec, err
	}

	// Retention, as the sweeper applies it.
	ret, err := s.db.RetentionSettingsFor(ctx, tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		ret = retention.Defaults
	} else if err != nil {
		return rec, err
	}
	rec.Retention = recordRetention{EventDays: ret.EventDays, EvidenceDays: ret.EvidenceDays,
		IncidentDays: ret.IncidentDays, LakeDays: ret.LakeDays, Default: ret.Default}

	// Identity: pseudonyms, four-eyes, and who holds which right.
	privacy, err := s.db.PrivacySettings(ctx, tenantID)
	if err != nil {
		return rec, err
	}
	rec.Identity.Pseudonymised = privacy.PseudonymiseUsers
	rec.Identity.RevealNeedsTwo = privacy.FourEyes()
	if privacy.FourEyes() {
		rec.Identity.RevealWindowHours = privacy.RevealWindowHours
	}
	members, err := s.db.ListMembers(ctx, tenantID, false)
	if err != nil {
		return rec, err
	}
	rec.Identity.WhoCanReveal, rec.Identity.SeeNamesDirectly, rec.Evidence.EvidenceViewers = []string{}, []string{}, []string{}
	for _, m := range members {
		if m.Disabled {
			continue
		}
		custom, err := s.db.UserCustomPermissions(ctx, tenantID, m.ID)
		if err != nil {
			return rec, err
		}
		set := rbac.Effective(m.Role, custom, false)
		if set.Has(rbac.IncidentTriage) {
			rec.Identity.WhoCanReveal = append(rec.Identity.WhoCanReveal, m.Email)
		}
		if privacy.PseudonymiseUsers && !privacy.FourEyes() && set.Has(rbac.PeopleIdentify) {
			rec.Identity.SeeNamesDirectly = append(rec.Identity.SeeNamesDirectly, m.Email)
		}
		if m.MayViewEvidence {
			rec.Evidence.EvidenceViewers = append(rec.Evidence.EvidenceViewers, m.Email)
		}
	}

	scope, err := s.db.MonitoringExclusions(ctx, tenantID)
	if err != nil {
		return rec, err
	}
	rec.Exclusions = recordExclusions{Paths: nonNil(scope.Paths), Hosts: nonNil(scope.Hosts), Windows: scope.Windows}
	if rec.Exclusions.Windows == nil {
		rec.Exclusions.Windows = []policy.TimeWindow{}
	}

	if notice, err := s.db.NoticeSettingsFor(ctx, tenantID); err == nil {
		rec.Transparency = recordNotice{NoticePublished: notice.Published, Contact: notice.ContactEmail}
	}
	return rec, nil
}

func (s *Server) handleRecordsOfProcessing(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rec, err := s.recordOfProcessing(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch r.URL.Query().Get("format") {
	case "", "json":
		writeJSON(w, r, http.StatusOK, rec)
	case "csv":
		s.auditOn(r, p, "privacy.records_of_processing.export", "tenant", p.TenantID.String(),
			map[string]any{"format": "csv"})
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(
			`attachment; filename="records-of-processing-%s.csv"`, rec.GeneratedAt.Format("2006-01-02")))
		cw := csv.NewWriter(w)
		for _, row := range rec.rows() {
			_ = cw.Write(row)
		}
		cw.Flush()
	default:
		writeError(w, r, http.StatusBadRequest, "format is json or csv")
	}
}

// rows is the record as Section, Item, Value lines, the shape a register
// of processing is usually kept in.
func (rec RecordOfProcessing) rows() [][]string {
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	list := func(xs []string) string {
		if len(xs) == 0 {
			return "none"
		}
		return strings.Join(xs, "; ")
	}
	channels := list(rec.Monitoring.Channels)
	if rec.Monitoring.EveryChannel {
		channels = "every channel the agent reports"
	}
	var modes []string
	for _, k := range sortedKeys(boolKeys(rec.Evidence.Modes)) {
		modes = append(modes, k+": "+strconv.Itoa(rec.Evidence.Modes[k]))
	}
	var windows []string
	for _, w := range rec.Exclusions.Windows {
		days := "every day"
		if len(w.Days) > 0 {
			days = strings.Join(w.Days, ",")
		}
		windows = append(windows, days+" "+w.Start+"-"+w.End)
	}
	reveal := "one member opening a case"
	if rec.Identity.RevealNeedsTwo {
		reveal = "two different members (request and approval), shown for " +
			strconv.Itoa(rec.Identity.RevealWindowHours) + " hours"
	}
	return [][]string{
		{"Section", "Item", "Value"},
		{"Controller", "Workspace", rec.Workspace},
		{"Controller", "Generated at", rec.GeneratedAt.Format(time.RFC3339)},
		{"Processing", "Purpose", rec.Purpose},
		{"Processing", "Data subjects", rec.DataSubjects},
		{"Processing", "Data recorded", list(rec.Monitoring.DataCategories)},
		{"Monitoring", "Channels monitored", channels},
		{"Monitoring", "Enabled policies", strconv.Itoa(rec.Monitoring.EnabledPolicies)},
		{"Monitoring", "Managed devices", strconv.Itoa(rec.Monitoring.ManagedDevices)},
		{"Evidence", "Evidence kept, by policy count", list(modes)},
		{"Evidence", "AI prompt and response text kept", yes(rec.Evidence.AITranscripts)},
		{"Evidence", "Members who may view evidence", list(rec.Evidence.EvidenceViewers)},
		{"Retention", "Events (days)", strconv.Itoa(rec.Retention.EventDays)},
		{"Retention", "Evidence (days)", strconv.Itoa(rec.Retention.EvidenceDays)},
		{"Retention", "Incidents (days)", strconv.Itoa(rec.Retention.IncidentDays)},
		{"Retention", "Log lake (days)", strconv.Itoa(rec.Retention.LakeDays)},
		{"Identity", "Names shown as pseudonyms", yes(rec.Identity.Pseudonymised)},
		{"Identity", "Revealing a name takes", reveal},
		{"Identity", "Members who may ask for or approve a reveal", list(rec.Identity.WhoCanReveal)},
		{"Identity", "Members who see names without a reveal", list(rec.Identity.SeeNamesDirectly)},
		{"Not monitored", "Folders", list(rec.Exclusions.Paths)},
		{"Not monitored", "Sites", list(rec.Exclusions.Hosts)},
		{"Not monitored", "Times (device-local)", list(windows)},
		{"Transparency", "Employee notice published", yes(rec.Transparency.NoticePublished)},
		{"Transparency", "Contact for questions and requests", rec.Transparency.Contact},
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func boolKeys(m map[string]int) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
