package compliance

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// CERT-In incident reporting (PRD 49, India readiness). The CERT-In
// directions of 28 April 2022 (section 70B(6) of the IT Act) require a
// reportable cyber incident to be reported to CERT-In within six hours of
// noticing it, in the format CERT-In publishes. This builds that report's
// fields from what the product recorded: the facts it knows are filled in,
// everything it cannot know (the point of contact, the organisation's
// sector, whether the incident is reportable at all) is marked
// "[TO COMPLETE]". It is a draft for the organisation's designated point of
// contact, not a submission and not legal advice.

// CERTInReportingWindow is the six hours from noticing to reporting.
const CERTInReportingWindow = 6 * time.Hour

// CERTInToComplete marks a field the product cannot fill.
const CERTInToComplete = "[TO COMPLETE]"

// CERTInReport holds the fields of CERT-In's incident reporting form.
type CERTInReport struct {
	Notice string `json:"notice"`

	// 1. Reporting organisation and point of contact.
	Organisation        string `json:"organisation"`
	Sector              string `json:"sector"`
	ContactName         string `json:"contact_name"`
	ContactDesignation  string `json:"contact_designation"`
	ContactPhone        string `json:"contact_phone"`
	ContactEmail        string `json:"contact_email"`
	OrganisationAddress string `json:"organisation_address"`

	// 2. Timing. NoticedAt is when this product opened the incident; the
	// six-hour clock runs from when the organisation noticed it, which is
	// usually that moment and never earlier.
	OccurredAt       time.Time `json:"occurred_at"`
	NoticedAt        time.Time `json:"noticed_at"`
	ReportDueBy      time.Time `json:"report_due_by"`
	HoursLeft        float64   `json:"hours_left"`
	ReportingOverdue bool      `json:"reporting_overdue"`

	// 3. The incident.
	IncidentReference string   `json:"incident_reference"`
	IncidentType      string   `json:"incident_type"`
	IncidentTypeNote  string   `json:"incident_type_note"`
	Severity          string   `json:"severity"`
	Status            string   `json:"status"`
	Description       string   `json:"description"`
	Symptoms          []string `json:"symptoms"`
	DataCategories    []string `json:"data_categories"`
	EventCount        int      `json:"event_count"`

	// 4. Affected systems.
	AffectedSystems []CERTInSystem `json:"affected_systems"`

	// 5. Response.
	ActionsTaken         []string  `json:"actions_taken"`
	ReportedToOthers     string    `json:"reported_to_other_agencies"`
	AdditionalInfo       string    `json:"additional_information"`
	GeneratedAt          time.Time `json:"generated_at"`
	LogsRetainedDays     int       `json:"logs_retained_days"`
	LogRetentionMeets180 bool      `json:"log_retention_meets_180_days"`
}

// CERTInSystem is one affected system.
type CERTInSystem struct {
	Hostname  string `json:"hostname"`
	DeviceID  string `json:"device_id"`
	OS        string `json:"os"`
	IPAddress string `json:"ip_address"`
	Location  string `json:"location"`
}

// certInTypeFor suggests a CERT-In Annexure I category for a DLP incident.
// A DLP incident is most often a data leak; the organisation confirms.
func certInTypeFor(inc store.Incident) (string, string) {
	switch strings.ToLower(inc.Channel) {
	case "", "endpoint", "discovery":
		return "Unauthorised access of IT systems/data", "suggested from the incident's channel; confirm against CERT-In Annexure I"
	}
	return "Data Leak", "suggested: sensitive data was observed leaving through the " + inc.Channel +
		" channel; use \"Data Breach\" if it was confirmed to reach an unauthorised party (CERT-In Annexure I)"
}

// BuildCERTInReport fills the report from an incident and its events.
// logDays is the shortest retention of the logs CERT-In can ask for (the
// event and log-lake windows; the audit log is never purged).
func BuildCERTInReport(tenant store.Tenant, inc store.Incident, hostname, osName string, events []store.Event, actions []string, logDays int, now time.Time) CERTInReport {
	typ, note := certInTypeFor(inc)
	r := CERTInReport{
		Notice: "Draft for the organisation's CERT-In point of contact. Report within six hours of noticing the incident " +
			"(CERT-In directions, 28 April 2022) at incident@cert-in.org.in or through CERT-In's reporting portal. " +
			"Complete every " + CERTInToComplete + " field; this product records what its telemetry observed and does not decide whether the incident is reportable.",
		Organisation: tenant.Name, Sector: CERTInToComplete,
		ContactName: CERTInToComplete, ContactDesignation: CERTInToComplete, ContactPhone: CERTInToComplete,
		ContactEmail: CERTInToComplete, OrganisationAddress: CERTInToComplete,
		OccurredAt: inc.FirstSeen.UTC(), NoticedAt: inc.FirstSeen.UTC(),
		IncidentReference: fmt.Sprintf("INC-%d (%s)", inc.Number, inc.ID), IncidentType: typ, IncidentTypeNote: note,
		Severity: inc.Severity, Status: inc.Status, EventCount: inc.EventCount,
		ReportedToOthers: CERTInToComplete, GeneratedAt: now.UTC(),
		LogsRetainedDays: logDays, LogRetentionMeets180: logDays >= 180,
	}
	r.ReportDueBy = r.NoticedAt.Add(CERTInReportingWindow)
	r.HoursLeft = float64(int(r.ReportDueBy.Sub(now).Hours()*10)) / 10
	r.ReportingOverdue = now.After(r.ReportDueBy)

	labels, detectors := map[string]bool{}, map[string]int{}
	for _, ev := range events {
		if ev.Label != "" {
			labels[ev.Label] = true
		}
		for d, n := range decodeStoredMatches(ev.Matches) {
			detectors[d] += n
		}
	}
	for d, n := range detectors {
		r.Symptoms = append(r.Symptoms, fmt.Sprintf("%d match(es) of %s", n, d))
		r.DataCategories = append(r.DataCategories, d)
	}
	for l := range labels {
		r.DataCategories = append(r.DataCategories, "label: "+l)
	}
	sort.Strings(r.Symptoms)
	sort.Strings(r.DataCategories)
	if r.Symptoms == nil {
		r.Symptoms = []string{}
	}
	if r.DataCategories == nil {
		r.DataCategories = []string{}
	}
	channel := inc.Channel
	if channel == "" {
		channel = "an unrecorded channel"
	}
	r.Description = fmt.Sprintf("Data loss prevention incident: %d event(s) between %s and %s through %s, severity %s.",
		inc.EventCount, inc.FirstSeen.UTC().Format(time.RFC3339), inc.LastSeen.UTC().Format(time.RFC3339), channel, inc.Severity)
	if inc.DeviceID != nil {
		r.AffectedSystems = []CERTInSystem{{Hostname: hostname, DeviceID: inc.DeviceID.String(), OS: osName,
			IPAddress: CERTInToComplete, Location: CERTInToComplete}}
	} else {
		r.AffectedSystems = []CERTInSystem{}
	}
	r.ActionsTaken = append([]string{}, actions...)
	if len(r.ActionsTaken) == 0 {
		r.ActionsTaken = []string{CERTInToComplete}
	}
	r.AdditionalInfo = CERTInToComplete
	return r
}

// WriteCERTInText renders the report as text for e-mail.
func WriteCERTInText(w io.Writer, r CERTInReport) error {
	e := &errWriter{w: w}
	e.printf("CERT-IN INCIDENT REPORT -- DRAFT\n%s\n\n", r.Notice)
	e.printf("1. ORGANISATION AND POINT OF CONTACT\n")
	e.printf("Organisation:      %s\nSector:            %s\nContact name:      %s\nDesignation:       %s\nPhone:             %s\nE-mail:            %s\nAddress:           %s\n\n",
		r.Organisation, r.Sector, r.ContactName, r.ContactDesignation, r.ContactPhone, r.ContactEmail, r.OrganisationAddress)
	e.printf("2. TIMING\n")
	e.printf("Occurred (first event): %s\nNoticed:                %s\nReport due by:          %s", r.OccurredAt.Format(time.RFC1123), r.NoticedAt.Format(time.RFC1123), r.ReportDueBy.Format(time.RFC1123))
	if r.ReportingOverdue {
		e.printf(" (OVERDUE)\n\n")
	} else {
		e.printf(" (%.1f hours left)\n\n", r.HoursLeft)
	}
	e.printf("3. INCIDENT\nReference:   %s\nType:        %s\n             (%s)\nSeverity:    %s\nStatus:      %s\nDescription: %s\n",
		r.IncidentReference, r.IncidentType, r.IncidentTypeNote, r.Severity, r.Status, r.Description)
	e.printf("Symptoms:\n")
	for _, s := range r.Symptoms {
		e.printf("  - %s\n", s)
	}
	e.printf("\n4. AFFECTED SYSTEMS\n")
	if len(r.AffectedSystems) == 0 {
		e.printf("  none recorded\n")
	}
	for _, s := range r.AffectedSystems {
		e.printf("  %s (device %s), OS %s, IP %s, location %s\n", s.Hostname, s.DeviceID, s.OS, s.IPAddress, s.Location)
	}
	e.printf("\n5. RESPONSE\nActions taken:\n")
	for _, a := range r.ActionsTaken {
		e.printf("  - %s\n", a)
	}
	e.printf("Reported to other agencies: %s\nAdditional information:     %s\n\n", r.ReportedToOthers, r.AdditionalInfo)
	e.printf("Logs retained for %d days (CERT-In asks for 180 days of logs within Indian jurisdiction): %s\n",
		r.LogsRetainedDays, map[bool]string{true: "meets 180 days", false: "BELOW 180 DAYS"}[r.LogRetentionMeets180])
	e.printf("Generated %s by DSS ONE.\n", r.GeneratedAt.Format(time.RFC1123))
	return e.err
}
