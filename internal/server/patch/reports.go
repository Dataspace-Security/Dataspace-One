package patch

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DailyRow is one date's fleet compliance snapshot.
type DailyRow struct {
	Date                time.Time `json:"date"`
	Compliant           int       `json:"compliant"`
	Missing             int       `json:"missing"`
	UpdatesAvailable    int       `json:"updates_available"`
	OutOfSupport        int       `json:"out_of_support"`
	RestartNeeded       int       `json:"restart_needed"`
	Failed              int       `json:"failed"`
	NotCompliant        int       `json:"not_compliant"`
	Offline             int       `json:"offline"`
	InventoryStale      int       `json:"inventory_stale"`
	LostAfterInstall    int       `json:"lost_after_install"`
	WaitingFirstCheckin int       `json:"waiting_first_checkin"`
	Retired             int       `json:"retired"`
	Total               int       `json:"total"`
	CompliancePct       *float64  `json:"compliance_pct"`
}

// --- Public API -------------------------------------------------------------

// GenerateComplianceReport writes a CSV or PDF compliance report.
func (s *Service) GenerateComplianceReport(ctx context.Context, tenantID uuid.UUID, format, group string) (Report, error) {
	st, err := s.PatchState(ctx, tenantID, group)
	if err != nil {
		return Report{}, err
	}
	params := map[string]any{}
	if group != "" {
		params["group"] = group
	}
	if format == "csv" {
		return s.buildReport(ctx, tenantID, "compliance", format, params,
			func(w io.Writer) error { return writeComplianceCSV(w, st.Compliance, st.Devices) })
	}
	return s.buildReport(ctx, tenantID, "compliance", format, params,
		func(w io.Writer) error { return writeCompliancePDF(w, st.Compliance, st.Devices) })
}

// GenerateDeploymentReport writes a CSV report of all targets for a deployment.
func (s *Service) GenerateDeploymentReport(ctx context.Context, tenantID uuid.UUID, deploymentID, format string) (Report, error) {
	_, targets, err := s.GetDeployment(ctx, tenantID, deploymentID)
	if err != nil {
		return Report{}, err
	}
	params := map[string]any{"deployment_id": deploymentID}
	return s.buildTargetReport(ctx, tenantID, "deployment", format, params, targets)
}

// GenerateEndpointReport writes a CSV with one device's patch state.
func (s *Service) GenerateEndpointReport(ctx context.Context, tenantID uuid.UUID, endpointID, format string) (Report, error) {
	st, err := s.PatchState(ctx, tenantID, "")
	if err != nil {
		return Report{}, err
	}
	var ds *DeviceState
	for i := range st.Devices {
		if st.Devices[i].EndpointID == endpointID {
			cp := st.Devices[i]
			ds = &cp
			break
		}
	}
	if ds == nil {
		return Report{}, errf(ErrNotFound, "endpoint %s", endpointID)
	}
	params := map[string]any{"endpoint_id": endpointID}
	return s.buildSingleDeviceReport(ctx, tenantID, "endpoint", format, params, *ds)
}

// GenerateEvidenceReport writes a per-machine evidence CSV for a deployment.
func (s *Service) GenerateEvidenceReport(ctx context.Context, tenantID uuid.UUID, deploymentID, format string) (Report, error) {
	_, targets, err := s.GetDeployment(ctx, tenantID, deploymentID)
	if err != nil {
		return Report{}, err
	}
	params := map[string]any{"deployment_id": deploymentID}
	return s.buildTargetReport(ctx, tenantID, "evidence", format, params, targets)
}

// FleetDailyTrend returns the daily snapshots between from and to (inclusive).
func (s *Service) FleetDailyTrend(ctx context.Context, tenantID uuid.UUID, from, to time.Time) ([]DailyRow, error) {
	fromDate := from.Truncate(24 * time.Hour)
	toDate := to.Truncate(24 * time.Hour)
	var out []DailyRow
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select date, compliant, missing, updates_available, out_of_support, restart_needed,
			       failed, not_compliant, offline, inventory_stale, lost_after_install,
			       waiting_first_checkin, retired, total, compliance_pct
			from patch_fleet_daily
			where tenant_id = $1 and date >= $2 and date <= $3
			order by date asc`, tenantID, fromDate, toDate)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r DailyRow
			if err := rows.Scan(&r.Date, &r.Compliant, &r.Missing, &r.UpdatesAvailable, &r.OutOfSupport,
				&r.RestartNeeded, &r.Failed, &r.NotCompliant, &r.Offline, &r.InventoryStale,
				&r.LostAfterInstall, &r.WaitingFirstCheckin, &r.Retired, &r.Total, &r.CompliancePct); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RecordFleetDaily computes today's snapshot and upserts it. Called from the
// automation pass after every tenant's compliance has been evaluated.
func (s *Service) RecordFleetDaily(ctx context.Context, tenantID uuid.UUID, date time.Time, cs Compliance) error {
	devices, err := s.PatchState(ctx, tenantID, "")
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, d := range devices.Devices {
		counts[d.State]++
	}
	var pct *float64
	if cs.Percent != nil {
		f := float64(*cs.Percent) / 100.0
		pct = &f
	}
	day := date.Truncate(24 * time.Hour)
	return s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_fleet_daily
			    (tenant_id, date, compliant, missing, updates_available, out_of_support,
			     restart_needed, failed, not_compliant, offline, inventory_stale,
			     lost_after_install, waiting_first_checkin, retired, total, compliance_pct)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
			on conflict (tenant_id, date) do update set
			    compliant = excluded.compliant,
			    missing = excluded.missing,
			    updates_available = excluded.updates_available,
			    out_of_support = excluded.out_of_support,
			    restart_needed = excluded.restart_needed,
			    failed = excluded.failed,
			    not_compliant = excluded.not_compliant,
			    offline = excluded.offline,
			    inventory_stale = excluded.inventory_stale,
			    lost_after_install = excluded.lost_after_install,
			    waiting_first_checkin = excluded.waiting_first_checkin,
			    retired = excluded.retired,
			    total = excluded.total,
			    compliance_pct = excluded.compliance_pct`,
			tenantID, day, counts["compliant"], counts["missing"], counts["updates_available"],
			counts["out_of_support"], counts["restart_needed"], counts["failed"], counts["not_compliant"],
			counts["offline"], counts["inventory_stale"], counts["lost_after_install"],
			counts["waiting_first_checkin"], counts["retired"], cs.Total, pct)
		return err
	})
}

// --- Internal writers -------------------------------------------------------

type reportBody func(io.Writer) error

func (s *Service) buildDeviceStateReport(ctx context.Context, tenantID uuid.UUID, kind, format string, params map[string]any, csvFn, pdfFn reportBody) (Report, error) {
	if format == "csv" {
		return s.buildReport(ctx, tenantID, kind, format, params, csvFn)
	}
	return s.buildReport(ctx, tenantID, kind, format, params, pdfFn)
}

func (s *Service) buildTargetReport(ctx context.Context, tenantID uuid.UUID, kind, format string, params map[string]any, targets []Target) (Report, error) {
	if format == "csv" {
		return s.buildReport(ctx, tenantID, kind, format, params, func(w io.Writer) error { return writeTargetsCSV(w, targets) })
	}
	return s.buildReport(ctx, tenantID, kind, format, params, func(w io.Writer) error { return writeTargetsPDF(w, targets) })
}

func (s *Service) buildSingleDeviceReport(ctx context.Context, tenantID uuid.UUID, kind, format string, params map[string]any, ds DeviceState) (Report, error) {
	if format == "csv" {
		return s.buildReport(ctx, tenantID, kind, format, params, func(w io.Writer) error { return writeSingleDeviceCSV(w, ds) })
	}
	return s.buildReport(ctx, tenantID, kind, format, params, func(w io.Writer) error { return writeSingleDevicePDF(w, ds) })
}

func (s *Service) buildReport(ctx context.Context, tenantID uuid.UUID, kind, format string, params map[string]any, body reportBody) (Report, error) {
	var buf strings.Builder
	if err := body(&buf); err != nil {
		return Report{}, err
	}
	data := []byte(buf.String())
	sha := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := s.recordReport(ctx, tenantID, kind, format, data, sha, params); err != nil {
		return Report{}, err
	}
	return Report{Kind: kind, Format: format, File: data, SHA256: sha, Size: int64(len(data)), ExpiresAt: s.now().Add(24 * time.Hour)}, nil
}

func (s *Service) recordReport(ctx context.Context, tenantID uuid.UUID, kind, format string, body []byte, sha string, params map[string]any) error {
	actor := "system"
	if p, err := tenancy.FromContext(ctx); err == nil {
		actor = "user:" + p.Email
	}
	if err := s.audit(ctx, nil, tenantID, ev{
		Actor: actor, Action: fmt.Sprintf("patch.report.%s", kind),
		ObjectType: "patch_report", ObjectID: kind,
		Details: map[string]any{"format": format, "file_sha256": sha, "file_size": len(body), "params": params},
	}); err != nil {
		return err
	}
	return s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_reports (tenant_id, kind, format, params, file_sha256, file_size, generated_by, generated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8)`,
			tenantID, kind, format, params, sha, len(body), actor, s.now())
		return err
	})
}

// --- CSV writers ------------------------------------------------------------

func writeComplianceCSV(w io.Writer, comp Compliance, devices []DeviceState) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Metric", "Value"}); err != nil {
		return err
	}
	_ = cw.Write([]string{"Generated at", comp.ComputedAt.UTC().Format(time.RFC3339)})
	_ = cw.Write([]string{"Group", comp.Group})
	if comp.Percent != nil {
		_ = cw.Write([]string{"Compliance %", fmt.Sprintf("%d", *comp.Percent)})
	}
	_ = cw.Write([]string{"Total endpoints", fmt.Sprintf("%d", comp.Total)})
	_ = cw.Write([]string{"Compliant", fmt.Sprintf("%d", comp.Compliant)})
	_ = cw.Write([]string{"Missing", fmt.Sprintf("%d", comp.Missing)})
	_ = cw.Write([]string{"Unknown", fmt.Sprintf("%d", comp.Unknown)})
	_ = cw.Write([]string{"Not reporting", fmt.Sprintf("%d", comp.NotReporting)})
	_ = cw.Write([]string{"Excepted", fmt.Sprintf("%d", comp.Excepted)})
	_ = cw.Write([]string{"Approved packages", fmt.Sprintf("%d", comp.ApprovedPackages)})
	_ = cw.Write([]string{"KEV outstanding", fmt.Sprintf("%d", comp.KEVOutstanding)})
	_ = cw.Write([]string{"Reboot pending", fmt.Sprintf("%d", comp.RebootPending)})
	_ = cw.Write([]string{"Freshness hours", fmt.Sprintf("%d", comp.FreshnessHours)})
	_ = cw.Write([]string{""})
	_ = cw.Write([]string{"Endpoint ID", "Hostname", "OS", "Groups", "State", "Reason", "Missing patches", "Excepted patches", "Inventory at", "Last seen"})
	for _, d := range devices {
		_ = cw.Write([]string{
			d.EndpointID, d.Hostname, d.OS, strings.Join(d.Groups, ";"), d.State, d.Reason,
			strings.Join(d.Missing, ";"), strings.Join(d.Excepted, ";"), d.InventoryAt, d.LastSeen,
		})
	}
	cw.Flush()
	return cw.Error()
}

func writeTargetsCSV(w io.Writer, targets []Target) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Deployment", "Package", "Endpoint ID", "Hostname", "Ring", "State", "Attempts", "Detail", "Exit code", "Health", "Operation", "Updated at", "Evidence", "Assigned at", "Staged at", "Deferred until", "Defer count", "Trigger", "Trigger by", "Bytes done", "Bytes total", "Overdue"})
	for _, t := range targets {
		_ = cw.Write([]string{
			t.DeploymentID, t.PackageID, t.EndpointID, t.Hostname, fmt.Sprintf("%d", t.Ring), t.State,
			fmt.Sprintf("%d", t.Attempts), t.Detail, fmt.Sprintf("%d", t.ExitCode), t.Health, t.Operation,
			t.UpdatedAt, t.Evidence, t.AssignedAt, t.StagedAt, t.DeferredUntil, fmt.Sprintf("%d", t.DeferCount),
			t.Trigger, t.TriggerBy, fmt.Sprintf("%d", t.BytesDone), fmt.Sprintf("%d", t.BytesTotal),
			fmt.Sprintf("%v", t.Overdue),
		})
	}
	cw.Flush()
	return cw.Error()
}

func writeSingleDeviceCSV(w io.Writer, ds DeviceState) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Field", "Value"})
	_ = cw.Write([]string{"Endpoint ID", ds.EndpointID})
	_ = cw.Write([]string{"Hostname", ds.Hostname})
	_ = cw.Write([]string{"OS", ds.OS})
	_ = cw.Write([]string{"Groups", strings.Join(ds.Groups, ";")})
	_ = cw.Write([]string{"State", ds.State})
	_ = cw.Write([]string{"Reason", ds.Reason})
	_ = cw.Write([]string{"Missing patches", strings.Join(ds.Missing, ";")})
	_ = cw.Write([]string{"Excepted patches", strings.Join(ds.Excepted, ";")})
	_ = cw.Write([]string{"Inventory at", ds.InventoryAt})
	_ = cw.Write([]string{"Last seen", ds.LastSeen})
	_ = cw.Write([]string{"Reboot pending", fmt.Sprintf("%v", ds.RebootPending)})
	_ = cw.Write([]string{"Reboot pending since", ds.RebootPendingSince})
	_ = cw.Write([]string{"Reboot deferrals", fmt.Sprintf("%d", ds.RebootDeferrals)})
	_ = cw.Write([]string{"Fleet ring", fmt.Sprintf("%d", ds.FleetRing)})
	_ = cw.Write([]string{""})
	_ = cw.Write([]string{"Package ID", "Status"})
	for _, pid := range ds.Missing {
		_ = cw.Write([]string{pid, "missing approved patch"})
	}
	for _, pid := range ds.Excepted {
		_ = cw.Write([]string{pid, "covered by compensating control"})
	}
	cw.Flush()
	return cw.Error()
}

// --- PDF writers (text-based, self-contained) --------------------------------

func writeCompliancePDF(w io.Writer, comp Compliance, devices []DeviceState) error {
	var b strings.Builder
	fmt.Fprintf(&b, "DSS ONE Patch Compliance Report\n\n")
	fmt.Fprintf(&b, "Generated: %s\n", comp.ComputedAt.UTC().Format(time.RFC3339))
	if comp.Group != "" {
		fmt.Fprintf(&b, "Group: %s\n", comp.Group)
	}
	if comp.Percent != nil {
		fmt.Fprintf(&b, "Compliance: %d%%\n", *comp.Percent)
	}
	fmt.Fprintf(&b, "Total: %d  Compliant: %d  Missing: %d  Unknown: %d\n", comp.Total, comp.Compliant, comp.Missing, comp.Unknown)
	fmt.Fprintf(&b, "Not reporting: %d  Excepted: %d  KEV outstanding: %d  Reboot pending: %d\n", comp.NotReporting, comp.Excepted, comp.KEVOutstanding, comp.RebootPending)
	fmt.Fprintf(&b, "Freshness: %dh\n\n", comp.FreshnessHours)
	fmt.Fprintf(&b, "Endpoints\n")
	for _, d := range devices {
		fmt.Fprintf(&b, "%s | %s | %s | %s | %s\n", d.EndpointID, d.Hostname, d.OS, d.State, d.Reason)
	}
	return writePDF(w, "Patch Compliance Report", b.String())
}

func writeTargetsPDF(w io.Writer, targets []Target) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Deployment Targets Report\n\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "%s | %s | %s | Ring:%d | %s | Health:%s\n", t.EndpointID, t.Hostname, t.PackageID, t.Ring, t.State, t.Health)
	}
	return writePDF(w, "Deployment Targets", b.String())
}

func writeSingleDevicePDF(w io.Writer, ds DeviceState) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Endpoint Report: %s (%s)\n\n", ds.Hostname, ds.EndpointID)
	fmt.Fprintf(&b, "OS: %s  State: %s  Reason: %s\n", ds.OS, ds.State, ds.Reason)
	fmt.Fprintf(&b, "Missing: %s\n", strings.Join(ds.Missing, ", "))
	fmt.Fprintf(&b, "Excepted: %s\n", strings.Join(ds.Excepted, ", "))
	return writePDF(w, fmt.Sprintf("Endpoint %s", ds.Hostname), b.String())
}

// writePDF emits a minimal PDF-1.4 document with title and body lines.
func writePDF(w io.Writer, title, body string) error {
	content := fmt.Sprintf("(%s) Tj\n0 -18 Td\n", escapePDF(title))
	for _, line := range strings.Split(body, "\n") {
		if line == "" {
			content += "() Tj\n0 -14 Td\n"
		} else {
			content += fmt.Sprintf("(%s) Tj\n0 -14 Td\n", escapePDF(line))
		}
	}
	hdr := "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]\n   /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>\n>>\nendobj\n"
	bodyObj := fmt.Sprintf("4 0 obj\n<< /Length %d >>\nstream\n", len(content)) + content + "ET\nendstream\nendobj\n"
	fontObj := "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
	totalLen := len(hdr) + len(bodyObj) + len(fontObj)
	xrefStart := totalLen
	xref := fmt.Sprintf("xref\n0 6\n0000000000 65535 f \n%010d 65535 f \n%010d 65535 f \n%010d 65535 f \n%010d 65535 f \n%010d 65535 f \ntrailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len("%PDF-1.4\n"),
		len("%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"),
		len("%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"),
		xrefStart-20, xrefStart+6, xrefStart)
	full := hdr + bodyObj + fontObj + xref
	_, err := w.Write([]byte(full))
	return err
}

func escapePDF(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "(", `\(`)
	s = strings.ReplaceAll(s, ")", `\)`)
	return s
}
