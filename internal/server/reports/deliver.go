package reports

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Produced files, schedules and share links. All three reuse the report-pack
// mechanisms (internal/server/reportpack): the cadences and their run
// times, the claim that makes a run happen once across replicas, the
// deployment signature on every file, the hashed expiring link token and
// the email shapes. Only what a saved report has that a pack does not (a
// format choice, a comparison) is new.

// LinkPath is where a report link is redeemed, under the console's address.
const LinkPath = "/public/reports/"

// MaxLinkDays is the longest a share link lives, as for a report pack.
const MaxLinkDays = 30

// DefinitionOf reads a saved report's definition.
func DefinitionOf(r store.SavedReport) (Definition, error) {
	def := Definition{Title: r.Name, Description: r.Description}
	if r.Kind == "builtin" {
		def.BuiltinID = r.BuiltinID
		return def, nil
	}
	if err := json.Unmarshal(r.Spec, &def.Custom); err != nil {
		return Definition{}, invalid("the saved report's definition cannot be read")
	}
	return def, nil
}

// ProduceRequest is one file to make from a saved report.
type ProduceRequest struct {
	TenantID   uuid.UUID
	Report     store.SavedReport
	Period     Period
	Compare    bool
	Format     string
	Trigger    string
	ScheduleID *uuid.UUID
	By         *uuid.UUID
	ByLabel    string
}

// Produce runs a saved report, renders it, signs the exact bytes and keeps
// them, so whatever is emailed or linked is that file and nothing else.
func (s *Service) Produce(ctx context.Context, req ProduceRequest) (store.SavedReportRun, Output, error) {
	if !ValidFormat(req.Format) {
		return store.SavedReportRun{}, Output{}, invalid("format must be csv, xlsx or pdf")
	}
	def, err := DefinitionOf(req.Report)
	if err != nil {
		return store.SavedReportRun{}, Output{}, err
	}
	out, err := s.Run(ctx, req.TenantID, def, req.Period, req.Compare)
	if err != nil {
		return store.SavedReportRun{}, Output{}, err
	}
	file, err := s.RenderFile(ctx, req.TenantID, out, req.Format, req.ByLabel)
	if err != nil {
		return store.SavedReportRun{}, Output{}, err
	}
	sum := sha256.Sum256(file)
	var sig []byte
	var keyID string
	if s.signer != nil {
		if sig, keyID, err = s.signer.SignFile(file); err != nil {
			return store.SavedReportRun{}, Output{}, fmt.Errorf("reports: sign: %w", err)
		}
	}
	run, err := s.db.InsertSavedReportRun(ctx, store.SavedReportRun{
		TenantID: req.TenantID, ReportID: req.Report.ID, ScheduleID: req.ScheduleID, ReportName: req.Report.Name,
		Format: req.Format, Trigger: req.Trigger, PeriodFrom: req.Period.From, PeriodTo: req.Period.To,
		File: file, SHA256: sum[:], Signature: sig, SignerKeyID: keyID, Rows: out.Rows(),
		GeneratedAt: out.GeneratedAt, GeneratedBy: req.By,
	})
	if err != nil {
		return store.SavedReportRun{}, Output{}, err
	}
	return run, out, nil
}

// RenderFile renders a run with the workspace's name on it.
func (s *Service) RenderFile(ctx context.Context, tenantID uuid.UUID, out Output, format, byLabel string) ([]byte, error) {
	meta := RenderMeta{GeneratedBy: byLabel}
	if t, err := s.db.GetTenant(ctx, tenantID); err == nil {
		meta.WorkspaceName = t.Name
	}
	return Render(out, format, meta)
}

// RunFilename is the download name of a produced file.
func RunFilename(r store.SavedReportRun) string {
	return Filename(r.ReportName, PeriodOut{From: r.PeriodFrom.Format(time.DateOnly), To: r.PeriodTo.Format(time.DateOnly)}, r.Format)
}

// --- Schedules -----------------------------------------------------------------

// Run passes over due schedules every reportpack.Interval until ctx ends.
func (s *Service) RunSchedules(ctx context.Context, log *slog.Logger) {
	if log != nil {
		s.log = log
	}
	ticker := time.NewTicker(reportpack.Interval)
	defer ticker.Stop()
	s.Pass(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.Pass(ctx)
	}
}

// Pass runs every due schedule once and drops files past their keep period.
func (s *Service) Pass(ctx context.Context) {
	err := s.RunDue(ctx)
	if n, perr := s.db.PurgeExpiredSavedReportRuns(ctx, s.now()); perr != nil {
		err = errors.Join(err, perr)
	} else if n > 0 {
		s.log.Info("report files past retention deleted", "count", n)
	}
	s.metrics.WorkerPass("saved_reports", err)
	if err != nil {
		s.log.Warn("saved report pass failed", "err", err)
	}
}

// RunDue claims and runs every schedule due now. One schedule's failure is
// recorded on it and does not stop the rest.
func (s *Service) RunDue(ctx context.Context) error {
	now := s.now()
	due, err := s.db.ClaimDueSavedReportSchedules(ctx, now, 50, func(sc store.SavedReportSchedule) time.Time {
		// From the scheduled time, so a late pickup does not shift later
		// runs, but never into the past (reportpack.RunDue's rule).
		next := reportpack.NextRun(sc.Cadence, sc.NextRunAt)
		if !next.After(now) {
			next = reportpack.NextRun(sc.Cadence, now)
		}
		return next
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, sc := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, delivery, runErr := s.RunSchedule(ctx, sc, sc.NextRunAt, nil, "Schedule")
		msg := ""
		switch {
		case runErr != nil:
			msg = runErr.Error()
			errs = append(errs, fmt.Errorf("schedule %s: %w", sc.ID, runErr))
		case delivery != nil:
			msg = delivery.Error()
		}
		if err := s.db.SetSavedReportScheduleError(ctx, sc.TenantID, sc.ID, msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RunSchedule produces a schedule's file for the period that ended before
// at, then delivers it. err is a failure to produce the file at all;
// delivery a failed delivery of a file that was produced and kept.
func (s *Service) RunSchedule(ctx context.Context, sc store.SavedReportSchedule, at time.Time,
	by *uuid.UUID, byLabel string) (run store.SavedReportRun, delivery error, err error) {
	rep, err := s.db.GetSavedReportSystem(ctx, sc.TenantID, sc.ReportID)
	if err != nil {
		return store.SavedReportRun{}, nil, err
	}
	from, to := reportpack.PeriodFor(sc.Cadence, at)
	scheduleID := sc.ID
	run, out, err := s.Produce(ctx, ProduceRequest{
		TenantID: sc.TenantID, Report: rep, Period: Period{From: from, To: to}, Compare: sc.Compare,
		Format: sc.Format, Trigger: "scheduled", ScheduleID: &scheduleID, By: by, ByLabel: byLabel,
	})
	if err != nil {
		return store.SavedReportRun{}, nil, err
	}
	switch sc.Delivery {
	case reportpack.DeliverEmail:
		delivery = s.email(ctx, sc, run, out)
	case reportpack.DeliverLink:
		delivery = s.emailLink(ctx, sc, run, out)
	}
	return run, delivery, nil
}

func (s *Service) subject(sc store.SavedReportSchedule, run store.SavedReportRun) string {
	return fmt.Sprintf("Report: %s, %s to %s", sc.ReportName,
		run.PeriodFrom.Format("2 Jan 2006"), run.PeriodTo.Format("2 Jan 2006"))
}

// summaryLines is the summary figures as plain text for an email body.
func summaryLines(out Output) []string {
	var lines []string
	for _, m := range out.Metrics {
		line := "- " + m.Label + ": " + orNone(FormatNumber(m.Value, m.Unit))
		if m.Snapshot {
			line += " (now)"
		} else if out.Previous != nil && m.Delta != nil {
			line += " (" + changeText(m) + " on the previous period)"
		}
		lines = append(lines, line)
	}
	return lines
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func (s *Service) noDelivery(ctx context.Context, run store.SavedReportRun, msg string) error {
	if err := s.db.MarkSavedReportRunEmailed(ctx, run.TenantID, run.ID, nil, msg); err != nil {
		return err
	}
	return errors.New(msg)
}

func (s *Service) where() string {
	where := "Reports in the DSS ONE console"
	if s.consoleURL != "" {
		where += " (" + s.consoleURL + "/reports)"
	}
	return where
}

// email sends the file to every recipient as an attachment, or, when the
// relay cannot attach, says where to download it.
func (s *Service) email(ctx context.Context, sc store.SavedReportSchedule, run store.SavedReportRun, out Output) error {
	if s.mail == nil {
		return s.noDelivery(ctx, run, "email delivery is not configured on this deployment; the file was saved for download")
	}
	attacher, canAttach := s.mail.(mailer.AttachmentSender)
	intro := "The report for this period is attached."
	if !canAttach {
		intro = "The report for this period is ready to download from " + s.where() + "."
	}
	body := strings.Join(append(append([]string{
		fmt.Sprintf("Report: %s (%s)", sc.ReportName, sc.Cadence),
		fmt.Sprintf("Period: %s to %s", run.PeriodFrom.Format("2 January 2006"), run.PeriodTo.Format("2 January 2006")),
		"",
		intro,
		"",
	}, summaryLines(out)...),
		"",
		"Every file is also kept for download under "+s.where()+".",
	), "\n")
	att := []mailer.Attachment{{Filename: RunFilename(run), ContentType: ContentType(run.Format), Data: run.File}}
	var sent, failures []string
	for _, rcpt := range sc.Recipients {
		var err error
		if canAttach {
			err = attacher.SendWithAttachments(ctx, rcpt, s.subject(sc, run), body, att)
		} else {
			err = s.mail.Send(ctx, rcpt, s.subject(sc, run), body)
		}
		if err != nil {
			s.log.Warn("report email failed", "schedule", sc.ID, "err", err)
			failures = append(failures, rcpt)
			continue
		}
		sent = append(sent, rcpt)
	}
	return s.recordSent(ctx, run, sent, failures)
}

func (s *Service) recordSent(ctx context.Context, run store.SavedReportRun, sent, failures []string) error {
	emailErr := ""
	if len(failures) > 0 {
		emailErr = "could not be sent to " + strings.Join(failures, ", ")
	}
	if err := s.db.MarkSavedReportRunEmailed(ctx, run.TenantID, run.ID, sent, emailErr); err != nil {
		return err
	}
	if emailErr != "" {
		return errors.New(emailErr)
	}
	return nil
}

// emailLink sends every recipient their own expiring link to the file,
// each recorded and audited the way a report-pack link is.
func (s *Service) emailLink(ctx context.Context, sc store.SavedReportSchedule, run store.SavedReportRun, out Output) error {
	if s.mail == nil {
		return s.noDelivery(ctx, run, "email delivery is not configured on this deployment; the file was saved for download")
	}
	if s.consoleURL == "" {
		return s.noDelivery(ctx, run, "link delivery needs the console's public address (-base-url); the file was saved for download")
	}
	settings, err := s.db.GetReportPackSettings(ctx, sc.TenantID)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	expires := now.Add(time.Duration(settings.LinkDays) * 24 * time.Hour)
	var sent, failures []string
	for _, rcpt := range sc.Recipients {
		token, hash, err := reportpack.NewLinkToken()
		if err != nil {
			return err
		}
		l, err := s.db.InsertSavedReportLink(ctx, sc.TenantID, run.ID, nil, rcpt, hash, now, expires)
		if err != nil {
			return err
		}
		body := strings.Join(append(append([]string{
			fmt.Sprintf("Report: %s (%s)", sc.ReportName, sc.Cadence),
			fmt.Sprintf("Period: %s to %s", run.PeriodFrom.Format("2 January 2006"), run.PeriodTo.Format("2 January 2006")),
			"",
			"Download the report from this link:",
			s.consoleURL + LinkPath + token,
			"",
		}, summaryLines(out)...),
			"",
			fmt.Sprintf("The link stops working on %s UTC. Each download is recorded in the sender's audit log.",
				expires.Format("2 January 2006 15:04")),
		), "\n")
		if err := s.mail.Send(ctx, rcpt, s.subject(sc, run), body); err != nil {
			s.log.Warn("report link email failed", "schedule", sc.ID, "err", err)
			failures = append(failures, rcpt)
			continue
		}
		sent = append(sent, rcpt)
		detail, _ := json.Marshal(map[string]any{
			"schedule": sc.ID.String(), "run": run.ID.String(), "recipient": rcpt, "link": l.ID.String(),
			"expires_at": expires.Format(time.RFC3339),
		})
		if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
			TenantID: sc.TenantID, Action: "report.link_issue", TargetType: "saved_report",
			TargetID: sc.ReportID.String(), Detail: detail,
		}); err != nil {
			s.log.Warn("report link audit failed", "schedule", sc.ID, "err", err)
		}
	}
	return s.recordSent(ctx, run, sent, failures)
}

// Share produces a file from a saved report and makes one expiring link to
// it, returned once to the person sharing it (the report-pack share link,
// RP-2). The token is never stored, only its hash.
func (s *Service) Share(ctx context.Context, req ProduceRequest, label string, days int) (store.SavedReportLink, string, error) {
	if days < 1 || days > MaxLinkDays {
		return store.SavedReportLink{}, "", invalid("days must be between 1 and %d", MaxLinkDays)
	}
	req.Trigger = "share"
	run, _, err := s.Produce(ctx, req)
	if err != nil {
		return store.SavedReportLink{}, "", err
	}
	token, hash, err := reportpack.NewLinkToken()
	if err != nil {
		return store.SavedReportLink{}, "", err
	}
	now := s.now().UTC()
	l, err := s.db.InsertSavedReportLink(ctx, req.TenantID, run.ID, req.By, label, hash, now,
		now.Add(time.Duration(days)*24*time.Hour))
	if err != nil {
		return store.SavedReportLink{}, "", err
	}
	return l, token, nil
}

// LinkURL is the full address of a link token, or just its path when the
// console's public address is not configured.
func (s *Service) LinkURL(token string) string { return s.consoleURL + LinkPath + token }
