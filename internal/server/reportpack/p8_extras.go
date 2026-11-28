package reportpack

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p8, GC3: CSV/ZIP packs, link delivery, preview and contents.

// PackFilename is the download name of a pack's file.
func PackFilename(p store.ReportPack) string {
	ext := "pdf"
	if p.Format == FormatCSVZip {
		ext = "zip"
	}
	return fmt.Sprintf("dssone-%s-%s-to-%s.%s", p.FrameworkID,
		p.PeriodFrom.Format(time.DateOnly), p.PeriodTo.Format(time.DateOnly), ext)
}

// PackContentType is the media type of a pack's file.
func PackContentType(format string) string {
	if format == FormatCSVZip {
		return "application/zip"
	}
	return "application/pdf"
}

// ControlExtras reads the workspace's control owners and outside-evidence
// documents, keyed by framework id then control ref, for a pack to list.
func (s *Service) ControlExtras(ctx context.Context, tenantID uuid.UUID) (
	owners map[string]map[string]string, outside map[string]map[string][]compliance.OutsideDoc, err error) {
	owners = map[string]map[string]string{}
	outside = map[string]map[string][]compliance.OutsideDoc{}
	os, err := s.db.ListControlOwners(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range os {
		if owners[o.FrameworkID] == nil {
			owners[o.FrameworkID] = map[string]string{}
		}
		owners[o.FrameworkID][o.ControlRef] = o.OwnerEmail
	}
	docs, err := s.db.ListControlEvidence(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range docs {
		if outside[d.FrameworkID] == nil {
			outside[d.FrameworkID] = map[string][]compliance.OutsideDoc{}
		}
		outside[d.FrameworkID][d.ControlRef] = append(outside[d.FrameworkID][d.ControlRef], compliance.OutsideDoc{
			Filename: d.Filename, SHA256Hex: d.SHA256Hex, SizeBytes: d.SizeBytes,
			UploadedAt: d.UploadedAt, UploadedBy: d.UploadedByEmail,
		})
	}
	return owners, outside, nil
}

// Preview is what a pack of one framework would contain if generated now
// for the default period: the live evaluation, the recorded days in the
// period, owners and outside documents. Nothing is stored or sent.
type Preview struct {
	FrameworkID   string                       `json:"framework_id"`
	FrameworkName string                       `json:"framework_name"`
	Authority     string                       `json:"authority"`
	From          string                       `json:"from"`
	To            string                       `json:"to"`
	RecordedDays  int                          `json:"recorded_days"`
	Summary       compliance.Summary           `json:"summary"`
	Pages         []PreviewPage                `json:"pages"`
	Contents      []compliance.PackContentItem `json:"contents"`
	CSVFiles      []string                     `json:"csv_files"`
}

// PreviewPage is one section of the PDF, in order.
type PreviewPage struct {
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

// PreviewPack builds a Preview for one framework and period.
func (s *Service) PreviewPack(ctx context.Context, tenantID uuid.UUID, frameworkID string, from, to time.Time) (Preview, error) {
	if _, ok := knownFramework(frameworkID); !ok {
		return Preview{}, invalid("unknown framework %q", frameworkID)
	}
	frameworks, err := s.eval.Evaluate(ctx, tenantID)
	if err != nil {
		return Preview{}, fmt.Errorf("reportpack: evaluate: %w", err)
	}
	var fw compliance.FrameworkStatus
	for _, f := range frameworks {
		if f.ID == frameworkID {
			fw = f
		}
	}
	from, to = dateOf(from), dateOf(to)
	rows, err := s.db.FrameworkHistory(ctx, tenantID, frameworkID, from, to)
	if err != nil {
		return Preview{}, err
	}
	days := map[string]bool{}
	for _, r := range rows {
		days[r.On.UTC().Format(time.DateOnly)] = true
	}
	owners, outside, err := s.ControlExtras(ctx, tenantID)
	if err != nil {
		return Preview{}, err
	}
	p := Preview{
		FrameworkID: fw.ID, FrameworkName: fw.Name, Authority: fw.Authority,
		From: from.Format(time.DateOnly), To: to.Format(time.DateOnly),
		RecordedDays: len(days), Summary: fw.Summary,
		Contents: compliance.PackContents(fw, outside[frameworkID]),
		CSVFiles: compliance.PackZipFiles,
	}
	p.Pages = append(p.Pages, PreviewPage{Title: "Cover", Lines: []string{
		"Compliance report pack · " + fw.Name, fw.Authority,
		fmt.Sprintf("Period: %s to %s", from.Format("2 Jan 2006"), to.Format("2 Jan 2006")),
		"How to read this pack",
	}})
	summary := []string{fmt.Sprintf("%d controls: %d evidenced, %d gap(s), %d not verifiable by this product, %d could not be checked.",
		fw.Summary.Total, fw.Summary.Satisfied, fw.Summary.Gaps, fw.Summary.Manual, fw.Summary.Unknown)}
	if len(days) == 0 {
		summary = append(summary, "No daily compliance snapshot is recorded in this period yet.")
	} else {
		summary = append(summary, fmt.Sprintf("%d daily snapshot(s) recorded in this period.", len(days)))
	}
	p.Pages = append(p.Pages, PreviewPage{Title: "Summary", Lines: summary})
	var controls []string
	for _, c := range fw.Controls {
		line := fmt.Sprintf("%s  %s · %s · %d check(s)", c.Ref, c.Title, statusWord(c.Status), len(c.Findings))
		if o := owners[frameworkID][c.Ref]; o != "" {
			line += " · owner " + o
		}
		if n := len(outside[frameworkID][c.Ref]); n > 0 {
			line += fmt.Sprintf(" · %d outside document(s) on file", n)
		}
		controls = append(controls, line)
	}
	p.Pages = append(p.Pages, PreviewPage{Title: "Controls", Lines: controls})
	return p, nil
}

func statusWord(st compliance.Status) string {
	switch st {
	case compliance.StatusSatisfied:
		return "evidenced"
	case compliance.StatusGap:
		return "gap"
	case compliance.StatusManual:
		return "needs outside evidence"
	}
	return "could not be checked"
}

// LinkPath is where a pack link is redeemed, under the console's address.
const LinkPath = "/public/report-packs/"

// NewLinkToken returns a fresh link token and the hash stored for it.
func NewLinkToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, LinkTokenHash(token), nil
}

// LinkTokenHash is the stored form of a link token.
func LinkTokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// emailLinks sends each recipient one message with an expiring link per
// pack, records the links, and audits that they were issued.
func (s *Service) emailLinks(ctx context.Context, sc store.ReportSchedule, packs []store.ReportPack, from, to time.Time) error {
	if s.mail == nil {
		msg := "email delivery is not configured on this deployment; the packs were saved for download"
		for _, p := range packs {
			if err := s.db.MarkReportPackEmailed(ctx, p.TenantID, p.ID, nil, msg); err != nil {
				return err
			}
		}
		return errors.New(msg)
	}
	if s.consoleURL == "" {
		msg := "link delivery needs the console's public address (-base-url); the packs were saved for download"
		for _, p := range packs {
			if err := s.db.MarkReportPackEmailed(ctx, p.TenantID, p.ID, nil, msg); err != nil {
				return err
			}
		}
		return errors.New(msg)
	}
	settings, err := s.db.GetReportPackSettings(ctx, sc.TenantID)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	expires := now.Add(time.Duration(settings.LinkDays) * 24 * time.Hour)
	subject := fmt.Sprintf("Compliance report pack: %s, %s to %s", sc.Name,
		from.Format("2 Jan 2006"), to.Format("2 Jan 2006"))

	var sent, failures []string
	for _, rcpt := range sc.Recipients {
		var lines []string
		var linkIDs []string
		for _, p := range packs {
			token, hash, err := NewLinkToken()
			if err != nil {
				return err
			}
			l, err := s.db.InsertReportPackLink(ctx, p.TenantID, p.ID, rcpt, hash, now, expires)
			if err != nil {
				return err
			}
			linkIDs = append(linkIDs, l.ID.String())
			lines = append(lines, fmt.Sprintf("- %s (%s): %s%s%s", p.FrameworkName,
				strings.ToUpper(strings.ReplaceAll(p.Format, "_", " · ")), s.consoleURL, LinkPath, token))
		}
		body := strings.Join([]string{
			fmt.Sprintf("Schedule: %s (%s)", sc.Name, sc.Cadence),
			fmt.Sprintf("Period: %s to %s", from.Format("2 January 2006"), to.Format("2 January 2006")),
			"",
			"Download the compliance report packs for this period from these links:",
			"",
			strings.Join(lines, "\n"),
			"",
			fmt.Sprintf("The links stop working on %s UTC. Each download is recorded in the sender's audit log.",
				expires.Format("2 January 2006 15:04")),
			"Statuses are measured from the system's own data; evidence in the packs is masked.",
		}, "\n")
		if err := s.mail.Send(ctx, rcpt, subject, body); err != nil {
			s.log.Warn("report pack link email failed", "schedule", sc.ID, "err", err)
			failures = append(failures, rcpt)
			continue
		}
		sent = append(sent, rcpt)
		detail, _ := json.Marshal(map[string]any{
			"schedule": sc.ID.String(), "recipient": rcpt, "links": linkIDs,
			"expires_at": expires.Format(time.RFC3339),
		})
		if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
			TenantID: sc.TenantID, Action: "report_pack.link_issue", TargetType: "report_schedule",
			TargetID: sc.ID.String(), Detail: detail,
		}); err != nil {
			s.log.Warn("report pack link audit failed", "schedule", sc.ID, "err", err)
		}
	}
	emailErr := ""
	if len(failures) > 0 {
		emailErr = "could not be sent to " + strings.Join(failures, ", ")
	}
	for _, p := range packs {
		if err := s.db.MarkReportPackEmailed(ctx, p.TenantID, p.ID, sent, emailErr); err != nil {
			return err
		}
	}
	if emailErr != "" {
		return errors.New(emailErr)
	}
	return nil
}

// LinkReady reports whether link delivery can work on this deployment: it
// needs both a mail relay and the console's public address for the links.
func (s *Service) LinkReady() bool { return s.mail != nil && s.consoleURL != "" }
