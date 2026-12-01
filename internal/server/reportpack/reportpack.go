// Package reportpack produces compliance report packs -- one PDF per
// framework, for a period -- on demand and on a schedule, and delivers the
// scheduled ones by email or keeps them for download.
//
// The document itself is compliance.PackPDF. What lives here is the
// bookkeeping a regulator's document needs: which framework and period,
// who asked, a hash of exactly what was produced, where it was sent, and a
// schedule runner that produces each run once however many replicas run it.
//
// # Once per run, on every replica
//
// The runner is a pass on the server's maintenance loop like every other
// sweep here: it runs on each console-serving replica, with no lease. A
// schedule is claimed by moving its next_run_at forward in the same
// statement that selects it (store.ClaimDueReportSchedules, for update skip
// locked), so a second replica either skips the locked row or finds it no
// longer due. A replica that dies between the claim and the email loses that
// run rather than sending it twice; the schedule's last_error and the pack
// history say so, and the next run happens on time.
package reportpack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Cadences a schedule may run at.
const (
	Weekly    = "weekly"
	Monthly   = "monthly"
	Quarterly = "quarterly"
)

// Delivery modes.
const (
	DeliverEmail    = "email"
	DeliverDownload = "download"
	// DeliverLink emails each recipient an expiring download link instead
	// of the file (gaps-p8, GC3).
	DeliverLink = "link"
)

// Formats a pack may be produced in.
const (
	FormatPDF    = store.PackFormatPDF
	FormatCSVZip = store.PackFormatCSVZip
)

// ValidFormat reports whether f is a pack format ("" means PDF).
func ValidFormat(f string) bool { return f == "" || f == FormatPDF || f == FormatCSVZip }

// Interval is how often the runner looks for due schedules. Schedules are
// due at 02:00 UTC on their boundary day, so this bounds how late a pack can
// be, not how often one is made.
const Interval = 15 * time.Minute

// RunHour is the hour (UTC) on a period boundary at which a schedule runs:
// late enough that the day's compliance snapshot for the period's last day
// has been taken, early enough to be in an Indian inbox by the morning.
const RunHour = 2

// MaxPeriod is the longest period one pack may cover.
const MaxPeriod = 400 * 24 * time.Hour

// Retention is how long a generated pack is kept for download. A pack is a
// copy of what was sent to a regulator or an auditor; three years covers the
// usual inspection look-back.
const Retention = 3 * 365 * 24 * time.Hour

// MaxRecipients caps one schedule's recipient list, mirroring the database.
const MaxRecipients = 20

// Evaluator is the part of compliance.Service a pack needs.
type Evaluator interface {
	Evaluate(ctx context.Context, tenantID uuid.UUID) ([]compliance.FrameworkStatus, error)
}

// PackSigner signs a rendered pack's exact bytes with the deployment's
// Ed25519 key (G-83), and names that key and its public half. The deployment
// already mints one Ed25519 key that the whole fleet pins to verify update
// tickets (the patch signing key, 0068); reusing it means an auditor who
// trusts a patch bundle trusts a pack from the same key. main.go wires an
// adapter over the patch signing key into Options.Signer; nil means packs are
// produced unsigned (their SHA-256 still stands).
type PackSigner interface {
	// Sign returns the Ed25519 signature over payload. The caller signs the
	// exact bytes it stores and serves -- never a re-serialisation.
	Sign(payload []byte) ([]byte, error)
	// KeyID names the signing key, "ed25519:" + 16 hex of its SHA-256.
	KeyID() string
	// PublicKey is the raw 32-byte public half, for /report-packs/signing-key.
	// Empty when the signer cannot expose it (a KMS-backed signer may not).
	PublicKey() []byte
}

// Service generates and delivers packs.
type Service struct {
	db      *store.DB
	eval    Evaluator
	mail    mailer.Sender
	now     func() time.Time
	log     *slog.Logger
	metrics *metrics.Registry
	// consoleURL, when set, is linked from emails so a recipient can find
	// the pack history.
	consoleURL string
	// signer, when set, signs every generated pack's file bytes (G-83).
	// nil means unsigned packs.
	signer PackSigner
	// sealer, when set, mints and opens the tenant's redaction key (G-86);
	// nil means redacted packs fall back to unredacted, the way unsigned
	// packs fall back when there is no signer.
	sealer pki.Sealer
}

// Options configures a Service. Mail may be nil: schedules that deliver by
// email then keep their packs for download and record why nothing was sent.
// Signer may be nil: packs are then unsigned (G-83). Sealer may be nil: a
// redacted pack is then produced unredacted (G-86), the same fail-soft as
// a missing signer.
type Options struct {
	Mail       mailer.Sender
	Now        func() time.Time
	Log        *slog.Logger
	Metrics    *metrics.Registry
	ConsoleURL string
	Signer     PackSigner
	Sealer     pki.Sealer
}

func New(db *store.DB, eval Evaluator, opt Options) *Service {
	s := &Service{db: db, eval: eval, mail: opt.Mail, now: opt.Now, log: opt.Log,
		metrics: opt.Metrics, consoleURL: strings.TrimRight(opt.ConsoleURL, "/"),
		signer: opt.Signer, sealer: opt.Sealer}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// SigningKey returns the deployment's pack-signing identity for the
// /report-packs/signing-key endpoint: the key's id, its public half in
// base64, and whether a signer is configured at all. ok is false when no
// signer was wired, which the endpoint reports rather than a 500.
func (s *Service) SigningKey() (keyID, publicB64 string, ok bool) {
	if s.signer == nil {
		return "", "", false
	}
	pub := s.signer.PublicKey()
	return s.signer.KeyID(), base64.StdEncoding.EncodeToString(pub), true
}

// SignerConfigured reports whether generated packs are signed (G-83).
func (s *Service) SignerConfigured() bool { return s.signer != nil }

// SetSigner wires the signer after construction: main.go builds the patch
// control plane (the deployment Ed25519 key it signs with) after this
// service, so the signer cannot be in Options when the service is made.
// A rotation of the key is transparent: the signer reads the active key on
// every Sign, so packs sign under whatever key is active at generation time.
func (s *Service) SetSigner(signer PackSigner) { s.signer = signer }

// MailConfigured reports whether email delivery is possible at all.
func (s *Service) MailConfigured() bool { return s.mail != nil }

// newRedactionKey returns a fresh 32-byte HMAC key. The size is the HMAC-SHA-256
// block size; shorter keys would shave security for no storage gain.
func newRedactionKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// redactionKey returns the tenant's G-86 redaction key, minting it on first
// use: a fresh 32-byte random value sealed under the deployment key, so it
// survives restarts and is the same key in every pack the tenant generates.
// ok is false only when no sealer is wired (a deployment without key
// management), which the caller turns into an unredacted pack with a note.
func (s *Service) redactionKey(ctx context.Context, tenantID uuid.UUID) (key []byte, ok bool) {
	if s.sealer == nil {
		return nil, false
	}
	rec, err := s.db.GetReportPackRedaction(ctx, tenantID)
	if err != nil && !errors.Is(err, store.ErrReportPackRedactionNotFound) {
		return nil, false
	}
	if err != nil {
		// None yet: mint, seal, and insert. Two replicas minting at once
		// race harmlessly: the insert is on-conflict-do-nothing, so the
		// first writer's key is the one that stands, and re-reading picks
		// up the winner.
		if key, err = newRedactionKey(); err != nil {
			s.log.Warn("report pack redaction key: generate", "err", err)
			return nil, false
		}
		sealed, err := s.sealer.Seal(ctx, key)
		if err != nil {
			s.log.Warn("report pack redaction key: seal", "err", err)
			return nil, false
		}
		if err := s.db.CreateReportPackRedaction(ctx, tenantID, sealed); err != nil {
			s.log.Warn("report pack redaction key: store", "err", err)
			return nil, false
		}
		if rec, err = s.db.GetReportPackRedaction(ctx, tenantID); err != nil {
			s.log.Warn("report pack redaction key: reread", "err", err)
			return nil, false
		}
	}
	key, err = s.sealer.Open(ctx, rec.KeySealed)
	if err != nil {
		// The key exists but will not open: the deployment key was rotated
		// without a rekey, or the sealer changed. An unopenable redaction
		// key is worse than none -- a half-opened pseudonym space joins to
		// nothing -- so the pack is unredacted, not guessed at.
		s.log.Warn("report pack redaction key: open", "err", err)
		return nil, false
	}
	return key, true
}

// ErrInvalid wraps every request error a caller should show as a 400.
var ErrInvalid = errors.New("reportpack: invalid request")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Request is one generation: one pack per framework for one period.
type Request struct {
	TenantID     uuid.UUID
	FrameworkIDs []string
	// From and To are inclusive dates; only their UTC date is used.
	From, To time.Time
	// By is the person who asked; nil for a scheduled run.
	By *uuid.UUID
	// ByLabel is what the cover page says under "Generated by".
	ByLabel    string
	ScheduleID *uuid.UUID
	// Format is FormatPDF (the default) or FormatCSVZip.
	Format string
	// Redacted, when true, substitutes hostnames, endpoint ids and IP
	// addresses in the rendered pack with stable HMAC pseudonyms (G-86),
	// and says so in the pack's summary. The redaction key is sealed per
	// tenant under the deployment key; without one the pack is produced
	// unredacted and the caller is told.
	Redacted bool
}

// Frameworks is the catalogue a pack may be produced for.
func Frameworks() []compliance.Framework { return compliance.Frameworks() }

func knownFramework(id string) (compliance.Framework, bool) {
	for _, fw := range compliance.Frameworks() {
		if fw.ID == id {
			return fw, true
		}
	}
	return compliance.Framework{}, false
}

// ValidateFrameworks refuses an empty list, an unknown id or a duplicate.
func ValidateFrameworks(ids []string) error {
	if len(ids) == 0 {
		return invalid("choose at least one framework")
	}
	if len(ids) > 20 {
		return invalid("at most 20 frameworks per request")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := knownFramework(id); !ok {
			return invalid("unknown framework %q", id)
		}
		if seen[id] {
			return invalid("framework %q is listed twice", id)
		}
		seen[id] = true
	}
	return nil
}

func dateOf(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// Generate builds, hashes and stores one pack per framework.
func (s *Service) Generate(ctx context.Context, req Request) ([]store.ReportPack, error) {
	if err := ValidateFrameworks(req.FrameworkIDs); err != nil {
		return nil, err
	}
	from, to := dateOf(req.From), dateOf(req.To)
	today := dateOf(s.now())
	switch {
	case from.IsZero() || to.IsZero():
		return nil, invalid("from and to are required")
	case from.After(to):
		return nil, invalid("the period starts after it ends")
	case to.After(today):
		return nil, invalid("the period cannot end in the future")
	case to.Sub(from) > MaxPeriod:
		return nil, invalid("a pack covers at most %d days", int(MaxPeriod.Hours()/24))
	}

	frameworks, err := s.eval.Evaluate(ctx, req.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reportpack: evaluate: %w", err)
	}
	byID := map[string]compliance.FrameworkStatus{}
	for _, fw := range frameworks {
		byID[fw.ID] = fw
	}

	tenantName := ""
	if t, err := s.db.GetTenant(ctx, req.TenantID); err == nil {
		tenantName = t.Name
	}

	trigger := "on_demand"
	if req.ScheduleID != nil {
		trigger = "scheduled"
	}
	if !ValidFormat(req.Format) {
		return nil, invalid("format must be pdf or csv_zip")
	}
	format := req.Format
	if format == "" {
		format = FormatPDF
	}
	owners, outside, err := s.ControlExtras(ctx, req.TenantID)
	if err != nil {
		return nil, err
	}

	// G-86: a redacted pack pseudonymises identities under the tenant's
	// stable HMAC key, loaded (and minted on first use) before any page is
	// rendered, so every framework in the run shares one pseudonym space.
	// redacted says whether the pack is in fact redacted: it is not when the
	// deployment has no key manager to hold the key, and the cover note then
	// says the requested redaction could not be applied.
	redacted := false
	var (
		redactionKey  []byte
		redactionNote string
	)
	if req.Redacted {
		redactionKey, redacted = s.redactionKey(ctx, req.TenantID)
		if !redacted {
			redactionNote = "Redaction was requested but this deployment cannot produce a " +
				"redacted copy (no key manager is configured); the pack is unredacted."
		}
	}

	var out []store.ReportPack
	for _, id := range req.FrameworkIDs {
		fw, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("reportpack: evaluation has no %q framework", id)
		}
		rows, err := s.db.FrameworkHistory(ctx, req.TenantID, id, from, to)
		if err != nil {
			return nil, err
		}
		history := make([]compliance.DatedStatus, 0, len(rows))
		for _, r := range rows {
			d, err := compliance.DecodeDatedStatus(r.On, r.Document)
			if err != nil {
				// A snapshot this version cannot read is left out of the
				// range, not allowed to fail the pack; the cover page's
				// recorded-day count shows the hole.
				s.log.Warn("report pack: unreadable snapshot", "tenant", req.TenantID, "on", r.On, "err", err)
				continue
			}
			history = append(history, d)
		}

		generatedAt := s.now().UTC()
		var buf bytes.Buffer
		in := compliance.PackInput{
			Framework: fw, TenantName: tenantName, From: from, To: to,
			GeneratedAt: generatedAt, GeneratedBy: req.ByLabel, History: history,
			Owners: owners[id], Outside: outside[id],
			// redacted (not req.Redacted) says the redaction was in fact
			// applied: the cover note carries the requested-but-unavailable
			// message when it was not.
			Redacted: redacted, RedactionKey: redactionKey, RedactionNote: redactionNote,
		}
		render := compliance.PackPDF
		if format == FormatCSVZip {
			render = compliance.PackCSVZip
		}
		if err := render(&buf, in); err != nil {
			return nil, fmt.Errorf("reportpack: render %s: %w", id, err)
		}
		sum := sha256.Sum256(buf.Bytes())

		// G-83: sign the exact bytes that are stored and served, before the
		// hash row and the file go their separate ways.
		var sig []byte
		var keyID string
		if s.signer != nil {
			signed, err := s.signer.Sign(buf.Bytes())
			if err != nil {
				return nil, fmt.Errorf("reportpack: sign %s: %w", id, err)
			}
			sig, keyID = signed, s.signer.KeyID()
		}

		pack, err := s.db.InsertReportPack(ctx, store.ReportPack{
			TenantID: req.TenantID, FrameworkID: id, FrameworkName: fw.Name,
			PeriodFrom: from, PeriodTo: to, GeneratedAt: generatedAt,
			GeneratedBy: req.By, ScheduleID: req.ScheduleID, Trigger: trigger,
			Total: fw.Summary.Total, Satisfied: fw.Summary.Satisfied, Gaps: fw.Summary.Gaps,
			Manual: fw.Summary.Manual, Unknown: fw.Summary.Unknown,
			PDF: buf.Bytes(), SHA256: sum[:], Format: format,
			Signature: sig, SignerKeyID: keyID,
		})
		if err != nil {
			return nil, err
		}
		pack.PDF = buf.Bytes()
		out = append(out, pack)
	}
	return out, nil
}

// ValidCadence reports whether c is a cadence a schedule may use.
func ValidCadence(c string) bool { return c == Weekly || c == Monthly || c == Quarterly }

// NextRun is the first run time strictly after t for a cadence: 02:00 UTC on
// the next Monday, the first of the next month, or the first of the next
// calendar quarter.
func NextRun(cadence string, t time.Time) time.Time {
	t = t.UTC()
	at := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, RunHour, 0, 0, 0, time.UTC) }
	switch cadence {
	case Weekly:
		d := dateOf(t)
		days := (int(time.Monday) - int(d.Weekday()) + 7) % 7
		c := at(d.Year(), d.Month(), d.Day()+days)
		if !c.After(t) {
			c = c.AddDate(0, 0, 7)
		}
		return c
	case Quarterly:
		q := (int(t.Month())-1)/3*3 + 1
		c := at(t.Year(), time.Month(q), 1)
		if !c.After(t) {
			c = c.AddDate(0, 3, 0)
		}
		return c
	default: // Monthly
		c := at(t.Year(), t.Month(), 1)
		if !c.After(t) {
			c = c.AddDate(0, 1, 0)
		}
		return c
	}
}

// PeriodFor is the period a run at runAt reports on: the complete week,
// month or quarter that ended the day before.
func PeriodFor(cadence string, runAt time.Time) (from, to time.Time) {
	to = dateOf(runAt).AddDate(0, 0, -1)
	switch cadence {
	case Weekly:
		return to.AddDate(0, 0, -6), to
	case Quarterly:
		q := (int(to.Month())-1)/3*3 + 1
		return time.Date(to.Year(), time.Month(q), 1, 0, 0, 0, 0, time.UTC), to
	default:
		return time.Date(to.Year(), to.Month(), 1, 0, 0, 0, 0, time.UTC), to
	}
}

// Run passes over due schedules every Interval until ctx ends.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if log != nil {
		s.log = log
	}
	ticker := time.NewTicker(Interval)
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

// Pass runs every due schedule once and drops packs past Retention.
func (s *Service) Pass(ctx context.Context) {
	err := s.RunDue(ctx)
	if n, perr := s.db.PurgeExpiredReportPacks(ctx, s.now()); perr != nil {
		err = errors.Join(err, perr)
	} else if n > 0 {
		s.log.Info("report packs past retention deleted", "count", n)
	}
	s.metrics.WorkerPass("report_packs", err)
	if err != nil {
		s.log.Warn("report pack pass failed", "err", err)
	}
}

// RunDue claims and runs every schedule due now. One schedule's failure is
// recorded on it and does not stop the rest.
func (s *Service) RunDue(ctx context.Context) error {
	now := s.now()
	due, err := s.db.ClaimDueReportSchedules(ctx, now, 50, func(sc store.ReportSchedule) time.Time {
		// From the scheduled time, not from now, so a run picked up late
		// does not shift every later one; but never into the past, so a
		// schedule that was paused for months runs once, not once per
		// missed period.
		next := NextRun(sc.Cadence, sc.NextRunAt)
		if !next.After(now) {
			next = NextRun(sc.Cadence, now)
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
		runErr := s.runSchedule(ctx, sc)
		msg := ""
		if runErr != nil {
			msg = runErr.Error()
			errs = append(errs, fmt.Errorf("schedule %s: %w", sc.ID, runErr))
		}
		if err := s.db.SetReportScheduleError(ctx, sc.TenantID, sc.ID, msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) runSchedule(ctx context.Context, sc store.ReportSchedule) error {
	// The period is the one ending before the time the run was due, so a
	// run picked up late still reports on the period it was scheduled for.
	_, delivery, err := s.runScheduleFor(ctx, sc, sc.NextRunAt, nil, "Schedule: "+sc.Name)
	if err != nil {
		return err
	}
	return delivery
}

// RunNow runs a schedule at once, outside its cadence (RP-3): one pack per
// framework for the period that ended yesterday, delivered the way the
// schedule delivers them. Its next run is left as it was. A delivery that
// fails (no mail relay, say) still leaves the packs saved for download; it
// comes back as delivery, and is recorded on the schedule like a scheduled
// run's. err is a failure to produce the packs at all.
func (s *Service) RunNow(ctx context.Context, sc store.ReportSchedule, by uuid.UUID, byLabel string) (packs []store.ReportPack, delivery error, err error) {
	packs, delivery, err = s.runScheduleFor(ctx, sc, s.now(), &by,
		"Schedule: "+sc.Name+", run now by "+byLabel)
	if err != nil {
		return nil, nil, err
	}
	msg := ""
	if delivery != nil {
		msg = delivery.Error()
	}
	if serr := s.db.SetReportScheduleError(ctx, sc.TenantID, sc.ID, msg); serr != nil {
		s.log.Warn("report schedule run-now result not recorded", "schedule", sc.ID, "err", serr)
	}
	return packs, delivery, nil
}

// runScheduleFor produces a schedule's packs for the period ending before
// at, then delivers them. err is a generation failure; delivery a failed
// delivery of packs that were produced and saved.
func (s *Service) runScheduleFor(ctx context.Context, sc store.ReportSchedule, at time.Time,
	by *uuid.UUID, byLabel string) (packs []store.ReportPack, delivery error, err error) {
	from, to := PeriodFor(sc.Cadence, at)
	scheduleID := sc.ID
	packs, err = s.Generate(ctx, Request{
		TenantID: sc.TenantID, FrameworkIDs: sc.FrameworkIDs, From: from, To: to,
		By: by, ByLabel: byLabel, ScheduleID: &scheduleID, Format: sc.Format,
	})
	if err != nil {
		return nil, nil, err
	}
	switch sc.Delivery {
	case DeliverEmail:
		delivery = s.email(ctx, sc, packs, from, to)
	case DeliverLink:
		delivery = s.emailLinks(ctx, sc, packs, from, to)
	}
	return packs, delivery, nil
}

// email sends one message per recipient carrying every pack of the run, and
// records on each pack whom it reached.
func (s *Service) email(ctx context.Context, sc store.ReportSchedule, packs []store.ReportPack, from, to time.Time) error {
	if s.mail == nil {
		msg := "email delivery is not configured on this deployment; the packs were saved for download"
		for _, p := range packs {
			if err := s.db.MarkReportPackEmailed(ctx, p.TenantID, p.ID, nil, msg); err != nil {
				return err
			}
		}
		return errors.New(msg)
	}

	subject := fmt.Sprintf("Compliance report pack: %s, %s to %s", sc.Name,
		from.Format("2 Jan 2006"), to.Format("2 Jan 2006"))
	var names []string
	attachments := make([]mailer.Attachment, 0, len(packs))
	for _, p := range packs {
		names = append(names, fmt.Sprintf("- %s: %d controls, %d evidenced, %d gap(s), %d not verifiable",
			p.FrameworkName, p.Total, p.Satisfied, p.Gaps, p.Manual))
		attachments = append(attachments, mailer.Attachment{
			Filename:    PackFilename(p),
			ContentType: PackContentType(p.Format), Data: p.PDF,
		})
	}
	where := "Reports > Report packs in the DSS ONE console"
	if s.consoleURL != "" {
		where += " (" + s.consoleURL + "/report-packs)"
	}
	attacher, canAttach := s.mail.(mailer.AttachmentSender)
	intro := "The compliance report packs for this period are attached, one file per framework."
	if !canAttach {
		intro = "The compliance report packs for this period are ready to download from " + where + "."
	}
	body := strings.Join([]string{
		fmt.Sprintf("Schedule: %s (%s)", sc.Name, sc.Cadence),
		fmt.Sprintf("Period: %s to %s", from.Format("2 January 2006"), to.Format("2 January 2006")),
		"",
		intro,
		"",
		strings.Join(names, "\n"),
		"",
		"Statuses are measured from the system's own data; evidence in the packs is masked.",
		"Every pack is also kept for download under " + where + ".",
	}, "\n")

	var sent []string
	var failures []string
	for _, rcpt := range sc.Recipients {
		var err error
		if canAttach {
			err = attacher.SendWithAttachments(ctx, rcpt, subject, body, attachments)
		} else {
			err = s.mail.Send(ctx, rcpt, subject, body)
		}
		if err != nil {
			// The address is the schedule's own, already visible to whoever
			// can read the schedule; the relay's error text is not echoed
			// past this log line in case it carries more than that.
			s.log.Warn("report pack email failed", "schedule", sc.ID, "err", err)
			failures = append(failures, rcpt)
			continue
		}
		sent = append(sent, rcpt)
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
