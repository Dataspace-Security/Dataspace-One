package reports

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// QueryTimeout bounds one report query. A report is read by a person
// waiting for it; one that would take longer than this needs a narrower
// period or filter, and is told so rather than holding a connection.
const QueryTimeout = 20 * time.Second

// PatchSource is the part of the patch control plane the missing-updates
// dataset reads.
type PatchSource interface {
	PatchState(ctx context.Context, tenantID uuid.UUID, group string) (patch.PatchState, error)
}

// Signer signs a produced file's exact bytes with the deployment key, the
// same signature report packs carry (G-83). reportpack.Service satisfies it.
type Signer interface {
	SignFile(payload []byte) (sig []byte, keyID string, err error)
}

// Service runs reports, produces their files and delivers schedules.
type Service struct {
	db         *store.DB
	mail       mailer.Sender
	now        func() time.Time
	log        *slog.Logger
	metrics    *metrics.Registry
	consoleURL string
	signer     Signer
	patch      atomic.Pointer[patchHolder]
}

type patchHolder struct{ src PatchSource }

// Options configures a Service. Every field may be left empty: no mailer
// means email schedules keep their files for download and say why; no
// signer means unsigned files; no patch source means the missing-updates
// dataset is empty.
type Options struct {
	Mail       mailer.Sender
	Now        func() time.Time
	Log        *slog.Logger
	Metrics    *metrics.Registry
	ConsoleURL string
	Signer     Signer
	Patch      PatchSource
}

// New builds a Service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{db: db, mail: opt.Mail, now: opt.Now, log: opt.Log, metrics: opt.Metrics,
		consoleURL: strings.TrimRight(opt.ConsoleURL, "/"), signer: opt.Signer}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if opt.Patch != nil {
		s.SetPatch(opt.Patch)
	}
	return s
}

// SetPatch wires the patch control plane after construction: main.go builds
// it after this service. Safe while the schedule pass runs.
func (s *Service) SetPatch(src PatchSource) {
	if src == nil {
		s.patch.Store(nil)
		return
	}
	s.patch.Store(&patchHolder{src: src})
}

func (s *Service) patchSource() PatchSource {
	if h := s.patch.Load(); h != nil {
		return h.src
	}
	return nil
}

// MailConfigured reports whether email delivery is possible.
func (s *Service) MailConfigured() bool { return s.mail != nil }

// LinkReady reports whether link delivery can work: it needs a mail relay
// and the console's public address.
func (s *Service) LinkReady() bool { return s.mail != nil && s.consoleURL != "" }

// Now is the service's clock.
func (s *Service) Now() time.Time { return s.now() }

// Result is a query's answer.
type Result struct {
	Columns   []ResultColumn `json:"columns"`
	Rows      [][]any        `json:"rows"`
	Truncated bool           `json:"truncated"`
	// Limit is the row cap the query ran with.
	Limit int `json:"limit"`
}

// Query runs one spec for a workspace and period (nil: no period).
func (s *Service) Query(ctx context.Context, tenantID uuid.UUID, spec Spec, period *Period) (Result, error) {
	ds, ok := LookupDataset(spec.Dataset)
	if !ok {
		return Result{}, invalid("unknown dataset %q", spec.Dataset)
	}
	b, err := build(ds, spec, period, ds.providerArgs)
	if err != nil {
		return Result{}, err
	}
	var base []any
	if ds.provider != nil {
		if base, err = ds.provider(ctx, s, tenantID); err != nil {
			return Result{}, fmt.Errorf("reports: %s: %w", ds.ID, err)
		}
		if len(base) != ds.providerArgs {
			return Result{}, fmt.Errorf("reports: %s: provider returned %d values, want %d", ds.ID, len(base), ds.providerArgs)
		}
	}
	args := append(base, b.args...)

	res := Result{Columns: b.columns, Rows: [][]any{}, Limit: b.limit}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Local to this transaction: the pool's other users keep theirs.
		if _, err := tx.Exec(ctx, fmt.Sprintf("set local statement_timeout = %d", QueryTimeout.Milliseconds())); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, b.sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(res.Rows) == b.limit {
				res.Truncated = true
				break
			}
			vals, err := rows.Values()
			if err != nil {
				return err
			}
			row := make([]any, len(vals))
			for i, v := range vals {
				row[i] = normalise(v, b.columns[i].Type)
			}
			res.Rows = append(res.Rows, row)
		}
		return rows.Err()
	})
	if err != nil {
		if strings.Contains(err.Error(), "statement timeout") || strings.Contains(err.Error(), "canceling statement") {
			return Result{}, invalid("the report took too long; choose a shorter period or add a filter")
		}
		return Result{}, fmt.Errorf("reports: query %s: %w", ds.ID, err)
	}
	return res, nil
}

// normalise turns a driver value into one JSON, CSV and Excel all read the
// same way: dates as YYYY-MM-DD, times as RFC 3339 UTC, numbers as float64.
func normalise(v any, t ColType) any {
	switch x := v.(type) {
	case nil:
		return nil
	case time.Time:
		if t == TDate {
			return x.UTC().Format(time.DateOnly)
		}
		return x.UTC().Format(time.RFC3339)
	case int64:
		return float64(x)
	case int32:
		return float64(x)
	case int16:
		return float64(x)
	case float32:
		return float64(x)
	case []byte:
		return string(x)
	}
	return v
}

// ParsePeriod reads a from/to pair of dates. Both empty is the default: the
// last 30 days, today included. A period may not end in the future or run longer
// than MaxPeriodDays.
func ParsePeriod(from, to string, now time.Time) (Period, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	if from == "" && to == "" {
		return Period{From: today.AddDate(0, 0, -29), To: today}, nil
	}
	f, err1 := time.Parse(time.DateOnly, from)
	t, err2 := time.Parse(time.DateOnly, to)
	if err1 != nil || err2 != nil {
		return Period{}, invalid("from and to must be dates (YYYY-MM-DD)")
	}
	switch {
	case f.After(t):
		return Period{}, invalid("the period starts after it ends")
	case t.After(today):
		return Period{}, invalid("the period cannot end in the future")
	case t.Sub(f) > MaxPeriodDays*24*time.Hour:
		return Period{}, invalid("a report covers at most %d days", MaxPeriodDays)
	}
	return Period{From: f, To: t}, nil
}

// MaxPeriodDays is the longest period one report covers, as for a report
// pack.
const MaxPeriodDays = 400

// Days is the period's length in days, both ends included.
func (p Period) Days() int { return int(p.To.Sub(p.From).Hours()/24) + 1 }

// Previous is the period of equal length that ends the day before p begins.
func (p Period) Previous() Period {
	n := p.Days()
	end := p.From.AddDate(0, 0, -1)
	return Period{From: end.AddDate(0, 0, -(n - 1)), To: end}
}

// PeriodOut is a period as JSON carries it.
type PeriodOut struct {
	From string `json:"from"`
	To   string `json:"to"`
	Days int    `json:"days"`
}

// Out formats the period.
func (p Period) Out() PeriodOut {
	return PeriodOut{From: p.From.Format(time.DateOnly), To: p.To.Format(time.DateOnly), Days: p.Days()}
}
