package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// accountNotice is the subject and body for one claimed kind. An unknown
// kind is not mailed.
func accountNotice(kind string) (subject, body string, ok bool) {
	switch kind {
	case "trial_7":
		return "Your Dataspace trial ends in 7 days",
			"Your workspace trial ends in 7 days. Choose a plan under Billing before it ends. Until then the console keeps working.", true
	case "trial_3":
		return "Your Dataspace trial ends in 3 days",
			"Your workspace trial ends in 3 days. Choose a plan under Billing before it ends.", true
	case "trial_1":
		return "Your Dataspace trial ends in 1 day",
			"Your workspace trial ends in 1 day. Choose a plan under Billing before it ends. After that the console is read-only.", true
	case "dunning_1":
		return "Dataspace could not collect payment",
			"A payment for this workspace failed. The console still works. Update the billing contact under Billing.", true
	case "dunning_2":
		return "Dataspace payment is still outstanding",
			"Payment for this workspace is still outstanding, 3 days after it failed. The console still works.", true
	case "dunning_3":
		return "Dataspace payment is 7 days overdue",
			"Payment for this workspace is 7 days overdue. The console still works.", true
	case "dunning_4":
		return "Dataspace console is read-only",
			"Payment for this workspace is 14 days overdue. The console is read-only until it is collected. Agents keep protecting.", true
	case "dunning_5":
		return "Dataspace workspace is suspended",
			"Payment for this workspace is 30 days overdue. The console is suspended. Agents keep protecting.", true
	default:
		return "", "", false
	}
}

func sendAccountNotices(ctx context.Context, db *store.DB, mail mailer.Sender, log *slog.Logger, now time.Time) {
	if mail == nil {
		return
	}
	notices, err := db.ClaimAccountNotices(ctx, now)
	if err != nil {
		log.Warn("account notices were not claimed", "err", err)
		return
	}
	for _, n := range notices {
		subject, body, ok := accountNotice(n.Kind)
		if !ok {
			continue
		}
		for _, to := range n.To {
			if err := mail.Send(ctx, to, subject, body); err != nil {
				log.Warn("account notice was not sent", "kind", n.Kind, "err", err)
			}
		}
	}
}

// accountNoticeKind is the trial reminder due at now, or "" when none is.
// ClaimAccountNotices uses the same three windows in SQL.
func accountNoticeKind(trialEnds, now time.Time) string {
	if !trialEnds.After(now) {
		return ""
	}
	switch {
	case !trialEnds.After(now.Add(24 * time.Hour)):
		return "trial_1"
	case !trialEnds.After(now.Add(3 * 24 * time.Hour)):
		return "trial_3"
	case !trialEnds.After(now.Add(7 * 24 * time.Hour)):
		return "trial_7"
	default:
		return ""
	}
}
