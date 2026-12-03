package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AccountNotice is one trial or dunning email this pass claimed. To is the
// owners, and for a dunning notice also the invoice address when one is set.
type AccountNotice struct {
	TenantID uuid.UUID
	Kind     string
	To       []string
}

// ClaimAccountNotices inserts the notice rows that are due and returns only
// the ones this call inserted. A kind that already has a row is left alone.
func (db *DB) ClaimAccountNotices(ctx context.Context, now time.Time) ([]AccountNotice, error) {
	var out []AccountNotice
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, kind from (
				select id,
				       case when trial_ends_at <= $1::timestamptz + interval '1 day' then 'trial_1'
				            when trial_ends_at <= $1::timestamptz + interval '3 days' then 'trial_3'
				            else 'trial_7' end as kind
				from tenants
				where deleted_at is null and plan = 'trial'
				  and trial_ends_at is not null
				  and trial_ends_at > $1::timestamptz
				  and trial_ends_at <= $1::timestamptz + interval '7 days'
				union all
				select id, 'dunning_' || dunning_step::text
				from tenants
				where deleted_at is null and payment_failed_at is not null
				  and dunning_step between 1 and 5
			) due`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		type due struct {
			id   uuid.UUID
			kind string
		}
		var pending []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.kind); err != nil {
				return err
			}
			pending = append(pending, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, d := range pending {
			tag, err := tx.Exec(ctx, `
				insert into account_notices (tenant_id, kind, claimed_at)
				values ($1, $2, $3)
				on conflict do nothing`, d.id, d.kind, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			to, err := accountNoticeRecipients(ctx, tx, d.id, d.kind)
			if err != nil {
				return err
			}
			if len(to) == 0 {
				continue
			}
			out = append(out, AccountNotice{TenantID: d.id, Kind: d.kind, To: to})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func accountNoticeRecipients(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, kind string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		select email from users
		where tenant_id = $1 and role = 'owner'
		  and not disabled and removed_at is null and not is_service_account
		order by email`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var to []string
	seen := map[string]bool{}
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		if email == "" || seen[email] {
			continue
		}
		seen[email] = true
		to = append(to, email)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(kind, "dunning_") {
		return to, nil
	}
	var invoice string
	err = tx.QueryRow(ctx, `select invoice_email from billing_details where tenant_id = $1`, tenantID).Scan(&invoice)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if invoice != "" && !seen[invoice] {
		to = append(to, invoice)
	}
	return to, nil
}
