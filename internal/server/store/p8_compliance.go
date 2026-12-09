package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// gaps-p8, GB9: compliance control owners and outside evidence (0212).

// ControlOwner is the member who answers for one control.
type ControlOwner struct {
	FrameworkID     string    `json:"framework_id"`
	ControlRef      string    `json:"control_ref"`
	OwnerID         uuid.UUID `json:"owner_id"`
	OwnerEmail      string    `json:"owner_email"`
	OwnerName       string    `json:"owner_name,omitempty"`
	AssignedAt      time.Time `json:"assigned_at"`
	AssignedByEmail string    `json:"assigned_by_email,omitempty"`
}

// ErrOwnerNotMember is a control owner who is not an active human member of
// the workspace.
var ErrOwnerNotMember = errors.New("store: the owner is not an active member of this workspace")

// ErrHoldBlocksDeletion is a deletion refused because a legal hold is in force.
var ErrHoldBlocksDeletion = errors.New("store: a legal hold is in force")

const controlOwnerSelect = `select o.framework_id, o.control_ref, o.owner_id, u.email,
	coalesce(u.display_name, ''), o.assigned_at, coalesce(b.email, '')
	from compliance_control_owners o
	join users u on u.id = o.owner_id
	left join users b on b.id = o.assigned_by`

func scanControlOwner(row pgx.Row) (ControlOwner, error) {
	var o ControlOwner
	err := row.Scan(&o.FrameworkID, &o.ControlRef, &o.OwnerID, &o.OwnerEmail, &o.OwnerName,
		&o.AssignedAt, &o.AssignedByEmail)
	return o, err
}

// ListControlOwners returns every assigned control owner in the workspace.
func (db *DB) ListControlOwners(ctx context.Context, tenantID uuid.UUID) ([]ControlOwner, error) {
	out := []ControlOwner{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, controlOwnerSelect+` order by o.framework_id, o.control_ref`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			o, err := scanControlOwner(rows)
			if err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list control owners: %w", err)
	}
	return out, nil
}

// SetControlOwner assigns (ownerID non-nil) or clears (nil) a control's
// owner and returns the new and the previous assignment (either may be nil).
// The owner must be an active, human member of the same workspace.
func (db *DB) SetControlOwner(ctx context.Context, tenantID uuid.UUID, frameworkID, ref string,
	ownerID *uuid.UUID, by uuid.UUID) (now, was *ControlOwner, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		prev, err := scanControlOwner(tx.QueryRow(ctx, controlOwnerSelect+`
			where o.framework_id = $1 and o.control_ref = $2`, frameworkID, ref))
		switch {
		case err == nil:
			was = &prev
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return err
		}
		if ownerID == nil {
			_, err := tx.Exec(ctx, `delete from compliance_control_owners
				where framework_id = $1 and control_ref = $2`, frameworkID, ref)
			return err
		}
		var ok bool
		if err := tx.QueryRow(ctx, `select exists (
			select 1 from users where id = $1 and not disabled and removed_at is null
			  and not coalesce(is_service_account, false))`, *ownerID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrOwnerNotMember
		}
		if _, err := tx.Exec(ctx, `
			insert into compliance_control_owners (tenant_id, framework_id, control_ref, owner_id, assigned_by)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, framework_id, control_ref)
			do update set owner_id = excluded.owner_id, assigned_by = excluded.assigned_by, assigned_at = now()`,
			tenantID, frameworkID, ref, *ownerID, by); err != nil {
			return err
		}
		o, err := scanControlOwner(tx.QueryRow(ctx, controlOwnerSelect+`
			where o.framework_id = $1 and o.control_ref = $2`, frameworkID, ref))
		if err != nil {
			return err
		}
		now = &o
		return nil
	})
	if errors.Is(err, ErrOwnerNotMember) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("store: set control owner: %w", err)
	}
	return now, was, nil
}

// ControlEvidence is one uploaded outside-evidence document. Content is only
// loaded by GetControlEvidence.
type ControlEvidence struct {
	ID              uuid.UUID `json:"id"`
	FrameworkID     string    `json:"framework_id"`
	ControlRef      string    `json:"control_ref"`
	Filename        string    `json:"filename"`
	ContentType     string    `json:"content_type"`
	SizeBytes       int       `json:"size_bytes"`
	SHA256          []byte    `json:"-"`
	SHA256Hex       string    `json:"sha256"`
	Note            string    `json:"note,omitempty"`
	UploadedAt      time.Time `json:"uploaded_at"`
	UploadedByEmail string    `json:"uploaded_by_email,omitempty"`
	Content         []byte    `json:"-"`
}

const controlEvidenceCols = `e.id, e.framework_id, e.control_ref, e.filename, e.content_type,
	e.size_bytes, e.sha256, e.note, e.uploaded_at, coalesce(u.email, '')`

const controlEvidenceFrom = `from compliance_evidence e left join users u on u.id = e.uploaded_by`

func scanControlEvidence(row pgx.Row) (ControlEvidence, error) {
	var e ControlEvidence
	err := row.Scan(&e.ID, &e.FrameworkID, &e.ControlRef, &e.Filename, &e.ContentType,
		&e.SizeBytes, &e.SHA256, &e.Note, &e.UploadedAt, &e.UploadedByEmail)
	e.SHA256Hex = fmt.Sprintf("%x", e.SHA256)
	return e, err
}

// AddControlEvidence stores one document for a control.
func (db *DB) AddControlEvidence(ctx context.Context, tenantID uuid.UUID, e ControlEvidence, by uuid.UUID) (ControlEvidence, error) {
	sum := sha256.Sum256(e.Content)
	var out ControlEvidence
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The workspace's storage quota (0534), in the storing transaction.
		if err := CheckStorageQuotaTx(ctx, tx, int64(len(e.Content))); err != nil {
			return err
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into compliance_evidence (id, tenant_id, framework_id, control_ref, filename,
			       content_type, size_bytes, sha256, content, note, uploaded_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, tenantID, e.FrameworkID, e.ControlRef, e.Filename, e.ContentType, len(e.Content),
			sum[:], e.Content, e.Note, by); err != nil {
			return err
		}
		var err error
		out, err = scanControlEvidence(tx.QueryRow(ctx,
			`select `+controlEvidenceCols+` `+controlEvidenceFrom+` where e.id = $1`, id))
		return err
	})
	if err != nil {
		return ControlEvidence{}, fmt.Errorf("store: add control evidence: %w", err)
	}
	return out, nil
}

// ListControlEvidence returns every document in the workspace, newest first,
// without the content.
func (db *DB) ListControlEvidence(ctx context.Context, tenantID uuid.UUID) ([]ControlEvidence, error) {
	out := []ControlEvidence{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+controlEvidenceCols+` `+controlEvidenceFrom+
			` order by e.uploaded_at desc, e.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanControlEvidence(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list control evidence: %w", err)
	}
	return out, nil
}

// GetControlEvidence returns one document with its content.
func (db *DB) GetControlEvidence(ctx context.Context, tenantID, id uuid.UUID) (ControlEvidence, error) {
	var out ControlEvidence
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanControlEvidence(tx.QueryRow(ctx,
			`select `+controlEvidenceCols+` `+controlEvidenceFrom+` where e.id = $1`, id))
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select content from compliance_evidence where id = $1`, id).Scan(&out.Content)
	})
	if err != nil {
		return ControlEvidence{}, fmt.Errorf("store: get control evidence: %w", err)
	}
	return out, nil
}

// DeleteControlEvidence removes one document and returns what it was.
// Refused with ErrHoldBlocksDeletion while a legal hold is in force: a hold
// freezes the workspace's records, and an auditor's evidence is one of them.
func (db *DB) DeleteControlEvidence(ctx context.Context, tenantID, id uuid.UUID) (ControlEvidence, error) {
	var out ControlEvidence
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var held bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from legal_holds)`).Scan(&held); err != nil {
			return err
		}
		var err error
		out, err = scanControlEvidence(tx.QueryRow(ctx,
			`select `+controlEvidenceCols+` `+controlEvidenceFrom+` where e.id = $1`, id))
		if err != nil {
			return err
		}
		if held {
			return ErrHoldBlocksDeletion
		}
		_, err = tx.Exec(ctx, `delete from compliance_evidence where id = $1`, id)
		return err
	})
	if errors.Is(err, ErrHoldBlocksDeletion) {
		return out, err
	}
	if err != nil {
		return ControlEvidence{}, fmt.Errorf("store: delete control evidence: %w", err)
	}
	return out, nil
}
