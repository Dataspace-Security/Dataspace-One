package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Report-pack trust chain: reviewer attestation (0353, G-85) and named
// profiles with versioned history (0354, G-87). Both ride on report_packs the
// way p8_reportpacks.go rides on them; the audit row commits in the same
// transaction as the change it records.

// --- Reviewer attestation ---------------------------------------------------

// ReportPackAttestation is one reviewer's recorded stance on a pack.
type ReportPackAttestation struct {
	ID            uuid.UUID `json:"id"`
	TenantID      uuid.UUID `json:"-"`
	PackID        uuid.UUID `json:"pack_id"`
	Reviewer      uuid.UUID `json:"reviewer"`
	ReviewerEmail string    `json:"reviewer_email,omitempty"`
	// Status is "attested" or "not_assessed" (0353 constraint).
	Status     string `json:"status"`
	Note       string `json:"note,omitempty"`
	// RecordedAt is when this stance was last recorded; a re-attestation
	// replaces the row and moves the timestamp.
	RecordedAt interface{} `json:"recorded_at"`
}

// Attestation statuses the table accepts.
const (
	AttestationAttested    = "attested"
	AttestationNotAssessed = "not_assessed"
)

// ErrAttestationPackNotFound is a pack id this tenant does not hold.
var ErrAttestationPackNotFound = errors.New("store: no such report pack to attest")

// AttestReportPack records (or replaces) one reviewer's stance on a pack,
// audited in the same transaction. The pack must exist: attesting a purged
// pack is a 404, not an empty success. audit.ActorID is filled in here; the
// handler supplies the rest (action name, detail).
func (db *DB) AttestReportPack(ctx context.Context, tenantID, packID, reviewer uuid.UUID,
	status, note string, audit AuditEntry) (ReportPackAttestation, error) {

	switch status {
	case AttestationAttested, AttestationNotAssessed:
	default:
		return ReportPackAttestation{}, fmt.Errorf("store: attest report pack: status must be %q or %q",
			AttestationAttested, AttestationNotAssessed)
	}
	var out ReportPackAttestation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from report_packs where id = $1)`, packID).
			Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrAttestationPackNotFound
		}
		audit.TenantID = tenantID
		audit.ActorID = &reviewer
		id := NewID()
		if err := tx.QueryRow(ctx, `
			insert into report_pack_attestations (id, tenant_id, pack_id, reviewer, status, note)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id, pack_id, reviewer)
			do update set status = excluded.status, note = excluded.note, recorded_at = now()
			returning id, tenant_id, pack_id, reviewer, status, coalesce(note, ''), recorded_at`,
			id, tenantID, packID, reviewer, status, nullableTruncated(note, 1000)).
			Scan(&out.ID, &out.TenantID, &out.PackID, &out.Reviewer, &out.Status, &out.Note, &out.RecordedAt); err != nil {
			return err
		}
		// The reviewer's email for the console, when the reviewer is a user of
		// this tenant; empty otherwise (attestations can come from API keys).
		_ = tx.QueryRow(ctx, `select coalesce(email, '') from users where id = $1`,
			reviewer).Scan(&out.ReviewerEmail)
		if _, err := db.AppendAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, ErrAttestationPackNotFound) {
		return ReportPackAttestation{}, err
	}
	if err != nil {
		return ReportPackAttestation{}, fmt.Errorf("store: attest report pack: %w", err)
	}
	return out, nil
}

func scanAttestation(row pgx.Row) (ReportPackAttestation, error) {
	var a ReportPackAttestation
	err := row.Scan(&a.ID, &a.TenantID, &a.PackID, &a.Reviewer, &a.ReviewerEmail,
		&a.Status, &a.Note, &a.RecordedAt)
	return a, err
}

// ListReportPackAttestations returns a pack's attestations, most recently
// recorded first. An unknown pack id is ErrAttestationPackNotFound; a pack
// with no attestations is an empty slice.
func (db *DB) ListReportPackAttestations(ctx context.Context, tenantID, packID uuid.UUID) ([]ReportPackAttestation, error) {
	var out []ReportPackAttestation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from report_packs where id = $1)`,
			packID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrAttestationPackNotFound
		}
		rows, err := tx.Query(ctx, `
			select a.id, a.tenant_id, a.pack_id, a.reviewer, coalesce(u.email, ''),
			       a.status, coalesce(a.note, ''), a.recorded_at
			from report_pack_attestations a
			left join users u on u.id = a.reviewer
			where a.tenant_id = $1 and a.pack_id = $2
			order by a.recorded_at desc, a.id`, tenantID, packID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAttestation(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrAttestationPackNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("store: list report pack attestations: %w", err)
	}
	return out, nil
}

// --- Report profiles ----------------------------------------------------------

// ReportProfile is a saved report configuration and its current version.
type ReportProfile struct {
	ID        uuid.UUID `json:"id"`
	TenantID  uuid.UUID `json:"-"`
	Name      string    `json:"name"`
	// Config is the configuration the profile names: frameworks, period,
	// format, redaction. Free-form JSON by design (0354); a generated pack
	// records the version of the profile it came from, so the shape may
	// grow without a migration.
	Config json.RawMessage `json:"config"`
	// Version is how many times the configuration has been replaced: 1 when
	// created, one higher per config change.
	Version   int         `json:"version"`
	CreatedBy string      `json:"created_by,omitempty"`
	UpdatedBy string      `json:"updated_by,omitempty"`
	CreatedAt interface{} `json:"created_at"`
	UpdatedAt interface{} `json:"updated_at"`
}

// ReportProfileVersion is one superseded configuration of a profile.
type ReportProfileVersion struct {
	Version   int           `json:"version"`
	Config    json.RawMessage `json:"config"`
	CreatedBy string        `json:"created_by,omitempty"`
	CreatedAt interface{}   `json:"created_at"`
}

// ErrReportProfileNotFound is a profile id this tenant does not hold.
var ErrReportProfileNotFound = errors.New("store: report profile not found")

// CreateReportProfile stores a new profile at version 1. The config is
// validated by the caller; the store keeps it byte for byte.
func (db *DB) CreateReportProfile(ctx context.Context, p ReportProfile) (ReportProfile, error) {
	var out ReportProfile
	err := db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanProfile(tx.QueryRow(ctx, `
			insert into report_profiles (id, tenant_id, name, config, version, created_by, updated_by)
			values ($1, $2, $3, $4, 1, $5, $5)
			returning `+profileColumns,
			NewID(), p.TenantID, nullableTruncated(p.Name, 120), p.Config, p.CreatedBy))
		return err
	})
	if err != nil {
		return ReportProfile{}, fmt.Errorf("store: create report profile: %w", err)
	}
	return out, nil
}

// UpdateReportProfile changes a profile's name and/or config. A config that
// differs structurally from the current one supersedes it: the old one is
// recorded in report_profile_versions and the version number moves up. A
// rename with the same config does not bump a version -- the numbers track
// the configuration, not the label.
func (db *DB) UpdateReportProfile(ctx context.Context, p ReportProfile) (ReportProfile, error) {
	var out ReportProfile
	err := db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := scanProfile(tx.QueryRow(ctx, `select `+profileColumns+` from report_profiles where id = $1`, p.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportProfileNotFound
		}
		if err != nil {
			return err
		}
		configReplaced := p.Config != nil
		configChanged := configReplaced && !jsonConfigEqual(cur.Config, p.Config)
		_, err = tx.Exec(ctx, `
			update report_profiles
			set name = case when $2 <> '' then $2 else name end,
			    config = case when $3::jsonb is not null then $3::jsonb else config end,
			    version = version + case when $4 then 1 else 0 end,
			    updated_by = $5, updated_at = now()
			where id = $1`,
			p.ID, nullableTruncated(p.Name, 120), nullableJSON(p.Config), configChanged, p.UpdatedBy)
		if err != nil {
			return err
		}
		if configChanged {
			// The superseded configuration goes to the history table under the
			// version number it held.
			if _, err := tx.Exec(ctx, `
				insert into report_profile_versions (id, tenant_id, profile_id, version, config, created_by)
				values ($1, $2, $3, $4, $5, $6)`,
				NewID(), p.TenantID, p.ID, cur.Version, cur.Config, p.UpdatedBy); err != nil {
				return err
			}
		}
		out, err = scanProfile(tx.QueryRow(ctx, `select `+profileColumns+` from report_profiles where id = $1`,
			p.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportProfileNotFound
		}
		return err
	})
	if errors.Is(err, ErrReportProfileNotFound) {
		return ReportProfile{}, err
	}
	if err != nil {
		return ReportProfile{}, fmt.Errorf("store: update report profile: %w", err)
	}
	return out, nil
}

// GetReportProfile reads one profile.
func (db *DB) GetReportProfile(ctx context.Context, tenantID, id uuid.UUID) (ReportProfile, error) {
	var out ReportProfile
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanProfile(tx.QueryRow(ctx, `select `+profileColumns+` from report_profiles where id = $1`,
			id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportProfileNotFound
		}
		return err
	})
	if errors.Is(err, ErrReportProfileNotFound) {
		return ReportProfile{}, err
	}
	if err != nil {
		return ReportProfile{}, fmt.Errorf("store: get report profile: %w", err)
	}
	return out, nil
}

// ListReportProfiles returns the tenant's profiles, oldest first.
func (db *DB) ListReportProfiles(ctx context.Context, tenantID uuid.UUID) ([]ReportProfile, error) {
	out := []ReportProfile{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+profileColumns+` from report_profiles order by created_at, id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ReportProfile
			if err := scanProfileRow(rows, &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list report profiles: %w", err)
	}
	return out, nil
}

// DeleteReportProfile removes a profile and its version history; packs it
// generated keep their own records, which carry the configuration that was in
// force, not a live reference to the profile.
func (db *DB) DeleteReportProfile(ctx context.Context, tenantID, id uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from report_profiles where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrReportProfileNotFound
		}
		return nil
	})
	if errors.Is(err, ErrReportProfileNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: delete report profile: %w", err)
	}
	return nil
}

// ReportProfileVersions returns the superseded configurations of a profile,
// oldest version first. The current configuration is on the profile row, not
// here; a profile that has never changed has no rows.
func (db *DB) ReportProfileVersions(ctx context.Context, tenantID, profileID uuid.UUID) ([]ReportProfileVersion, error) {
	out := []ReportProfileVersion{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from report_profiles where id = $1)`,
			profileID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrReportProfileNotFound
		}
		rows, err := tx.Query(ctx, `
			select version, config, created_by, created_at
			from report_profile_versions
			where profile_id = $1
			order by version`, profileID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v ReportProfileVersion
			var created interface{}
			if err := rows.Scan(&v.Version, &v.Config, &v.CreatedBy, &created); err != nil {
				return err
			}
			v.CreatedAt = created
			out = append(out, v)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrReportProfileNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("store: report profile versions: %w", err)
	}
	return out, nil
}

const profileColumns = `id, tenant_id, name, config, version, created_by, updated_by, created_at, updated_at`

func scanProfile(row pgx.Row) (ReportProfile, error) {
	var p ReportProfile
	err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Config, &p.Version,
		&p.CreatedBy, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func scanProfileRow(rows pgx.Rows, p *ReportProfile) error {
	return rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Config, &p.Version,
		&p.CreatedBy, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt)
}

// jsonConfigEqual compares two JSON documents structurally, so "a":"b" and
// the same object with reordered keys are the same version.
func jsonConfigEqual(a, b json.RawMessage) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	var da, db any
	if json.Unmarshal(a, &da) != nil || json.Unmarshal(b, &db) != nil {
		return false
	}
	ea, _ := json.Marshal(da)
	eb, _ := json.Marshal(db)
	return bytes.Equal(ea, eb)
}
