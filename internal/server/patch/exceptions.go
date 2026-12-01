package patch

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ExceptionKind is the scope of an exception.
type ExceptionKind string

const (
	ExceptionEndpoint ExceptionKind = "endpoint"
	ExceptionGroup    ExceptionKind = "group"
)

// PatchException is one exception row.
type PatchException struct {
	ID                uuid.UUID  `json:"id"`
	TenantID          uuid.UUID  `json:"tenant_id"`
	Scope             string     `json:"scope"`
	EndpointID        string     `json:"endpoint_id,omitempty"`
	GroupID           string     `json:"group_id,omitempty"`
	PackageID         string     `json:"package_id"`
	Owner             string     `json:"owner"`
	Reason            string     `json:"reason"`
	ExpiresAt         time.Time  `json:"expires_at"`
	ReinstallOnExpiry bool       `json:"reinstall_on_expiry"`
	AlertedAt         *time.Time `json:"alerted_at,omitempty"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
}

const ExceptionExpiryMax = 365 * 24 * time.Hour

// PatchExceptionInput is the request to create an exception.
type PatchExceptionInput struct {
	Scope             string
	EndpointID        string
	GroupID           string
	PackageID         string
	Owner             string
	Reason            string
	ExpiresAt         time.Time
	ReinstallOnExpiry bool
}

func nullText(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func nullUUID(s string) interface{} {
	if s == "" {
		return nil
	}
	id, _ := uuid.Parse(s)
	return id
}

func scanException(sc interface{ Scan(...any) error }) (PatchException, error) {
	var e PatchException
	var gid *uuid.UUID
	var epID *string
	var alerted *time.Time
	err := sc.Scan(&e.ID, &e.TenantID, &e.Scope, &epID, &gid, &e.PackageID, &e.Owner, &e.Reason,
		&e.ExpiresAt, &e.ReinstallOnExpiry, &alerted, &e.CreatedBy, &e.CreatedAt)
	if err != nil {
		return e, err
	}
	if gid != nil {
		e.GroupID = gid.String()
	}
	if epID != nil {
		e.EndpointID = *epID
	}
	if alerted != nil {
		e.AlertedAt = alerted
	}
	return e, nil
}

// CreateException records a new exception.
func (s *Service) CreateException(ctx context.Context, tenantID uuid.UUID, actor string, in PatchExceptionInput) (PatchException, error) {
	now := s.now()
	if in.ExpiresAt.Before(now) {
		return PatchException{}, errf(ErrInvalid, "expires_at must be in the future")
	}
	if in.ExpiresAt.Sub(now) > ExceptionExpiryMax {
		return PatchException{}, errf(ErrInvalid, "expiry cannot exceed one year")
	}
	var out PatchException
	insErr := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := getPackage(ctx, tx, in.PackageID); err != nil {
			return errf(ErrInvalid, "package %s not found", in.PackageID)
		}
		if in.Scope == string(ExceptionEndpoint) && in.EndpointID != "" {
			var site string
			if err := tx.QueryRow(ctx, `select site from patch_endpoints where endpoint_id = $1`, in.EndpointID).Scan(&site); err != nil {
				return errf(ErrInvalid, "endpoint %s not found", in.EndpointID)
			}
		}
		row := tx.QueryRow(ctx, `
			insert into patch_exceptions (tenant_id, scope, endpoint_id, group_id, package_id, owner, reason, expires_at, reinstall_on_expiry, created_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			returning id, tenant_id, scope, endpoint_id, group_id, package_id, owner, reason, expires_at, reinstall_on_expiry, alerted_at, created_by, created_at`,
			tenantID, in.Scope, nullText(in.EndpointID), nullUUID(in.GroupID), in.PackageID, in.Owner, in.Reason, in.ExpiresAt, in.ReinstallOnExpiry, actor)
		var scanErr error
		out, scanErr = scanException(row)
		if scanErr != nil {
			return scanErr
		}
		auditErr := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "exception.created", ObjectType: "exception", ObjectID: out.ID.String(), PackageID: in.PackageID,
			Details: map[string]any{"scope": in.Scope, "endpoint_id": in.EndpointID, "group_id": in.GroupID, "owner": in.Owner, "expires_at": in.ExpiresAt, "reinstall_on_expiry": in.ReinstallOnExpiry}})
		return auditErr
	})
	return out, insErr
}

// DeleteException removes one exception by id.
func (s *Service) DeleteException(ctx context.Context, tenantID uuid.UUID, actor, exceptionID string) error {
	id, err := uuid.Parse(exceptionID)
	if err != nil {
		return errf(ErrInvalid, "bad exception id")
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var e PatchException
		if err := tx.QueryRow(ctx, `select id, scope, endpoint_id, group_id, package_id, owner, reason from patch_exceptions where id = $1`, id).Scan(&e.ID, &e.Scope, &e.EndpointID, &e.GroupID, &e.PackageID, &e.Owner, &e.Reason); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from patch_exceptions where id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "exception.deleted", ObjectType: "exception", ObjectID: id.String(), PackageID: e.PackageID,
			Details: map[string]any{"scope": e.Scope, "endpoint_id": e.EndpointID, "owner": e.Owner, "reason": e.Reason}})
	})
}

// ListExceptions returns all exceptions for a tenant.
func (s *Service) ListExceptions(ctx context.Context, tenantID uuid.UUID) ([]PatchException, error) {
	var out []PatchException
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, scope, endpoint_id, group_id, package_id, owner, reason, expires_at, reinstall_on_expiry, alerted_at, created_by, created_at
			from patch_exceptions
			order by expires_at asc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanException(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// ExpireExceptions removes expired exceptions and alerts on those within 7 days of expiry.
func (s *Service) ExpireExceptions(ctx context.Context, notify func(ctx context.Context, tenantID uuid.UUID, kind string, payload map[string]any) error) error {
	now := s.now()
	sevenDays := now.Add(7 * 24 * time.Hour)
	return s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// Alert on exceptions expiring within 7 days.
		rows, err := tx.Query(ctx, `
			select id, tenant_id, package_id, owner, reason, expires_at
			from patch_exceptions
			where expires_at > $1 and expires_at <= $2 and alerted_at is null`, now, sevenDays)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var eid uuid.UUID
			var tid uuid.UUID
			var pkg, owner, reason string
			var exp time.Time
			if err := rows.Scan(&eid, &tid, &pkg, &owner, &reason, &exp); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update patch_exceptions set alerted_at = $1 where id = $2`, now, eid); err != nil {
				return err
			}
			if notify != nil {
				_ = notify(ctx, tid, kindExpiringException, map[string]any{
					"exception_id": eid.String(), "package_id": pkg, "owner": owner,
					"reason": reason, "expires_at": exp, "days_left": int(exp.Sub(now).Hours() / 24),
				})
			}
		}
		// Remove expired exceptions.
		_, _ = tx.Exec(ctx, `delete from patch_exceptions where expires_at <= $1`, now)
		return nil
	})
}
