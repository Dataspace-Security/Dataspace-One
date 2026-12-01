package patch

import (
	"bytes"
	"context"
	"encoding/csv"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// recordEndpointHistory appends one row to patch_endpoint_history for a
// target's state transition.
func recordEndpointHistory(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, endpointID, deploymentID, packageID, state string, exitCode int, detail string) error {
	_, err := tx.Exec(ctx, `
		insert into patch_endpoint_history (tenant_id, endpoint_id, deployment_id, package_id, state, exit_code, detail, reported_at)
		values ($1,$2,$3,$4,$5,$6,$7,$8)`,
		tenantID, endpointID, deploymentID, packageID, state, exitCode, truncate(detail, 500), time.Now())
	return err
}

// EndpointHistoryEntry is one row from patch_endpoint_history.
type EndpointHistoryEntry struct {
	ID           uuid.UUID `json:"id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	EndpointID   string    `json:"endpoint_id"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	PackageID    string    `json:"package_id,omitempty"`
	State        string    `json:"state"`
	ExitCode     int       `json:"exit_code,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	ReportedAt   time.Time `json:"reported_at"`
}

// ListEndpointHistory returns the patch history for one endpoint, newest first (G-55).
func (s *Service) ListEndpointHistory(ctx context.Context, tenantID uuid.UUID, endpointID string, limit int) ([]EndpointHistoryEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := []EndpointHistoryEntry{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, endpoint_id, deployment_id, package_id, state, exit_code, detail, reported_at
			from patch_endpoint_history
			where endpoint_id = $1
			order by reported_at desc
			limit $2`, endpointID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e EndpointHistoryEntry
			if err := rows.Scan(&e.ID, &e.TenantID, &e.EndpointID, &e.DeploymentID, &e.PackageID, &e.State, &e.ExitCode, &e.Detail, &e.ReportedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// EndpointHistoryCSV exports an endpoint's patch history as CSV bytes (G-55).
func (s *Service) EndpointHistoryCSV(ctx context.Context, tenantID uuid.UUID, endpointID string) ([]byte, error) {
	rows, err := s.ListEndpointHistory(ctx, tenantID, endpointID, 1000)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"reported_at", "endpoint_id", "deployment_id", "package_id", "state", "exit_code", "detail"})
	for _, r := range rows {
		_ = w.Write([]string{
			r.ReportedAt.UTC().Format(time.RFC3339),
			r.EndpointID,
			r.DeploymentID,
			r.PackageID,
			r.State,
			strconv.Itoa(r.ExitCode),
			r.Detail,
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// RequestDeviceRestart marks reboot_requested_at on the endpoint and wakes the
// device so the next sync delivers RestartRequested (G-56).
func (s *Service) RequestDeviceRestart(ctx context.Context, tenantID uuid.UUID, actor, endpointID, reason string) (time.Time, error) {
	if err := requireReason(reason); err != nil {
		return time.Time{}, err
	}
	now := s.now().UTC()
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update patch_endpoints set reboot_requested_at = $2
			where endpoint_id = $1 and retired_at = ''`,
			endpointID, now.Format(time.RFC3339))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "endpoint %s", endpointID)
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor:      actor,
			Action:     "endpoint.restart_requested",
			ObjectType: "endpoint",
			ObjectID:   endpointID,
			Details:    map[string]any{"reason": reason, "requested_at": now.Format(time.RFC3339)},
		})
	})
	if err != nil {
		return time.Time{}, err
	}
	if devID, parseErr := uuid.Parse(endpointID); parseErr == nil && s.notify != nil {
		s.notify(tenantID, devID)
	}
	return now, nil
}

// EndpointMetaInput updates site, owner, and criticality on one or more endpoints (G-57).
type EndpointMetaInput struct {
	Site        *string `json:"site,omitempty"`
	Owner       *string `json:"owner,omitempty"`
	Criticality *string `json:"criticality,omitempty"`
}

// BulkUpdateEndpointMeta updates site, owner, and/or criticality for a set of
// endpoints in a single audited transaction (G-57).
func (s *Service) BulkUpdateEndpointMeta(ctx context.Context, tenantID uuid.UUID, actor string, endpointIDs []string, in EndpointMetaInput) (int, error) {
	if len(endpointIDs) == 0 {
		return 0, errf(ErrInvalid, "at least one endpoint_id is required")
	}
	if in.Site == nil && in.Owner == nil && in.Criticality == nil {
		return 0, errf(ErrInvalid, "at least one of site, owner, or criticality is required")
	}
	if in.Criticality != nil {
		switch strings.ToLower(strings.TrimSpace(*in.Criticality)) {
		case "", "low", "medium", "high", "critical":
		default:
			return 0, errf(ErrInvalid, "criticality must be low, medium, high, critical, or empty")
		}
	}
	var updated int
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, id := range endpointIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			var curSite, curOwner, curCrit string
			if err := tx.QueryRow(ctx, `select site, owner, criticality from patch_endpoints where endpoint_id = $1`, id).
				Scan(&curSite, &curOwner, &curCrit); err != nil {
				if noRows(err) {
					return errf(ErrNotFound, "endpoint %s", id)
				}
				return err
			}
			nextSite, nextOwner, nextCrit := curSite, curOwner, curCrit
			if in.Site != nil {
				nextSite = truncate(strings.TrimSpace(*in.Site), 120)
			}
			if in.Owner != nil {
				nextOwner = truncate(strings.TrimSpace(*in.Owner), 200)
			}
			if in.Criticality != nil {
				nextCrit = strings.ToLower(strings.TrimSpace(*in.Criticality))
			}
			if _, err := tx.Exec(ctx, `
				update patch_endpoints set site = $2, owner = $3, criticality = $4
				where endpoint_id = $1`, id, nextSite, nextOwner, nextCrit); err != nil {
				return err
			}
			updated++
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor:      actor,
			Action:     "endpoint.metadata_updated",
			ObjectType: "endpoint",
			ObjectID:   strings.Join(endpointIDs, ","),
			Details: map[string]any{
				"count":       updated,
				"site":        in.Site,
				"owner":       in.Owner,
				"criticality": in.Criticality,
			},
		})
	})
	return updated, err
}
