package bundle

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/google/uuid"
)

// labelsFor loads a tenant's own custom label hierarchy.
//
// No source interface like datasetsFor/fingerprintsFor use: a label is a
// name and a rank, nothing sealed and nothing large enough to warrant the
// optional-service indirection those two need for their own reasons (a
// salt to unseal, a filter to carry). s.db already has a tenant_labels
// reader, so this just calls it and translates the shape.
func (s *Service) labelsFor(ctx context.Context, tenantID uuid.UUID) ([]detection.Label, error) {
	rows, err := s.db.ListTenantLabels(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: read tenant labels: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	out := make([]detection.Label, len(rows))
	for i, r := range rows {
		out[i] = detection.Label{Name: r.Name, Rank: r.Rank}
	}
	return out, nil
}

// vendorLabelsFor is the tenant's vendor-label maps in bundle form (R8): the
// agent raises a file carrying a mapped Purview label to the mapped label.
func (s *Service) vendorLabelsFor(ctx context.Context, tenantID uuid.UUID) ([]detection.VendorLabel, error) {
	rows, err := s.db.ListLabelVendorMaps(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: read vendor label maps: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	out := make([]detection.VendorLabel, len(rows))
	for i, r := range rows {
		out[i] = detection.VendorLabel{Vendor: r.Vendor, ID: r.VendorLabelID, Label: r.RankName}
	}
	return out, nil
}
