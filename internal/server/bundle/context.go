package bundle

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// contextFor fills the bundle's policy context and classification settings
// (PRD 3.2, 1.4): business hours, the corporate network, the classification
// rules with their groups expanded, and label inheritance.
//
// Read at signing, for every bundle including a restore, the same as the
// corporate domains: they are workspace configuration, not policy, and a
// restore that brought back last month's corporate subnets would quietly put
// devices on or off the corporate network. Each is omitted when unset, so a
// workspace that configures none of them gets a byte-identical bundle.
func (s *Service) contextFor(ctx context.Context, tenantID uuid.UUID, b *policy.Bundle) error {
	pc, err := s.db.PolicyContextSettings(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("bundle: policy context: %w", err)
	}
	b.BusinessHours = pc.BusinessHours()
	b.CorporateNetwork = pc.CorporateNetwork()

	cs, err := s.db.ClassificationSettings(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("bundle: classification settings: %w", err)
	}
	b.LabelInheritance = cs.LabelInheritance

	rules, err := ClassificationRules(ctx, s.db, tenantID)
	if err != nil {
		return err
	}
	b.ClassificationRules = rules
	return nil
}

// ClassificationRules is the tenant's enabled classification rules in bundle
// form, directory groups expanded into their members' addresses. Nil when
// there are none.
func ClassificationRules(ctx context.Context, db *store.DB, tenantID uuid.UUID) ([]policy.ClassificationRule, error) {
	stored, err := db.ListClassificationRules(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: classification rules: %w", err)
	}
	var rules []policy.ClassificationRule
	for _, r := range stored {
		if r.Enabled {
			rules = append(rules, r.Policy())
		}
	}
	if refs := policy.ReferencedClassificationGroups(rules); len(refs) > 0 {
		members, err := db.DirectoryGroupMembers(ctx, tenantID, refs)
		if err != nil {
			return nil, fmt.Errorf("bundle: classification groups: %w", err)
		}
		policy.ExpandClassificationGroups(rules, members)
	}
	return rules, nil
}
