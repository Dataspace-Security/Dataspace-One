package api

import (
	"context"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/billing"
)

// Price sources for the commercial core, selected by deployment shape -- the
// concrete other half of billing.PriceSource (resolution.go), which stays pure
// and imports neither the store nor the license package.
//
// Two sources, matching Phase 4's design:
//   - SaaS: the live feature_prices catalogue a superadmin edits (dbPriceSource).
//   - On-prem: the signed dslic2 licence grant, never a live table
//     (licensePriceSource). The licence is the authority; there is no catalogue
//     to edit.
//
// A small selector (s.priceSource) chooses the licence source when a licence
// is configured and the DB catalogue otherwise.

// dbPriceSource prices a feature from the deployment-wide feature_prices
// catalogue, loaded once into a map so UnitPaise is a lookup. A feature absent
// from the catalogue falls back to the compiled-in placeholder, the same
// fallback CataloguePrices gives, so metering never prices at zero by
// accident.
type dbPriceSource struct {
	prices map[priceKey]int64
}

type priceKey struct {
	product billing.Product
	feature billing.Feature
}

// newDBPriceSource builds a source from catalogue rows.
func newDBPriceSource(rows []priceRow) dbPriceSource {
	m := make(map[priceKey]int64, len(rows))
	for _, r := range rows {
		m[priceKey{product: billing.Product(r.Product), feature: billing.Feature(r.Feature)}] = r.PricePaise
	}
	return dbPriceSource{prices: m}
}

// priceRow is the catalogue shape the source needs, decoupled from the store
// type so this file imports only billing and license.
type priceRow struct {
	Product    string
	Feature    string
	PricePaise int64
}

// UnitPaise returns the catalogue price, or the compiled-in placeholder when
// the catalogue has no row for the feature.
func (s dbPriceSource) UnitPaise(product billing.Product, feature billing.Feature) int64 {
	if v, ok := s.prices[priceKey{product: product, feature: feature}]; ok {
		return v
	}
	return billing.PlaceholderPaise(feature)
}

// licensePriceSource prices a feature from a dslic2 licence grant's optional
// per-feature price list. A grant with no price for a feature (the common
// case, since dslic1-derived grants carry none) falls back to the placeholder,
// so an on-prem deployment is never left unable to price a metered feature.
type licensePriceSource struct {
	grant license.Grant
}

// UnitPaise returns the grant's price for the feature, or the placeholder when
// the grant does not price it. The grant's product is not re-checked here: the
// resolver only ever asks this source for that product's own features.
func (s licensePriceSource) UnitPaise(_ billing.Product, feature billing.Feature) int64 {
	if s.grant.Prices != nil {
		if v, ok := s.grant.Prices[string(feature)]; ok {
			return v
		}
	}
	return billing.PlaceholderPaise(feature)
}

// priceSource selects the price source for this deployment: the licence grant
// when one is configured (on-prem), the DB catalogue otherwise (SaaS). It is
// deliberately small and total so a caller can use it without error handling;
// a catalogue read failure degrades to the placeholder source rather than
// failing a price lookup.
func (s *Server) priceSource(ctx context.Context) billing.PriceSource {
	if s.licenceGoverned {
		return licensePriceSource{grant: s.licenceGrant}
	}
	rows, err := s.db.ListFeaturePrices(ctx)
	if err != nil {
		s.log.Warn("could not load the price catalogue; using placeholder prices", "err", err)
		return billing.CataloguePrices{}
	}
	out := make([]priceRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, priceRow{Product: r.Product, Feature: r.Feature, PricePaise: r.PricePaise})
	}
	return newDBPriceSource(out)
}
