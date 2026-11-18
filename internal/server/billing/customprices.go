package billing

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Negotiated prices for one workspace. The platform operator sets them; they
// replace the list price for that workspace alone and for nothing else. The
// list price (Plans, the feature_prices catalogue) is untouched, so every other
// workspace, and every new one, is still charged what the catalogue says.
//
// The shape is stored as one jsonb value on the tenant's row (0089), so a
// price change is one write and the record of who made it lives on the
// platform audit chain. An empty value means "list prices".

// MaxCustomPaise bounds a negotiated unit price: Rs 1,00,000 per device or
// feature per month. A typo with two extra zeros is refused rather than billed.
const MaxCustomPaise = 100_000_00

// ErrCustomPrices is a negotiated price sheet that cannot be stored.
var ErrCustomPrices = errors.New("billing: invalid negotiated prices")

// PerDevicePrice is a negotiated per-device price, in paise per device per
// month, for each billing cycle. It replaces the plan's list price whatever
// the plan is -- which is how an Enterprise workspace, with no list price at
// all, gets a priced seat invoice.
type PerDevicePrice struct {
	MonthlyPaise int64 `json:"monthly_paise"`
	YearlyPaise  int64 `json:"yearly_paise"`
}

// CustomPrices is one workspace's negotiated price sheet.
type CustomPrices struct {
	// PerDevice, when set, is the seat price for the workspace's plan.
	PerDevice *PerDevicePrice `json:"per_device,omitempty"`
	// Features are metered per-endpoint prices keyed "product/feature", in
	// paise per endpoint per month. A feature not listed is at list price.
	Features map[string]int64 `json:"features,omitempty"`
	// Note is the operator's own reminder of what was agreed (contract
	// reference, discount reason). Never shown to the tenant's users.
	Note string `json:"note,omitempty"`
}

// Empty reports whether the sheet changes nothing.
func (c CustomPrices) Empty() bool {
	return c.PerDevice == nil && len(c.Features) == 0
}

// ParseCustomPrices reads the stored value. Empty and "{}" are an empty sheet.
func ParseCustomPrices(raw []byte) (CustomPrices, error) {
	var c CustomPrices
	if len(raw) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return CustomPrices{}, fmt.Errorf("%w: %v", ErrCustomPrices, err)
	}
	return c, nil
}

// Validate checks a sheet an operator is about to store: prices are
// non-negative and bounded, and every feature key names a real paid feature of
// its product (a free default is never priced; an unknown name is a typo that
// would otherwise sit in the column unused).
func (c CustomPrices) Validate() error {
	if len(c.Note) > 500 {
		return fmt.Errorf("%w: note is longer than 500 characters", ErrCustomPrices)
	}
	if p := c.PerDevice; p != nil {
		if p.MonthlyPaise < 0 || p.YearlyPaise < 0 ||
			p.MonthlyPaise > MaxCustomPaise || p.YearlyPaise > MaxCustomPaise {
			return fmt.Errorf("%w: per-device prices must be between 0 and %d paise", ErrCustomPrices, MaxCustomPaise)
		}
	}
	for key, paise := range c.Features {
		product, feature, ok := strings.Cut(key, "/")
		if !ok || product == "" || feature == "" {
			return fmt.Errorf("%w: %q is not a product/feature key", ErrCustomPrices, key)
		}
		if FeatureProduct(Feature(feature)) != Product(product) || !IsPaid(Feature(feature)) {
			return fmt.Errorf("%w: %q is not a paid feature", ErrCustomPrices, key)
		}
		if paise < 0 || paise > MaxCustomPaise {
			return fmt.Errorf("%w: %s must be between 0 and %d paise", ErrCustomPrices, key, MaxCustomPaise)
		}
	}
	return nil
}

// Marshal is the stored form: "{}" for an empty sheet.
func (c CustomPrices) Marshal() ([]byte, error) {
	if c.Empty() && c.Note == "" {
		return []byte("{}"), nil
	}
	return json.Marshal(c)
}

// PerSeatWith is PerSeat with a negotiated per-device price applied. The
// negotiated price applies to a workspace on any plan in the catalogue --
// Enterprise included -- and to nothing outside it: a trial or cancelled
// workspace is not charged per device, whatever was agreed.
func PerSeatWith(plan, cycle string, c CustomPrices) (int64, error) {
	if c.PerDevice != nil {
		if _, ok := Find(plan); ok {
			switch cycle {
			case CycleMonthly:
				return c.PerDevice.MonthlyPaise, nil
			case CycleYearly:
				return c.PerDevice.YearlyPaise, nil
			default:
				return 0, fmt.Errorf("%w: %q", ErrUnknownCycle, cycle)
			}
		}
	}
	return PerSeat(plan, cycle)
}

// MonthlyTotalWith is MonthlyTotal with a negotiated per-device price applied.
func MonthlyTotalWith(plan, cycle string, seats int, c CustomPrices) (int64, error) {
	if seats < 0 {
		return 0, fmt.Errorf("billing: negative seat count %d", seats)
	}
	per, err := PerSeatWith(plan, cycle, c)
	if err != nil {
		return 0, err
	}
	return per * int64(seats), nil
}

// customPriceSource prices a feature at the negotiated price when the sheet
// has one and at the underlying source's price otherwise.
type customPriceSource struct {
	base PriceSource
	over map[string]int64
}

// UnitPaise is the negotiated price for the feature, else the base price.
func (s customPriceSource) UnitPaise(product Product, feature Feature) int64 {
	if v, ok := s.over[string(product)+"/"+string(feature)]; ok {
		return v
	}
	return s.base.UnitPaise(product, feature)
}

// WithCustomPrices layers a workspace's negotiated feature prices over a
// source. An empty sheet returns the source itself.
func WithCustomPrices(src PriceSource, c CustomPrices) PriceSource {
	if len(c.Features) == 0 {
		return src
	}
	return customPriceSource{base: src, over: c.Features}
}
