// Package reports is the Reports area (PRD 19): executive and operational
// reports over data the product already keeps, a custom report builder, and
// exports to CSV, Excel and PDF, with scheduled delivery and comparison with
// the previous period.
//
// # The query is built only from the registry
//
// A client never sends SQL, a table name or a column expression. It sends a
// Spec: a dataset id, column ids, filters as (column id, operator, value),
// group-by column ids and aggregates. Every id is looked up in the registry
// in this package (datasets.go), and only the server-authored expression the
// registry holds for it reaches the statement; every value is a numbered
// parameter. An id that is not registered is a validation error before any
// SQL is written. The statement runs inside db.InTenant, so row-level
// security scopes it to the caller's workspace whatever the expression says,
// with a statement timeout and a row cap so a broad report cannot hold the
// database.
//
// # People are not named
//
// The datasets carry devices, policies, channels and counts, never the
// person behind an event or incident (events.actor_user, incidents.user_ref)
// or the content (file paths, destinations, messages). Those are shown
// elsewhere through the pseudonymisation and case-opening rules
// (internal/server/people); a report a reader can export and schedule out of
// the product must not become a way around them.
package reports

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ColType is a column's value type, which decides the operators a filter
// may use on it and the aggregates that apply.
type ColType string

const (
	TString ColType = "string"
	TNumber ColType = "number"
	TTime   ColType = "time"
	TDate   ColType = "date"
	TBool   ColType = "bool"
)

// Column is one registered column. Expr is server-authored SQL over the
// dataset's FROM clause and is never sent to the client.
type Column struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Type        ColType  `json:"type"`
	Description string   `json:"description,omitempty"`
	Values      []string `json:"values,omitempty"`
	Expr        string   `json:"-"`
}

// Dataset is one source a report may read.
type Dataset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	// From is the FROM clause (without the keyword); Where, when set, is a
	// fixed condition every query over the dataset carries.
	From  string `json:"-"`
	Where string `json:"-"`
	// TimeColumn is the column a report period applies to; "" means the
	// dataset is the current state and a period does not narrow it.
	TimeColumn string `json:"time_column,omitempty"`
	// RequiresPeriod bounds a dataset that is too large to read whole (the
	// event store): a query over it always carries a period.
	RequiresPeriod bool     `json:"requires_period,omitempty"`
	Columns        []Column `json:"columns"`
	DefaultColumns []string `json:"default_columns"`
	// provider, for a dataset computed in Go rather than read from one
	// table, returns the parameter values From's $1..$n refer to (arrays,
	// unnested by the FROM clause). The query builder numbers its own
	// parameters after them.
	provider func(ctx context.Context, s *Service, tenantID uuid.UUID) ([]any, error)
	// providerArgs is how many parameters provider returns.
	providerArgs int
}

// Column returns the registered column with this id.
func (d *Dataset) Column(id string) (Column, bool) {
	for _, c := range d.Columns {
		if c.ID == id {
			return c, true
		}
	}
	return Column{}, false
}

// ErrInvalid wraps every error a caller should show as a 400.
var ErrInvalid = errors.New("reports: invalid request")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Message strips the ErrInvalid prefix for a 400's message.
func Message(err error) string {
	msg := err.Error()
	prefix := ErrInvalid.Error() + ": "
	if len(msg) > len(prefix) && msg[:len(prefix)] == prefix {
		return msg[len(prefix):]
	}
	return msg
}

// LookupDataset returns the registered dataset with this id.
func LookupDataset(id string) (*Dataset, bool) {
	for i := range registry {
		if registry[i].ID == id {
			return &registry[i], true
		}
	}
	return nil, false
}

// Datasets lists the registry, for the builder.
func Datasets() []Dataset { return registry }
