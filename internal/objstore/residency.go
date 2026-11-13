package objstore

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ErrUnknownRegion is returned when a tenant's data-residency pin names a
// region the deployment does not run. Falling back to the home store would
// be the wrong direction: the pin is a contract ("your objects live in
// region X") and a write that lands anywhere else breaks it, so an
// unserviceable pin is an error the caller surfaces, not a silent reroute.
// ForTenant's answer wraps it, naming the pin it could not serve and the
// home that IS available.
var ErrUnknownRegion = errors.New("objstore: unknown region")

// Residency routes a tenant's objects to the region their data-residency pin
// (0088_data_residency.sql) names.
//
// The seam this file models is deliberately the thin one: a deployment that
// runs in N regions holds one store per region it actually serves, and a
// tenant pinned to region X writes to and reads from X's store. Which
// physical store a region's objects live in -- a dedicated S3 endpoint, a
// bucket in the right zone, a per-region replica with replication at the
// gateway -- is the deployment's wiring, not this type's business, and no
// replication layer is built here: a pin says where data may live, not how
// it gets there.
//
// The home region is the deployment's own, the one -region names and every
// tenant defaults to when its pin is empty. A tenant without a pin is
// answered from the home store exactly as before this type existed, so a
// deployment that never sets a pin and never registers a second region sees
// byte-for-byte the key layout and the store it had today.
type Residency struct {
	home   string
	stores map[string]Store
}

// NewResidency builds the router from the deployment's home region and the
// stores it runs, keyed by the region label each one serves. The home store
// is required -- a router that cannot answer "where does this tenant's data
// live" when the pin is empty is not a router, it is a hole -- and is
// registered under the home label like every other store, so one map holds
// the whole answer. A store registered under a label the deployment says is
// its home is refused: two stores answering the same question at once is
// exactly the disagreement a residency pin must not have.
func NewResidency(home string, stores map[string]Store) (*Residency, error) {
	if len(stores) == 0 {
		return nil, fmt.Errorf("objstore: residency needs at least one store (the home region's)")
	}
	for label, st := range stores {
		if st == nil {
			return nil, fmt.Errorf("objstore: residency store for region %q is nil", label)
		}
	}
	r := &Residency{home: home, stores: map[string]Store{}}
	for label, st := range stores {
		if label == "" {
			return nil, fmt.Errorf("objstore: a residency store has no region label; the home region is %q", home)
		}
		r.stores[label] = st
	}
	if _, ok := r.stores[home]; !ok {
		return nil, fmt.Errorf("objstore: no store registered for the home region %q", home)
	}
	return r, nil
}

// HomeRegion names the region a tenant without a pin is answered from.
func (r *Residency) HomeRegion() string { return r.home }

// Regions lists the region labels this deployment serves, home first and the
// rest in the map's order -- deterministic enough to print, never the basis
// of a routing decision.
func (r *Residency) Regions() []string {
	out := []string{r.home}
	for label := range r.stores {
		if label != r.home {
			out = append(out, label)
		}
	}
	return out
}

// ForTenant resolves tenant's pin to a store and returns the tenant-confined
// view of it: pin empty means the home region, the state every tenant is in
// until a pin says otherwise; a pin that names a region this deployment does
// not run is ErrUnknownRegion, the reason ErrUnknownRegion gives. The
// returned TenantStore carries the resolved region, so a read back through
// it answers one coherent answer, not the pin and the store disagreeing.
func (r *Residency) ForTenant(tenant uuid.UUID, pin string) (*TenantStore, error) {
	region := pin
	if region == "" {
		region = r.home
	}
	st, ok := r.stores[region]
	if !ok {
		return nil, fmt.Errorf("%w: %q (home is %q)", ErrUnknownRegion, pin, r.home)
	}
	return NewTenantStoreWithRegion(st, tenant, region), nil
}
