// Command dlp-server is the control plane: API, event ingest, and policy
// distribution.
//
// The API and ingest tiers are separate deployments of this binary, selected by
// -role, so they scale independently: a console outage must not stop ingestion,
// and an ingest backlog must not make the console unusable.
//
// Not implemented yet. Before the first handler is written, the cross-tenant
// isolation suite in docs/DATA_MODEL.md §1 must exist and pass.
package main

import (
	"flag"
	"fmt"
	"os"
)

var version = "0.0.0-dev"

func main() {
	var (
		role    = flag.String("role", "api", "api | ingest | worker")
		tenancy = flag.String("tenancy", "multi", "multi | single (single = private edition)")
		addr    = flag.String("addr", ":8443", "listen address")
	)
	flag.Parse()

	fmt.Printf("dlp-server %s (role=%s tenancy=%s addr=%s)\n", version, *role, *tenancy, *addr)
	fmt.Fprintln(os.Stderr, "not implemented: see docs/ROADMAP.md milestone M1")
	os.Exit(1)
}
