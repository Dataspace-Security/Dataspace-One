package main

import "fmt"

// role is which surface of the one binary this process runs. The binary is a
// single artefact selected by -role so the tiers scale independently: a console
// outage must not stop ingestion, and an ingest backlog must not make the
// console unusable.
//
//   - api serves the console/admin/superadmin/read surface and the
//     console-driven background workers only.
//   - ingest serves the agent mTLS listener and the event pipeline plus the
//     workers that surface needs.
//   - combined is today's everything-in-one process: both surfaces on one node,
//     the right default for a single-box or on-prem install.
type role string

const (
	roleAPI      role = "api"
	roleIngest   role = "ingest"
	roleCombined role = "combined"
)

// parseRole maps a -role string to a role, naming the valid set on an unknown
// value. Kept a plain value with no new package or dependency, matching the
// existing -role string flag.
func parseRole(s string) (role, error) {
	switch role(s) {
	case roleAPI, roleIngest, roleCombined:
		return role(s), nil
	default:
		return "", fmt.Errorf("role %q is not valid; use one of api, ingest, combined", s)
	}
}

// ServesConsole reports whether this role builds the console/admin/superadmin
// surface and the console-driven workers. True for api and combined.
func (r role) ServesConsole() bool {
	return r == roleAPI || r == roleCombined
}

// RunsIngest reports whether this role builds the agent mTLS listener and the
// ingest pipeline. True for ingest and combined.
func (r role) RunsIngest() bool {
	return r == roleIngest || r == roleCombined
}
