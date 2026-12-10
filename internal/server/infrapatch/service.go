// Package infrapatch is infrastructure patching (PRD 7.10, 7.11, 7.14,
// 7.15, 7.16): database engines, web servers and middleware, CPU microcode,
// hypervisors and network devices.
//
// # What it knows
//
// Servers report what they run in the patch inventory (agent kinds
// infra_db, infra_web, microcode and hypervisor, and the OS packages those
// come in). Network devices and hypervisor managers (vCenter, Proxmox) are
// targets registered with a sealed credential and read through the vendor's
// own API: the version, the images the vendor offers, a configuration
// backup. A vendor's security releases are advisory rows; a version below a
// release's fixed_in is exposed to its CVEs. Vendor content is fetched
// vendor-first by the device or the agent itself: the server never mirrors
// a firmware image or a package.
//
// # How a change happens
//
// Every change is an infra_changes row, and every one:
//
//   - is approved by a second person (never the requester, never an API
//     token) before anything runs;
//   - runs only inside its named maintenance window, and waits outside it;
//   - carries a declared recovery method, written before approval; nothing
//     here claims a change can always be rolled back, and a failed step
//     stops the change and points at that declared recovery rather than
//     attempting one;
//   - is staged: the first unit (a replica, a node, one device) is done
//     alone, and an operator continues to the rest;
//   - is audited, step by step.
//
// Host steps (pre-checks, the patch, a failover, post-checks) are signed
// scripts from the tenant's script library, run through the scripts
// service on the one device the step names. Vendor steps (a configuration
// backup, a firmware install, a vLCM remediation, a VM migration) are calls
// to the vendor's API through the address policy. Where a vendor has no
// safe API for an upgrade (Cisco IOS-XE, a device reached over SSH) the
// step is a guided manual one: the console lists what to do, and an
// operator confirms it was done before the change goes on.
package infrapatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Errors a caller maps to HTTP statuses.
var (
	ErrNotFound      = errors.New("infrapatch: not found")
	ErrInvalid       = errors.New("infrapatch: invalid")
	ErrConflict      = errors.New("infrapatch: conflict")
	ErrForbidden     = errors.New("infrapatch: forbidden")
	ErrUnavailable   = errors.New("infrapatch: vendor unavailable")
	ErrNotConfigured = errors.New("infrapatch: not configured")
	// ErrManualUpgrade is a driver saying the vendor offers no API path it
	// trusts for an upgrade: the step becomes a guided manual one.
	ErrManualUpgrade = errors.New("infrapatch: upgrade is a guided manual step on this vendor")
)

func errf(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

// Actor is who is acting: a person signed in, or the sweep.
type Actor struct {
	UserID uuid.UUID
	Email  string
	// Machine is true for a service-account or API-key token. A machine may
	// request a change but never approve one.
	Machine bool
}

// SystemActor is the background sweep advancing approved changes.
var SystemActor = Actor{Email: "system:infrapatch"}

// Options builds a Service.
type Options struct {
	DB     *store.DB
	Sealer pki.Sealer
	// Reach is the address policy for every vendor API call and HTTP probe.
	Reach siem.Reach
	// Hosts runs host steps on devices (the script library); nil means host
	// steps fail with "not configured".
	Hosts HostRunner
	// Drivers opens vendor drivers; nil uses the real ones.
	Drivers DriverFactory
	Log     *slog.Logger
	Now     func() time.Time
}

// Service is infrastructure patching.
type Service struct {
	db      *store.DB
	sealer  pki.Sealer
	reach   siem.Reach
	hosts   HostRunner
	drivers DriverFactory
	log     *slog.Logger
	now     func() time.Time
}

// New builds the service.
func New(o Options) *Service {
	s := &Service{db: o.DB, sealer: o.Sealer, reach: o.Reach, hosts: o.Hosts, drivers: o.Drivers, log: o.Log, now: o.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.drivers == nil {
		s.drivers = realDrivers{reach: o.Reach}
	}
	return s
}

// SetHosts wires the host runner after construction (the API builds the
// script service after this one).
func (s *Service) SetHosts(h HostRunner) { s.hosts = h }

// Ready reports whether the service can store credentials.
func (s *Service) Ready() bool { return s != nil && s.db != nil && s.sealer != nil }

// audit appends one audit row inside tx.
func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, a Actor, action, targetType, targetID string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	if a.UserID == uuid.Nil {
		detail["actor"] = a.Email
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	e := store.AuditEntry{TenantID: tenantID, ActorEmail: a.Email, Action: action,
		TargetType: targetType, TargetID: targetID, Detail: raw}
	if a.UserID != uuid.Nil {
		id := a.UserID
		e.ActorID = &id
	} else {
		e.ActorEmail = ""
	}
	_, err = s.db.AppendAuditTx(ctx, tx, e)
	return err
}

func clean(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func noRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
