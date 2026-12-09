package patch

import (
	"context"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Software deployment (PRD 42): a self-service catalogue, required and
// available assignments by group, and dependencies between packages.
//
//   - An administrator publishes an approved package from the catalogue as
//     an app, with a name and description people understand, and says
//     whether installing it needs an approval.
//   - An assignment gives an app to a device group (or every device).
//     "required" installs it: a deployment through that group, which waits
//     for the deployment approvals like any other. "available" lists it for
//     the people on those devices, who ask for it from their device (the
//     agent's API) or the portal.
//   - A request for an app that needs no approval becomes a one-device
//     deployment at once, started under the catalogue's standing approval
//     ("system:catalogue", which counts as the one other approval of a
//     default deployment but never as one of two people). One that needs
//     approval waits for an administrator.
//   - Uninstalling software the workspace blocklists is the existing block
//     with "uninstall" (blocklist.go); the console shows it with the
//     catalogue.
//   - A package may depend on others. The dispatcher holds an install on a
//     device until every package it depends on is installed there, so a
//     chain installs in order.

// CatalogueApp is one published app.
type CatalogueApp struct {
	ID               uuid.UUID  `json:"id"`
	PackageID        string     `json:"package_id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	Category         string     `json:"category"`
	RequiresApproval bool       `json:"requires_approval"`
	PublishedBy      string     `json:"published_by"`
	PublishedAt      time.Time  `json:"published_at"`
	RetiredAt        *time.Time `json:"retired_at,omitempty"`
	// Assignments are filled on the admin list.
	Assignments []AppAssignment `json:"assignments"`
	// Request is this device's latest request, on the device list.
	Request *AppRequest `json:"request,omitempty"`
}

// AppAssignment gives an app to a group.
type AppAssignment struct {
	ID           uuid.UUID  `json:"id"`
	AppID        uuid.UUID  `json:"app_id"`
	GroupID      *uuid.UUID `json:"group_id,omitempty"`
	GroupName    string     `json:"group_name"`
	Intent       string     `json:"intent"`
	DeploymentID string     `json:"deployment_id,omitempty"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
}

// AppRequest is an end user's request.
type AppRequest struct {
	ID           uuid.UUID  `json:"id"`
	AppID        uuid.UUID  `json:"app_id"`
	AppName      string     `json:"app_name,omitempty"`
	DeviceID     uuid.UUID  `json:"device_id"`
	Hostname     string     `json:"hostname,omitempty"`
	RequestedBy  string     `json:"requested_by"`
	Note         string     `json:"note"`
	State        string     `json:"state"`
	DeploymentID string     `json:"deployment_id,omitempty"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
}

// AppInput is what an administrator publishes.
type AppInput struct {
	PackageID        string `json:"package_id"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Category         string `json:"category"`
	RequiresApproval bool   `json:"requires_approval"`
}

const appCols = `id, package_id, name, description, category, requires_approval, published_by, published_at, retired_at`

func scanApp(sc interface{ Scan(...any) error }) (CatalogueApp, error) {
	var a CatalogueApp
	err := sc.Scan(&a.ID, &a.PackageID, &a.Name, &a.Description, &a.Category, &a.RequiresApproval, &a.PublishedBy,
		&a.PublishedAt, &a.RetiredAt)
	a.Assignments = []AppAssignment{}
	return a, err
}

// PublishApp publishes an approved package.
func (s *Service) PublishApp(ctx context.Context, tenantID uuid.UUID, actor string, in AppInput) (CatalogueApp, error) {
	in.Name, in.Description, in.Category = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description), strings.TrimSpace(in.Category)
	if in.Name == "" || len(in.Name) > 120 || len(in.Description) > 2000 || len(in.Category) > 60 {
		return CatalogueApp{}, errf(ErrInvalid, "a name (1-120 characters) is required; description up to 2000, category up to 60")
	}
	var out CatalogueApp
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, in.PackageID)
		if err != nil {
			return err
		}
		if p.State != "approved" {
			return errf(ErrConflict, "only an approved package can be published (this one is %s)", p.State)
		}
		if blocked, err := packageBlocked(ctx, tx, in.PackageID); err != nil {
			return err
		} else if blocked {
			return errf(ErrConflict, "package %s is blocked", in.PackageID)
		}
		id := store.NewID()
		out, err = scanApp(tx.QueryRow(ctx, `
			insert into patch_catalogue_apps (id, tenant_id, package_id, name, description, category, requires_approval, published_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8)
			on conflict (tenant_id, package_id) do update set name = excluded.name, description = excluded.description,
				category = excluded.category, requires_approval = excluded.requires_approval, retired_at = null
			returning `+appCols, id, tenantID, in.PackageID, in.Name, in.Description, in.Category, in.RequiresApproval, actor))
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_published", ObjectType: "catalogue_app",
			ObjectID: out.ID.String(), PackageID: in.PackageID,
			Details: map[string]any{"name": in.Name, "requires_approval": in.RequiresApproval}})
	})
	return out, err
}

// RetireApp takes an app out of the catalogue. Installed copies stay.
func (s *Service) RetireApp(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var pkg string
		err := tx.QueryRow(ctx, `update patch_catalogue_apps set retired_at = now() where id = $1 and retired_at is null
			returning package_id`, id).Scan(&pkg)
		if noRows(err) {
			return errf(ErrNotFound, "app %s", id)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_retired", ObjectType: "catalogue_app",
			ObjectID: id.String(), PackageID: pkg})
	})
}

// ListApps returns the catalogue with its assignments.
func (s *Service) ListApps(ctx context.Context, tenantID uuid.UUID) ([]CatalogueApp, error) {
	out := []CatalogueApp{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+appCols+` from patch_catalogue_apps order by retired_at nulls first, category, name`)
		if err != nil {
			return err
		}
		idx := map[uuid.UUID]int{}
		for rows.Next() {
			a, err := scanApp(rows)
			if err != nil {
				rows.Close()
				return err
			}
			idx[a.ID] = len(out)
			out = append(out, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		as, err := tx.Query(ctx, `
			select a.id, a.app_id, a.group_id, coalesce(g.name, ''), a.intent, a.deployment_id, a.created_by, a.created_at
			from patch_app_assignments a left join device_groups g on g.id = a.group_id
			order by a.created_at`)
		if err != nil {
			return err
		}
		defer as.Close()
		for as.Next() {
			var x AppAssignment
			if err := as.Scan(&x.ID, &x.AppID, &x.GroupID, &x.GroupName, &x.Intent, &x.DeploymentID, &x.CreatedBy, &x.CreatedAt); err != nil {
				return err
			}
			if x.GroupID == nil {
				x.GroupName = "All devices"
			}
			if i, ok := idx[x.AppID]; ok {
				out[i].Assignments = append(out[i].Assignments, x)
			}
		}
		return as.Err()
	})
	return out, err
}

// AssignApp gives an app to a group (nil: every device). A required
// assignment creates the deployment that installs it; it waits for approval
// like any deployment. Assigning again replaces the intent.
func (s *Service) AssignApp(ctx context.Context, tenantID uuid.UUID, actor string, appID uuid.UUID, groupID *uuid.UUID, intent string) (AppAssignment, error) {
	if intent != "required" && intent != "available" {
		return AppAssignment{}, errf(ErrInvalid, "intent must be required or available")
	}
	var out AppAssignment
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		app, err := scanApp(tx.QueryRow(ctx, `select `+appCols+` from patch_catalogue_apps where id = $1`, appID))
		if noRows(err) {
			return errf(ErrNotFound, "app %s", appID)
		}
		if err != nil {
			return err
		}
		if app.RetiredAt != nil {
			return errf(ErrConflict, "app %s is retired", app.Name)
		}
		group := "all"
		if groupID != nil {
			if err := tx.QueryRow(ctx, `select name from device_groups where id = $1`, *groupID).Scan(&group); noRows(err) {
				return errf(ErrNotFound, "device group %s", groupID)
			} else if err != nil {
				return err
			}
		}
		depID := ""
		if intent == "required" {
			n := NewDeployment{
				PackageID: app.PackageID, Name: truncate("Required: "+app.Name+" ("+group+")", 200),
				Rings:         []Ring{{Name: group, Groups: []string{group}}},
				RingMode:      RingModeGroups,
				Justification: "required app assignment from the self-service catalogue",
				MaxRetries:    2, MaxFailurePct: 20,
				// People may put it off for a week, then it installs.
				Deadline: s.now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339),
			}
			if err := n.validate(); err != nil {
				return err
			}
			d, err := s.createDeploymentTx(ctx, tx, tenantID, actor, n)
			if err != nil {
				return err
			}
			depID = d.DeploymentID
		}
		out = AppAssignment{AppID: appID, GroupID: groupID, GroupName: group, Intent: intent, DeploymentID: depID, CreatedBy: actor}
		if err := tx.QueryRow(ctx, `
			insert into patch_app_assignments (id, tenant_id, app_id, group_id, intent, deployment_id, created_by)
			values ($1,$2,$3,$4,$5,$6,$7)
			on conflict (tenant_id, app_id, coalesce(group_id, '00000000-0000-0000-0000-000000000000'::uuid))
			do update set intent = excluded.intent, deployment_id = excluded.deployment_id, created_by = excluded.created_by,
				created_at = now()
			returning id, created_at`, store.NewID(), tenantID, appID, groupID, intent, depID, actor).Scan(&out.ID, &out.CreatedAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_assigned", ObjectType: "catalogue_app",
			ObjectID: appID.String(), PackageID: app.PackageID,
			Details: map[string]any{"group": group, "intent": intent, "deployment_id": depID}})
	})
	return out, err
}

// UnassignApp removes an assignment. A required assignment's deployment is
// left as it is (cancel it on its own page).
func (s *Service) UnassignApp(ctx context.Context, tenantID uuid.UUID, actor string, assignmentID uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var appID uuid.UUID
		var intent string
		err := tx.QueryRow(ctx, `delete from patch_app_assignments where id = $1 returning app_id, intent`, assignmentID).Scan(&appID, &intent)
		if noRows(err) {
			return errf(ErrNotFound, "assignment %s", assignmentID)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_unassigned", ObjectType: "catalogue_app",
			ObjectID: appID.String(), Details: map[string]any{"assignment": assignmentID.String(), "intent": intent}})
	})
}

// DeviceCatalogue is what the person at one device may install: every app
// assigned (available or required) to the device's group or to all devices,
// with the device's latest request for each.
func (s *Service) DeviceCatalogue(ctx context.Context, tenantID, deviceID uuid.UUID) ([]CatalogueApp, error) {
	out := []CatalogueApp{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		gid, err := deviceGroupTx(ctx, tx, deviceID.String())
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select distinct `+prefixed("c.", appCols)+`
			from patch_catalogue_apps c join patch_app_assignments a on a.app_id = c.id
			where c.retired_at is null and (a.group_id is null or a.group_id = $1)
			order by c.category, c.name`, gid)
		if err != nil {
			return err
		}
		for rows.Next() {
			a, err := scanApp(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			r, err := scanAppRequest(tx.QueryRow(ctx, `select `+reqCols+` from patch_app_requests r
				where r.app_id = $1 and r.device_id = $2 order by r.created_at desc limit 1`, out[i].ID, deviceID))
			if err == nil {
				out[i].Request = &r
			} else if !noRows(err) {
				return err
			}
		}
		return nil
	})
	return out, err
}

func prefixed(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = p + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

const reqCols = `r.id, r.app_id, r.device_id, r.requested_by, r.note, r.state, r.deployment_id, r.decided_by, r.decision_note,
	r.created_at, r.decided_at`

func scanAppRequest(sc interface{ Scan(...any) error }) (AppRequest, error) {
	var r AppRequest
	err := sc.Scan(&r.ID, &r.AppID, &r.DeviceID, &r.RequestedBy, &r.Note, &r.State, &r.DeploymentID, &r.DecidedBy,
		&r.DecisionNote, &r.CreatedAt, &r.DecidedAt)
	return r, err
}

// RequestApp is an end user's request from their device. requestedBy is
// who the device says is signed in; the device itself comes from its
// certificate. The app must be assigned to the device's group.
func (s *Service) RequestApp(ctx context.Context, tenantID, deviceID, appID uuid.UUID, requestedBy, note string) (AppRequest, error) {
	var out AppRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		gid, err := deviceGroupTx(ctx, tx, deviceID.String())
		if err != nil {
			return err
		}
		app, err := scanApp(tx.QueryRow(ctx, `
			select `+prefixed("c.", appCols)+` from patch_catalogue_apps c
			where c.id = $1 and c.retired_at is null and exists (
				select 1 from patch_app_assignments a where a.app_id = c.id and (a.group_id is null or a.group_id = $2))`, appID, gid))
		if noRows(err) {
			return errf(ErrNotFound, "app %s is not available on this device", appID)
		}
		if err != nil {
			return err
		}
		var open int
		if err := tx.QueryRow(ctx, `select count(*) from patch_app_requests where app_id = $1 and device_id = $2
			and state in ('pending', 'deploying')`, appID, deviceID).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return errf(ErrConflict, "this app has already been asked for on this device")
		}
		id := store.NewID()
		out, err = scanAppRequest(tx.QueryRow(ctx, `
			insert into patch_app_requests as r (id, tenant_id, app_id, device_id, requested_by, note)
			values ($1,$2,$3,$4,$5,$6) returning `+reqCols, id, tenantID, appID, deviceID,
			truncate(strings.TrimSpace(requestedBy), 200), truncate(strings.TrimSpace(note), 500)))
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "device:" + deviceID.String(), Action: "patch.app_requested",
			ObjectType: "catalogue_app", ObjectID: appID.String(), PackageID: app.PackageID,
			Details: map[string]any{"request_id": id.String(), "requested_by": out.RequestedBy, "needs_approval": app.RequiresApproval}}); err != nil {
			return err
		}
		if app.RequiresApproval {
			return nil
		}
		return s.deployAppRequest(ctx, tx, tenantID, app, &out, "system:catalogue", "")
	})
	return out, err
}

// deployAppRequest creates and starts the one-device deployment.
func (s *Service) deployAppRequest(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, app CatalogueApp, r *AppRequest, decidedBy, note string) error {
	var host string
	if err := tx.QueryRow(ctx, `select hostname from devices where id = $1`, r.DeviceID).Scan(&host); err != nil {
		return err
	}
	n := NewDeployment{
		PackageID: app.PackageID, Name: DeviceDeploymentName(app.Name, host),
		Rings:    []Ring{{Name: host, Groups: []string{"endpoint:" + r.DeviceID.String()}}},
		RingMode: RingModeGroups, Justification: "self-service request " + r.ID.String(),
		IgnoreWindows: true, MaxRetries: 2, MaxFailurePct: 100,
		// The person asked for it: no "install later?" prompt back at them.
		AdminOnly: true,
	}
	if err := n.validate(); err != nil {
		return err
	}
	d, err := s.createDeploymentTx(ctx, tx, tenantID, "system:selfservice", n)
	if err != nil {
		return err
	}
	started, err := s.approveAs(ctx, tx, tenantID, d, []Approval{{By: "system:catalogue", Reason: "published in the self-service catalogue"}})
	if err != nil {
		return err
	}
	*r = AppRequest{ID: r.ID, AppID: r.AppID, DeviceID: r.DeviceID, RequestedBy: r.RequestedBy, Note: r.Note,
		CreatedAt: r.CreatedAt, State: "deploying", DeploymentID: d.DeploymentID, DecidedBy: decidedBy, DecisionNote: note}
	if _, err := tx.Exec(ctx, `update patch_app_requests set state = 'deploying', deployment_id = $2, decided_by = $3,
		decision_note = $4, decided_at = now() where id = $1`, r.ID, d.DeploymentID, decidedBy, truncate(note, 500)); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: decidedBy, Action: "patch.app_request_deployed", ObjectType: "catalogue_app",
		ObjectID: app.ID.String(), PackageID: app.PackageID,
		Details: map[string]any{"request_id": r.ID.String(), "deployment_id": d.DeploymentID, "device": r.DeviceID.String(), "started": started}})
}

// ListAppRequests returns requests, pending first.
func (s *Service) ListAppRequests(ctx context.Context, tenantID uuid.UUID) ([]AppRequest, error) {
	out := []AppRequest{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+reqCols+`, c.name, coalesce(d.hostname, '')
			from patch_app_requests r join patch_catalogue_apps c on c.id = r.app_id
			left join devices d on d.id = r.device_id
			order by (r.state = 'pending') desc, r.created_at desc limit 500`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AppRequest
			if err := rows.Scan(&r.ID, &r.AppID, &r.DeviceID, &r.RequestedBy, &r.Note, &r.State, &r.DeploymentID, &r.DecidedBy,
				&r.DecisionNote, &r.CreatedAt, &r.DecidedAt, &r.AppName, &r.Hostname); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DecideAppRequest approves (deploys) or rejects a pending request.
func (s *Service) DecideAppRequest(ctx context.Context, tenantID uuid.UUID, actor string, reqID uuid.UUID, approve bool, note string) (AppRequest, error) {
	var out AppRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := scanAppRequest(tx.QueryRow(ctx, `select `+reqCols+` from patch_app_requests r where r.id = $1 for update`, reqID))
		if noRows(err) {
			return errf(ErrNotFound, "request %s", reqID)
		}
		if err != nil {
			return err
		}
		if r.State != "pending" {
			return errf(ErrConflict, "this request is %s", r.State)
		}
		app, err := scanApp(tx.QueryRow(ctx, `select `+appCols+` from patch_catalogue_apps where id = $1`, r.AppID))
		if err != nil {
			return err
		}
		if !approve {
			if _, err := tx.Exec(ctx, `update patch_app_requests set state = 'rejected', decided_by = $2, decision_note = $3,
				decided_at = now() where id = $1`, reqID, actor, truncate(note, 500)); err != nil {
				return err
			}
			r.State, r.DecidedBy, r.DecisionNote = "rejected", actor, note
			out = r
			return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_request_rejected", ObjectType: "catalogue_app",
				ObjectID: app.ID.String(), PackageID: app.PackageID, Details: map[string]any{"request_id": reqID.String(), "note": note}})
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.app_request_approved", ObjectType: "catalogue_app",
			ObjectID: app.ID.String(), PackageID: app.PackageID, Details: map[string]any{"request_id": reqID.String(), "note": note}}); err != nil {
			return err
		}
		if err := s.deployAppRequest(ctx, tx, tenantID, app, &r, actor, note); err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

// --- Dependencies ---------------------------------------------------------

// PackageDependency says PackageID needs DependsOn installed first.
type PackageDependency struct {
	PackageID string    `json:"package_id"`
	DependsOn string    `json:"depends_on"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// ListDependencies returns every dependency.
func (s *Service) ListDependencies(ctx context.Context, tenantID uuid.UUID) ([]PackageDependency, error) {
	out := []PackageDependency{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select package_id, depends_on, created_by, created_at from patch_package_dependencies
			order by package_id, depends_on`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d PackageDependency
			if err := rows.Scan(&d.PackageID, &d.DependsOn, &d.CreatedBy, &d.CreatedAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// SetDependencies replaces what packageID depends on. A cycle is refused:
// two packages each waiting for the other would never install.
func (s *Service) SetDependencies(ctx context.Context, tenantID uuid.UUID, actor, packageID string, dependsOn []string) error {
	if len(dependsOn) > 20 {
		return errf(ErrInvalid, "a package may depend on at most 20 others")
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.loadPackage(ctx, tx, packageID); err != nil {
			return err
		}
		clean := []string{}
		for _, d := range dependsOn {
			d = strings.TrimSpace(d)
			if d == "" || d == packageID || contains(clean, d) {
				continue
			}
			if _, err := s.loadPackage(ctx, tx, d); err != nil {
				return err
			}
			clean = append(clean, d)
		}
		if _, err := tx.Exec(ctx, `delete from patch_package_dependencies where package_id = $1`, packageID); err != nil {
			return err
		}
		for _, d := range clean {
			if _, err := tx.Exec(ctx, `insert into patch_package_dependencies (tenant_id, package_id, depends_on, created_by)
				values ($1,$2,$3,$4)`, tenantID, packageID, d, actor); err != nil {
				return err
			}
		}
		var cycle bool
		if err := tx.QueryRow(ctx, `
			with recursive walk(pkg) as (
				select depends_on from patch_package_dependencies where package_id = $1
				union
				select d.depends_on from patch_package_dependencies d join walk w on d.package_id = w.pkg
			)
			select exists (select 1 from walk where pkg = $1)`, packageID).Scan(&cycle); err != nil {
			return err
		}
		if cycle {
			return errf(ErrInvalid, "that would make a cycle: %s would end up waiting for itself", packageID)
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.dependencies_set", ObjectType: "package",
			ObjectID: packageID, PackageID: packageID, Details: map[string]any{"depends_on": clean}})
	})
}

// missingDependencyTx returns the first package packageID depends on that is
// not yet installed on the endpoint, or "". Installed means a target of any
// deployment of it on this endpoint reached installed, verified, a pending
// restart, or not applicable.
func missingDependencyTx(ctx context.Context, tx pgx.Tx, endpointID, packageID string) (string, error) {
	var missing string
	err := tx.QueryRow(ctx, `
		select d.depends_on from patch_package_dependencies d
		where d.package_id = $1 and not exists (
			select 1 from patch_targets t where t.endpoint_id = $2 and t.package_id = d.depends_on
			  and t.state in ('installed', 'verified', 'pending_reboot', 'not_applicable'))
		order by d.depends_on limit 1`, packageID, endpointID).Scan(&missing)
	if noRows(err) {
		return "", nil
	}
	return missing, err
}
