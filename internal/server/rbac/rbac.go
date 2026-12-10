// Package rbac is the permission model behind the console API's guards.
//
// It is deny-by-default. A permission is a dotted lowercase string from the
// catalogue below; a Set holds the permissions a caller has; Set.Has is false
// for anything it was not explicitly given, for a permission the catalogue
// does not know, and for a nil Set.
//
// Access is built from three additive layers, and none of them can remove
// what another grants:
//
//  1. the built-in role (owner, admin, analyst, auditor), whose sets below
//     reproduce what the legacy guards (IsAdmin, adminOr403, requireAdmin,
//     investigatorOr403, triageOr403, lakeRoles, ownerOr403) allowed;
//  2. tenant-defined named roles assigned to the user, which ADD permissions;
//  3. a time-boxed elevation grant (see Effective), which adds the admin set
//     minus the governance permissions.
//
// A custom role can therefore never silently lift an existing guard.
// Separation of duties (for example a patch approver who cannot deploy) is
// done by giving an analyst a custom role that holds only the one permission.
package rbac

import (
	"slices"
	"sort"
	"strings"
)

// Permission is one dotted, lowercase capability.
type Permission string

const (
	PatchApprove    Permission = "patch.approve"
	PatchDeploy     Permission = "patch.deploy"
	PatchInstallNow Permission = "patch.install_now"
	PatchIntake     Permission = "patch.intake"
	PatchKeyManage  Permission = "patch.key.manage"
	// PatchDiagnosticsRead opens a device's sealed diagnostics bundle (PRD
	// 22): install and servicing logs can name files and users.
	PatchDiagnosticsRead Permission = "patch.diagnostics.read"
	// EncryptionKeyRead reads an escrowed disk recovery key (PRD 41). The
	// owner's by default; never part of an elevation.
	EncryptionKeyRead Permission = "encryption.recovery_key.read"
	PolicyPublish     Permission = "policy.publish"
	IncidentTriage    Permission = "incident.triage"
	ExportRead        Permission = "export.read"
	EnforcementKillSw Permission = "enforcement.kill_switch"
	RetentionChange   Permission = "retention.change"
	BillingChange     Permission = "billing.change"
	SCIMManage        Permission = "scim.manage"
	RBACManage        Permission = "rbac.manage"
	RolloutManage     Permission = "rollout.manage"
	ApprovalDecide    Permission = "approval.decide"
	ApprovalConfigure Permission = "approval.configure"
	BreakglassRequest Permission = "breakglass.request"
	BreakglassView    Permission = "breakglass.view"
	BreakglassRevoke  Permission = "breakglass.revoke"
	PeopleIdentify    Permission = "people.identify"

	// IT operations (Phase 8). Each is the owner's alone by default and is
	// inert until the owner also switches its capability on under Security
	// controls (internal/server/itops): the permission says who may, the
	// switch says whether anyone may. One right per act, so isolating and
	// releasing, or seeing a screen and taking control of it, can be given
	// to different people.
	DeviceIsolate Permission = "device.isolate"
	DeviceRelease Permission = "device.release"
	FileRetrieve  Permission = "file.retrieve"
	RemoteView    Permission = "remote.view"
	RemoteControl Permission = "remote.control"
	RemoteFiles   Permission = "remote.files"
	RemoteShell   Permission = "remote.shell"
	ScriptRun     Permission = "script.run"
	FIMView       Permission = "fim.view"
	// AppControlManage lists applications app control blocks (0420).
	AppControlManage Permission = "app_control.manage"
	// NetworkScanManage designates the devices that actively scan their
	// local subnets for machines without the agent (PRD 33, 0480).
	NetworkScanManage Permission = "network_scan.manage"

	// BaselineManage edits configuration baselines and approves a
	// remediation (or its rollback) of a baseline rule on named devices
	// (0511). Configuration, not patching (Rule 12).
	BaselineManage Permission = "baseline.manage"

	// InfraDeviceManage registers network devices and hypervisor managers
	// with their sealed credentials, and reads or backs up their
	// configuration (PRD 7.15, 7.16). A change to the device itself still
	// needs an approved infrastructure change (patch.deploy to request,
	// patch.approve by someone else to approve).
	InfraDeviceManage Permission = "infra.device.manage"
	// ContainerManage connects registries and clusters (read-only), scans
	// images, uploads SBOMs and edits the container promotion policy
	// (PRD 7.17, 14).
	ContainerManage Permission = "container.manage"
	// ClusterMaintain allows the cluster writes a rolling node maintenance
	// needs (cordon, drain, uncordon) and starting, approving, pausing and
	// resuming such a run. Owner-only by default, like the other operations
	// rights: it is the explicitly granted write role.
	ClusterMaintain Permission = "cluster.maintain"
	// CloudMaintenanceApply asks a cloud provider to apply pending
	// maintenance now, and approves such a request (PRD 7.18).
	CloudMaintenanceApply Permission = "cloud.maintenance.apply"
)

const (
	builtinOwner     = "owner"
	builtinAdmin     = "admin"
	builtinAnalyst   = "analyst"
	builtinAuditor   = "auditor"
	breakglassPrefix = "breakglass."
)

// Info describes one catalogue entry for the console.
type Info struct {
	Name        Permission `json:"name"`
	Description string     `json:"description"`
	Group       string     `json:"group"`
}

var catalogue = []Info{
	{PatchApprove, "Approve, reject or revoke patch packages and patch deployments", "patch"},
	{PatchDeploy, "Create patch deployments and pause, resume, cancel or advance them", "patch"},
	{PatchInstallNow, "Trigger an immediate install of a staged patch deployment", "patch"},
	{PatchIntake, "Upload signed patch bundles for intake", "patch"},
	{PatchKeyManage, "Register and retire trusted bundle-signing keys", "patch"},
	{PatchDiagnosticsRead, "Open a device's diagnostics bundle (install and servicing logs)", "patch"},
	{EncryptionKeyRead, "Read a device's escrowed disk recovery key (BitLocker, FileVault)", "operations"},
	{PolicyPublish, "Create, change, enable, disable, delete and publish policies", "policy"},
	{IncidentTriage, "Assign, resolve and annotate incidents", "incident"},
	{ExportRead, "Read and export the log lake", "export"},
	{EnforcementKillSw, "Turn enforcement off and on for the fleet (kill switch)", "enforcement"},
	{RetentionChange, "Change data retention", "retention"},
	{BillingChange, "Change the plan, cancel or keep the subscription", "billing"},
	{SCIMManage, "Provision users and groups through SCIM", "identity"},
	{RBACManage, "Create custom roles and assign them to users", "identity"},
	{RolloutManage, "Promote, halt or pin agent rollouts", "rollout"},
	{ApprovalDecide, "Decide pending approval requests", "approval"},
	{ApprovalConfigure, "Configure which actions need approval", "approval"},
	{BreakglassRequest, "Request time-boxed elevated access", "breakglass"},
	{BreakglassView, "View elevation grants", "breakglass"},
	{BreakglassRevoke, "Revoke another person's elevation grant", "breakglass"},
	{PeopleIdentify, "See real user names in lists while pseudonyms are on, without opening a case (not while a reveal needs a second person)", "privacy"},
	{DeviceIsolate, "Cut a device off the network, except the management server, until a set time", "operations"},
	{DeviceRelease, "Release an isolated device, and issue its offline release code", "operations"},
	{FileRetrieve, "Request the original file behind an open incident's event, and download it", "operations"},
	{RemoteView, "See a device's screen in a remote session", "operations"},
	{RemoteControl, "Control a device's mouse and keyboard in a remote session", "operations"},
	{RemoteFiles, "Move files to and from a device in a remote session", "operations"},
	{RemoteShell, "Open a command shell on a device in a remote session", "operations"},
	{ScriptRun, "Run a script from the library on devices", "operations"},
	{FIMView, "See file-integrity changes on devices", "operations"},
	{AppControlManage, "List the applications app control blocks or records", "operations"},
	{NetworkScanManage, "Choose the devices that scan their local network for machines without the agent", "operations"},
	{BaselineManage, "Edit configuration baselines and approve changing or restoring a setting on devices", "configuration"},
	{InfraDeviceManage, "Register network devices and hypervisor managers, their credentials, and take configuration backups", "patch"},
	{ContainerManage, "Connect container registries and clusters for reading, scan images, upload SBOMs and edit the container promotion policy", "containers"},
	{ClusterMaintain, "Allow cluster writes for node maintenance, and start, approve, pause or resume a rolling node maintenance", "operations"},
	{CloudMaintenanceApply, "Ask a cloud provider to apply pending maintenance now, and approve such a request", "operations"},
}

// Operations is every IT-operations permission (Phase 8): the owner's by
// default, never an administrator's, and never added by an elevation.
var Operations = []Permission{
	DeviceIsolate, DeviceRelease, FileRetrieve,
	RemoteView, RemoteControl, RemoteFiles, RemoteShell,
	ScriptRun, FIMView, AppControlManage, NetworkScanManage,
}

// Catalogue returns every permission the product knows, in a stable order.
func Catalogue() []Info {
	return slices.Clone(catalogue)
}

// Known reports whether a string names a catalogue permission.
func Known(p Permission) bool {
	for _, i := range catalogue {
		if i.Name == p {
			return true
		}
	}
	return false
}

// ValidateAll returns the first string that is not a catalogue permission.
func ValidateAll(perms []string) (string, bool) {
	for _, s := range perms {
		if !Known(Permission(s)) {
			return s, false
		}
	}
	return "", true
}

// Set is a collection of permissions. The zero value holds nothing.
type Set map[Permission]struct{}

// Has is deny-by-default: false for a nil Set, for a permission not in the
// set, and for a permission the catalogue does not know.
func (s Set) Has(p Permission) bool {
	if s == nil || !Known(p) {
		return false
	}
	_, ok := s[p]
	return ok
}

// Slice returns the set's permissions as sorted strings.
func (s Set) Slice() []string {
	out := make([]string, 0, len(s))
	for p := range s {
		out = append(out, string(p))
	}
	sort.Strings(out)
	return out
}

func setOf(ps ...Permission) Set {
	s := make(Set, len(ps))
	for _, p := range ps {
		s[p] = struct{}{}
	}
	return s
}

// IsBuiltIn reports whether a name is one of the four built-in roles.
func IsBuiltIn(role string) bool {
	switch role {
	case builtinOwner, builtinAdmin, builtinAnalyst, builtinAuditor:
		return true
	}
	return false
}

// BuiltIn returns the permissions of a built-in role: the legacy guards,
// restated. An unknown role gets the empty set.
//
// Legacy equivalence, which rbac_test.go documents as a matrix:
//
//   - owner: everything an admin may do, plus the owner-only acts
//     (rbac.manage, breakglass.revoke, billing.change: ownerOr403 in
//     billing.go), and people.identify: seeing real names while the tenant
//     shows pseudonyms is the owner's by default and anyone else's only by a
//     custom role, which an elevation never adds. Not breakglass.request:
//     an owner has no use for elevation. And every IT-operations permission
//     (Operations): isolating a device, retrieving a file, remote sessions,
//     scripts and FIM stay the owner's until the owner gives them to someone
//     through a custom role, and none of them does anything until the owner
//     has also switched its capability on.
//   - admin: whatever IsAdmin / adminOr403 / requireAdmin let through, and
//     incident.triage and approval.decide as investigatorOr403 / triageOr403
//     admit every non-auditor. Not the owner-only acts.
//   - analyst: exactly the triage / investigator set, plus the ability to ask
//     for elevation.
//   - auditor: read-only governance: export.read (lakeRoles) and viewing
//     elevation grants. Never triage, never a mutation.
func BuiltIn(role string) Set {
	switch role {
	case builtinOwner:
		s := adminSet()
		// Cluster writes and provider apply-now are the owner's until given
		// through a custom role; never in the admin set, so an elevation
		// never adds them.
		for _, p := range []Permission{RBACManage, BreakglassRevoke, BillingChange, PeopleIdentify, ClusterMaintain, CloudMaintenanceApply,
			RemoteView, RemoteControl, RemoteFiles, RemoteShell, EncryptionKeyRead} {
			s[p] = struct{}{}
		}
		for _, p := range Operations {
			s[p] = struct{}{}
		}
		return s
	case builtinAdmin:
		// Admin runs the shared script library alongside the owner; the other
		// IT-operations rights stay the owner's alone. Kept out of adminSet on
		// purpose so a break-glass elevation (which copies the admin set) does
		// not hand it to an analyst or auditor.
		s := adminSet()
		s[ScriptRun] = struct{}{}
		return s
	case builtinAnalyst:
		return setOf(IncidentTriage, ApprovalDecide, BreakglassRequest)
	case builtinAuditor:
		return setOf(ExportRead, BreakglassView)
	}
	return Set{}
}

func adminSet() Set {
	return setOf(
		PatchApprove, PatchDeploy, PatchInstallNow, PatchIntake, PatchKeyManage, PatchDiagnosticsRead,
		PolicyPublish, IncidentTriage, ExportRead, EnforcementKillSw, RetentionChange,
		SCIMManage, RolloutManage, ApprovalDecide, ApprovalConfigure, BreakglassView,
		BaselineManage, InfraDeviceManage, ContainerManage,
	)
}

// AdminLevel reports whether a permission makes its holder Owner- or
// Admin-equivalent: every permission of the built-in Admin set and the
// Owner's governance acts (rbac.manage, billing.change, breakglass.revoke),
// except what an Analyst or Auditor holds anyway (incident.triage,
// approval.decide, export.read, breakglass.view). Granting one through a
// custom role is an Owner/Admin grant, and waits for a second person when
// role.grant_admin is two-person (Govern/Admin live test N7). The IT
// operations rights and people.identify are not: they are the owner's to
// delegate by design, each behind its own capability switch.
func AdminLevel(p Permission) bool {
	switch p {
	case IncidentTriage, ApprovalDecide, ExportRead, BreakglassView:
		return false
	case RBACManage, BillingChange, BreakglassRevoke:
		return true
	}
	return adminSet().Has(p)
}

// AdminLevelIn lists the admin-level permissions among perms, in order.
func AdminLevelIn(perms []string) []string {
	var out []string
	for _, p := range perms {
		if AdminLevel(Permission(p)) {
			out = append(out, p)
		}
	}
	return out
}

// Effective is the full permission set of a caller: the built-in role, plus
// the permissions of any custom roles assigned (strings the catalogue does not
// know are dropped, so they resolve to deny), plus, when elevated, the admin
// set minus rbac.manage, approval.configure and every breakglass.*
// permission, so an elevation can never be used to widen or extend itself.
//
// A role that is not built in yields an empty set whatever else is passed.
func Effective(role string, custom []string, elevated bool) Set {
	if !IsBuiltIn(role) {
		return Set{}
	}
	s := BuiltIn(role)
	for _, c := range custom {
		if p := Permission(c); Known(p) {
			s[p] = struct{}{}
		}
	}
	if elevated {
		for p := range BuiltIn(builtinAdmin) {
			// The governance acts, and the shared script right: an elevation
			// copies the admin set but never widens it into those, so an
			// elevated analyst or auditor does not gain the ability to run
			// scripts from the owner's library.
			if p == ApprovalConfigure || p == RBACManage || p == ScriptRun ||
				strings.HasPrefix(string(p), breakglassPrefix) {
				continue
			}
			s[p] = struct{}{}
		}
		// An elevation must not widen or extend itself, so it also cannot grant
		// the governance acts -- no matter whether the caller's base role
		// already held them. An elevated admin keeps its ordinary powers but
		// loses approval.configure and rbac.manage for the duration of the
		// grant. (breakglass.* acts are left as the base role held them: the
		// admin set added above already excludes them, and a role that
		// legitimately holds breakglass.request keeps it.)
		delete(s, ApprovalConfigure)
		delete(s, RBACManage)
	}
	return s
}

// JITGrantable reports whether a just-in-time grant (PRD 16) may add p: any
// known permission except the governance acts an elevation must never
// carry -- changing who is privileged (rbac.manage), reconfiguring approvals
// (approval.configure) and the break-glass acts -- so a JIT grant can neither
// widen nor extend itself, exactly as Effective keeps break-glass from doing.
// approval.decide is refused too: a JIT grant goes through approvals, and a
// grant that let its holder decide other people's grants would let two
// people take turns approving each other into anything.
func JITGrantable(p Permission) bool {
	if !Known(p) {
		return false
	}
	return p != ApprovalConfigure && p != RBACManage && p != ApprovalDecide &&
		!strings.HasPrefix(string(p), breakglassPrefix)
}

// JITRolePermissions is what a just-in-time grant of a built-in role adds:
// the role's set, less what JITGrantable refuses. Owner is never a JIT
// target; an unknown role adds nothing.
func JITRolePermissions(role string) []Permission {
	if role == builtinOwner || !IsBuiltIn(role) {
		return nil
	}
	var out []Permission
	for p := range BuiltIn(role) {
		if JITGrantable(p) {
			out = append(out, p)
		}
	}
	return out
}

// WithJIT adds just-in-time permissions to a computed set, each checked
// against JITGrantable again here so a stored grant that names a governance
// act (written before a rule changed, or by hand) still adds nothing.
func WithJIT(s Set, perms []Permission) Set {
	for _, p := range perms {
		if JITGrantable(p) {
			s[p] = struct{}{}
		}
	}
	return s
}
