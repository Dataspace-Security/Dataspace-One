package rbac_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/rbac"
)

var builtInRoles = []string{"owner", "admin", "analyst", "auditor"}

func TestEveryPermissionIsHeldByAtLeastOneBuiltInRole(t *testing.T) {
	for _, info := range rbac.Catalogue() {
		held := false
		for _, role := range builtInRoles {
			if rbac.BuiltIn(role).Has(info.Name) {
				held = true
			}
		}
		if !held {
			t.Errorf("%s is held by no built-in role", info.Name)
		}
		if info.Description == "" || info.Group == "" {
			t.Errorf("%s has no description or group", info.Name)
		}
	}
}

func TestCataloguePermissionsAreDottedLowercase(t *testing.T) {
	seen := map[rbac.Permission]bool{}
	for _, info := range rbac.Catalogue() {
		if seen[info.Name] {
			t.Errorf("%s is listed twice", info.Name)
		}
		seen[info.Name] = true
		if !strings.Contains(string(info.Name), ".") || strings.ToLower(string(info.Name)) != string(info.Name) {
			t.Errorf("%q is not dotted lowercase", info.Name)
		}
	}
}

func TestUnknownRoleAndPermissionAreDenied(t *testing.T) {
	if len(rbac.BuiltIn("superuser")) != 0 {
		t.Error("an unknown role holds permissions")
	}
	if len(rbac.Effective("superuser", []string{"patch.approve"}, true)) != 0 {
		t.Error("an unknown role with custom permissions and elevation holds permissions")
	}
	var nilSet rbac.Set
	if nilSet.Has(rbac.PatchApprove) {
		t.Error("a nil set granted a permission")
	}
	// A permission the catalogue does not know is denied even if a set holds it.
	bogus := rbac.Set{rbac.Permission("patch.nuke"): {}}
	if bogus.Has("patch.nuke") {
		t.Error("an uncatalogued permission was granted")
	}
	// A custom role carrying a bogus string adds nothing for it.
	eff := rbac.Effective("analyst", []string{"patch.nuke", "patch.approve"}, false)
	if eff.Has("patch.nuke") || !eff.Has(rbac.PatchApprove) {
		t.Errorf("effective set = %v", eff.Slice())
	}
}

func TestAuditorHoldsNoMutatingPermission(t *testing.T) {
	allowed := map[rbac.Permission]bool{rbac.ExportRead: true, rbac.BreakglassView: true}
	for p := range rbac.BuiltIn("auditor") {
		if !allowed[p] {
			t.Errorf("auditor holds %s", p)
		}
	}
	for _, p := range []rbac.Permission{rbac.IncidentTriage, rbac.ApprovalDecide, rbac.BreakglassRequest} {
		if rbac.BuiltIn("auditor").Has(p) {
			t.Errorf("auditor holds %s", p)
		}
	}
}

func TestElevationNeverReachesGovernancePermissions(t *testing.T) {
	for _, role := range builtInRoles {
		eff := rbac.Effective(role, nil, true)
		for _, p := range []rbac.Permission{rbac.RBACManage, rbac.ApprovalConfigure} {
			if role != "owner" && eff.Has(p) {
				t.Errorf("elevated %s holds %s", role, p)
			}
		}
		if role == "admin" || role == "analyst" || role == "auditor" {
			for _, p := range []rbac.Permission{rbac.BreakglassRequest, rbac.BreakglassRevoke} {
				base := rbac.BuiltIn(role).Has(p)
				if eff.Has(p) != base {
					t.Errorf("elevation changed %s for %s", p, role)
				}
			}
		}
	}
	// The spec's headline case: an elevated analyst gains admin powers but not
	// the ability to manage roles or to extend its own grant.
	eff := rbac.Effective("analyst", nil, true)
	if !eff.Has(rbac.PatchApprove) || !eff.Has(rbac.PolicyPublish) {
		t.Error("an elevated analyst did not gain the admin set")
	}
	if eff.Has(rbac.RBACManage) || eff.Has(rbac.BreakglassRevoke) || eff.Has(rbac.ApprovalConfigure) {
		t.Error("an elevated analyst gained a governance permission")
	}
}

func TestOwnerOnlyPermissions(t *testing.T) {
	for _, p := range []rbac.Permission{rbac.RBACManage, rbac.BreakglassRevoke, rbac.BillingChange, rbac.PeopleIdentify} {
		if !rbac.BuiltIn("owner").Has(p) {
			t.Errorf("owner lacks %s", p)
		}
		for _, role := range []string{"admin", "analyst", "auditor"} {
			if rbac.BuiltIn(role).Has(p) {
				t.Errorf("%s holds owner-only %s", role, p)
			}
		}
	}
	if rbac.BuiltIn("auditor").Has(rbac.BreakglassRequest) {
		t.Error("an auditor may request elevation, which breaks separation of duties")
	}
}

// TestLegacyEquivalenceMatrix documents what each legacy guard allowed and
// asserts the permission that replaced it admits exactly the same roles.
func TestLegacyEquivalenceMatrix(t *testing.T) {
	adminOnly := []string{"owner", "admin"}
	nonAuditor := []string{"owner", "admin", "analyst"}
	matrix := []struct {
		legacy string
		perm   rbac.Permission
		roles  []string
	}{
		{"adminOr403 (patch package/deployment actions)", rbac.PatchApprove, adminOnly},
		{"adminOr403 (create/act on deployment)", rbac.PatchDeploy, adminOnly},
		{"adminOr403 (install now)", rbac.PatchInstallNow, adminOnly},
		{"adminOr403 (bundle upload)", rbac.PatchIntake, adminOnly},
		{"adminOr403 (trusted keys)", rbac.PatchKeyManage, adminOnly},
		{"requireAdmin / IsAdmin (policies, publish)", rbac.PolicyPublish, adminOnly},
		{"triageOr403 (everyone but auditor)", rbac.IncidentTriage, nonAuditor},
		{"lakeRoles (owner, admin, auditor)", rbac.ExportRead, []string{"owner", "admin", "auditor"}},
		{"adminOr403 (enforcement)", rbac.EnforcementKillSw, adminOnly},
		{"adminOr403 (retention)", rbac.RetentionChange, adminOnly},
		{"ownerOr403 (plan change, cancel)", rbac.BillingChange, []string{"owner"}},
		{"admin API key (SCIM)", rbac.SCIMManage, adminOnly},
		{"adminOr403 (rollout)", rbac.RolloutManage, adminOnly},
		{"investigatorOr403 (approvals)", rbac.ApprovalDecide, nonAuditor},
	}
	for _, m := range matrix {
		for _, role := range builtInRoles {
			want := false
			for _, r := range m.roles {
				if r == role {
					want = true
				}
			}
			if got := rbac.BuiltIn(role).Has(m.perm); got != want {
				t.Errorf("%s: %s for %s = %v, want %v", m.legacy, m.perm, role, got, want)
			}
		}
	}
}

// TestOperationsPermissionsAreTheOwnersAlone: Phase 8's rights -- isolating a
// device, retrieving a file, remote sessions, scripts, FIM -- belong to the
// owner by default and to nobody else, are each separate (isolating is not
// releasing, seeing a screen is not controlling it), and an elevation never
// adds one.
func TestOperationsPermissionsAreTheOwnersAlone(t *testing.T) {
	want := []rbac.Permission{
		"device.isolate", "device.release", "file.retrieve",
		"remote.view", "remote.control", "remote.files", "remote.shell",
		"script.run", "fim.view", "app_control.manage", "network_scan.manage",
		"cluster.maintain", "cloud.maintenance.apply",
	}
	if len(rbac.Operations) != len(want) {
		t.Fatalf("operations = %v", rbac.Operations)
	}
	for i, p := range want {
		if rbac.Operations[i] != p || !rbac.Known(p) {
			t.Errorf("operations[%d] = %q, want %q in the catalogue", i, rbac.Operations[i], p)
		}
		if !rbac.BuiltIn("owner").Has(p) {
			t.Errorf("owner lacks %s", p)
		}
		// script.run is a shared admin capability (owner and admin both run
		// the library); the other operations rights are the owner's alone.
		// Roles that must NOT hold a given right by default or via elevation:
		nonHolders := []string{"analyst", "auditor"}
		if p != rbac.ScriptRun {
			nonHolders = append([]string{"admin"}, nonHolders...)
		} else if !rbac.BuiltIn("admin").Has(p) {
			t.Errorf("admin lacks the shared %s", p)
		}
		for _, role := range nonHolders {
			if rbac.BuiltIn(role).Has(p) {
				t.Errorf("%s holds %s by default", role, p)
			}
			if rbac.Effective(role, nil, true).Has(p) {
				t.Errorf("an elevated %s gains %s", role, p)
			}
		}
	}
	// One right does not bring another.
	eff := rbac.Effective("analyst", []string{"device.release", "remote.view"}, false)
	if eff.Has(rbac.DeviceIsolate) || eff.Has(rbac.RemoteControl) || !eff.Has(rbac.DeviceRelease) || !eff.Has(rbac.RemoteView) {
		t.Errorf("custom-role set = %v", eff.Slice())
	}
}

// Remote connect's permissions are the owner's alone among the built-in
// roles (and inert until the workspace turns remote connect on, which the API
// checks); an elevation never adds them, and a custom role can.
func TestRemotePermissionsAreOwnerOnlyAndNeverElevated(t *testing.T) {
	remote := []rbac.Permission{rbac.RemoteView, rbac.RemoteControl, rbac.RemoteFiles, rbac.RemoteShell}
	for _, p := range remote {
		if !rbac.Known(p) {
			t.Fatalf("%s is not in the catalogue", p)
		}
		if !rbac.BuiltIn("owner").Has(p) {
			t.Errorf("owner lacks %s", p)
		}
		for _, role := range []string{"admin", "analyst", "auditor"} {
			if rbac.BuiltIn(role).Has(p) {
				t.Errorf("%s holds %s by default", role, p)
			}
			if rbac.Effective(role, nil, true).Has(p) {
				t.Errorf("an elevated %s holds %s", role, p)
			}
		}
	}
	helpdesk := rbac.Effective("analyst", []string{"remote.view", "remote.control"}, false)
	if !helpdesk.Has(rbac.RemoteView) || !helpdesk.Has(rbac.RemoteControl) || helpdesk.Has(rbac.RemoteShell) {
		t.Errorf("help-desk custom role = %v", helpdesk.Slice())
	}
}

// N7: which permissions make a custom role an Owner/Admin grant.
func TestAdminLevelPermissions(t *testing.T) {
	for _, p := range []rbac.Permission{rbac.RBACManage, rbac.BillingChange, rbac.ApprovalConfigure, rbac.PolicyPublish, rbac.EnforcementKillSw, rbac.RetentionChange, rbac.SCIMManage, rbac.BreakglassRevoke} {
		if !rbac.AdminLevel(p) {
			t.Errorf("%s is not admin-level", p)
		}
	}
	for _, p := range []rbac.Permission{rbac.IncidentTriage, rbac.ApprovalDecide, rbac.ExportRead, rbac.BreakglassView, rbac.BreakglassRequest, rbac.PeopleIdentify, rbac.RemoteShell, rbac.ScriptRun, rbac.FIMView} {
		if rbac.AdminLevel(p) {
			t.Errorf("%s is admin-level", p)
		}
	}
	if got := rbac.AdminLevelIn([]string{"export.read", "rbac.manage", "incident.triage", "billing.change"}); len(got) != 2 || got[0] != "rbac.manage" || got[1] != "billing.change" {
		t.Errorf("rbac.AdminLevelIn = %v", got)
	}
}
