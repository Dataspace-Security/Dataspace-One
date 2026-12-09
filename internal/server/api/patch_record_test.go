package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The package list carries the patch record the console's approval screen
// shows (Rule 6): reboot, CVEs, the recovery and whether the bundle declared
// it, plus the reboot in the methods of a deployment.
func TestPatchPackagesExposeThePatchRecord(t *testing.T) {
	pf := newPatchFixture(t)
	err := pf.env.DB.InTenant(context.Background(), pf.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update patch_packages set cves = '["CVE-2026-21001"]', reboot = 'always',
			recovery = '{"method":"vendor","limitations":"Only the vendor tool restores the previous version."}'
			where package_id = $1`, pf.pkgID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := pf.do(t, http.MethodGet, "/api/v1/patch/packages", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list packages = %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Packages []struct {
			PackageID string   `json:"package_id"`
			CVEs      []string `json:"cves"`
			Reboot    string   `json:"reboot"`
			Recovery  struct {
				Method      string `json:"method"`
				Limitations string `json:"limitations"`
			} `json:"recovery"`
			RecoveryDeclared    bool   `json:"recovery_declared"`
			RollbackUnsupported string `json:"rollback_unsupported"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Packages) != 1 {
		t.Fatalf("packages: %s", rec.Body)
	}
	p := body.Packages[0]
	if p.Reboot != "always" || len(p.CVEs) != 1 || p.Recovery.Method != "vendor" || !p.RecoveryDeclared ||
		p.Recovery.Limitations == "" || p.RollbackUnsupported == "" {
		t.Errorf("patch record in the API: %+v", p)
	}

	rec = pf.do(t, http.MethodGet, "/api/v1/patch/deployments/"+pf.depID, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get deployment = %d: %s", rec.Code, rec.Body)
	}
	var wrapped struct {
		Deployment struct {
			Methods struct {
				Reboot   string `json:"reboot"`
				Recovery string `json:"recovery"`
			} `json:"methods"`
			RebootWarning string `json:"reboot_warning"`
		} `json:"deployment"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wrapped); err != nil {
		t.Fatal(err)
	}
	dep := wrapped.Deployment
	if dep.Methods.Reboot != "always" || dep.Methods.Recovery == "" || dep.RebootWarning == "" {
		t.Errorf("deployment: %s", rec.Body)
	}

	// A schema 1 package says its recovery was not declared.
	err = pf.env.DB.InTenant(context.Background(), pf.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update patch_packages set cves = '[]', reboot = '', recovery = '' where package_id = $1`, pf.pkgID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/packages", "token-a")
	body.Packages = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if p := body.Packages[0]; p.Reboot != "unknown" || p.RecoveryDeclared || p.Recovery.Method != "uninstall" {
		t.Errorf("schema 1 package in the API: %+v", p)
	}
}
