package backup_test

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/backup"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// F2: the per-tenant export holds the tenant's rows and none of another
// tenant's, is encrypted and signed, verifies, and is refused by restore.
func TestTenantExportHoldsOnlyThatTenant(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	a := env.NewTenant(t, "exp-a")
	b := env.NewTenant(t, "exp-b")
	user, err := env.DB.CreateUser(ctx, store.User{TenantID: a.ID, Email: "op@a.example", DisplayName: "Op", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CreateUser(ctx, store.User{TenantID: b.ID, Email: "secret-b@b.example", DisplayName: "B", Role: "admin"}); err != nil {
		t.Fatal(err)
	}

	sealer, err := pki.NewAESSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	svc := backup.New(env.DB, sealer, signer, dir)

	m, idx, err := svc.RunTenantExport(ctx, a.ID, user.ID)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if idx.Tables["users"] < 1 || idx.Tables["tenants"] != 1 {
		t.Fatalf("index = %+v", idx.Tables)
	}
	if !slices.Contains(idx.Withheld["users"], "password_hash") {
		t.Fatalf("password hashes were exported: withheld = %v", idx.Withheld)
	}
	path := filepath.Join(dir, m.BackupID+backup.TenantExportSuffix)
	res, err := svc.VerifyBackup(ctx, path)
	if err != nil || !res.Valid {
		t.Fatalf("verify: %+v %v", res, err)
	}

	sealed, _ := os.ReadFile(path)
	if bytes.Contains(sealed, []byte("op@a.example")) {
		t.Fatal("export is not encrypted")
	}
	plain, err := sealer.Open(ctx, sealed)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, f := range zr.File {
		rc, _ := f.Open()
		body, _ := io.ReadAll(rc)
		rc.Close()
		all.Write(body)
	}
	if !strings.Contains(all.String(), "op@a.example") {
		t.Fatal("tenant A's user is missing")
	}
	if strings.Contains(all.String(), "secret-b@b.example") || strings.Contains(all.String(), b.ID.String()) {
		t.Fatal("tenant B's data is in tenant A's export")
	}

	if err := svc.RestoreBackup(ctx, path, ""); err == nil || !strings.Contains(err.Error(), "per-tenant export") {
		t.Fatalf("restore of an export: %v", err)
	}
}
