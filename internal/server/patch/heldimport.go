package patch

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/dataspace-security/dssone/internal/patch/held"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/repo"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ImportHeld admits a package the operator already has. The hash and the
// signature are checked before any catalogue row is written. A failure
// returns with the catalogue unchanged. A success is a quarantined package,
// not an approved one.
func (s *Service) ImportHeld(ctx context.Context, tenantID uuid.UUID, actor, keyID, fileName, claimed string, file, sig []byte) (string, error) {
	if s.db == nil || s.repoFor(tenantID) == nil || s.quarantineDir == "" {
		return "", ErrObjectsNotConfigured
	}
	pub, err := s.activeKey(ctx, tenantID, strings.TrimSpace(keyID))
	if err != nil {
		return "", err
	}
	sum, err := held.Admit(file, claimed, pub, sig)
	if err != nil {
		return "", err
	}

	packageID := "held-" + sum[:32]
	bundleID := "held-" + sum[:32]
	// N2: refuse before touching quarantine. Re-importing the same hash used to
	// overwrite the object then delete it on the failed insert's cleanup.
	var exists bool
	if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists(
				select 1 from patch_packages
				where package_id = $1 or sha256 = $2
			)`, packageID, sum).Scan(&exists)
	}); err != nil {
		return "", err
	}
	if exists {
		return "", errf(ErrConflict, "a held package with this content is already in the catalogue")
	}

	name := heldBase(fileName)
	attempt := "held-" + sum[:16]
	key, err := repo.QuarantineKey(attempt, name)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(s.quarantineDir, "held")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, "held-")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(file); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	rp := s.repoFor(tenantID)
	if err := rp.QuarantinePut(ctx, key, tmpName); err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = rp.QuarantineDelete(context.WithoutCancel(ctx), key)
		}
	}()

	vs := manifest.VendorSignature{
		Status: "valid", Signer: keyID, CheckedAt: s.now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	now := s.nowStr()
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, source, sequence, key_id, state, filename,
				file_sha256, file_size, received_at, package_count, checks, error, signature)
			values ($1,$2,$3,'held',0,$4,'validated',$5,$6,$7,$8,1,'[]','',$9)`,
			store.NewID(), tenantID, bundleID, keyID, name, sum, len(file), s.now(), base64.StdEncoding.EncodeToString(sig)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, supersedes, applicability, file_name, size, sha256,
				source_url, vendor_signature, quarantine_path, state, state_reason, state_by, state_at,
				created_at, classification)
			values ($1,$2,$3,$4,$5,'held','third_party','0','','','','',$6,$7,$8,$9,$10,'',$11,$12,
				'quarantined','held by the operator',$13,$14,$14,'third_party')`,
			store.NewID(), tenantID, packageID, bundleID, name,
			mustJSON([]string{}), mustJSON(map[string]any{}), name, len(file), sum,
			mustJSON(vs), key, actor, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "package.quarantined", ObjectType: "package",
			ObjectID: packageID, PackageID: packageID,
			Details: map[string]any{"sha256": sum, "size": len(file), "key_id": keyID, "held": true},
		})
	})
	if err != nil {
		return "", err
	}
	ok = true
	return packageID, nil
}

func (s *Service) activeKey(ctx context.Context, tenantID uuid.UUID, keyID string) (ed25519.PublicKey, error) {
	if keyID == "" {
		return nil, errf(ErrInvalid, "a trusted key is required")
	}
	keys, err := s.ListTrustedKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.KeyID != keyID || k.Status != "active" || k.RetiredAt != nil {
			continue
		}
		pub, err := manifest.ParsePublic(k.PublicKey)
		if err != nil {
			return nil, err
		}
		return pub, nil
	}
	return nil, errf(ErrInvalid, "the key is not an active trusted key")
}

func heldBase(name string) string {
	name = baseName(name)
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." || len(out) > 200 {
		return "package.bin"
	}
	return out
}
