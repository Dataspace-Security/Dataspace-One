package patch

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Catalogue kinds these sweeps emit. They must match notify.Catalog.
const (
	kindOutOfSupport      = "patch.out_of_support_build"
	kindStaleIntel        = "patch.stale_intel"
	kindExpiringCert      = "patch.expiring_cert"
	kindExpiringException = "patch.expiring_exception"
	// Emitted when the drift loop refuses to open another auto-repair
	// deployment because the churn cap held (drift.go).
	kindDriftRepairSuppressed = "patch.drift_repair_suppressed"
)

// How long a condition alert stays quiet after one copy was written.
// The automation pass runs often; these conditions do not.
const alertQuiet = 24 * time.Hour

// staleIntelAfter matches the acquisition staleness window (G-70).
const staleIntelAfter = 8 * 24 * time.Hour

// certWarnBefore is how soon a vendor signing certificate must expire
// before the server says so.
const certWarnBefore = 30 * 24 * time.Hour

// emitAlertOnce writes the alert unless this tenant already has one of
// the same kind inside alertQuiet. Condition alerts (a stale feed, an
// unsupported build) would otherwise land on every automation pass.
func (s *Service) emitAlertOnce(ctx context.Context, tenantID uuid.UUID, kind, title, body, link string) {
	if s.alertedSince(ctx, tenantID, kind, alertQuiet) {
		return
	}
	s.emitAlert(ctx, tenantID, kind, title, body, link)
}

func (s *Service) alertedSince(ctx context.Context, tenantID uuid.UUID, kind string, within time.Duration) bool {
	var found bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (
				select 1 from notifications
				where kind = $1 and created_at > $2
			)`, kind, s.now().Add(-within)).Scan(&found)
	})
	return err == nil && found
}

// alertOutOfSupport raises patch.out_of_support_build when the fleet
// computation already marked a device out of vendor support.
func (s *Service) alertOutOfSupport(ctx context.Context, tenantID uuid.UUID, st PatchState) {
	n := 0
	for _, d := range st.Devices {
		if d.State == DeviceOutOfSupport {
			n++
		}
	}
	if n == 0 {
		return
	}
	s.emitAlertOnce(ctx, tenantID, kindOutOfSupport,
		"Devices are on an out-of-support OS build",
		fmt.Sprintf("%d device(s) are running an OS build that is out of vendor support.", n),
		"/patches")
}

// SweepStaleIntel alerts a tenant whose newest intelligence snapshot is
// older than 8 days. A tenant that has never imported one is left alone:
// there is no feed to call stale.
func (s *Service) SweepStaleIntel(ctx context.Context) error {
	cutoff := s.now().UTC().Add(-staleIntelAfter)
	var tenants []uuid.UUID
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id from patch_intel_snapshots
			group by tenant_id
			having max(imported_at) < $1`, cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, id := range tenants {
		s.emitAlertOnce(ctx, id, kindStaleIntel,
			"Patch intelligence is stale (> 8 days)",
			"No update-intelligence snapshot has been imported in the last 8 days.",
			"/patches/imports")
	}
	return nil
}

// SweepExpiringCerts reads the operator's vendor-roots PEM, when one is
// configured, and alerts if a certificate in it expires within 30 days.
// Ed25519 bundle keys have no certificate and are not included.
func (s *Service) SweepExpiringCerts(ctx context.Context) error {
	if s.vendorRootsFile == "" {
		return nil
	}
	certs, err := certsFromPEM(s.vendorRootsFile)
	if err != nil {
		return err
	}
	now := s.now()
	var soon []string
	for _, c := range certs {
		if c.NotAfter.Before(now) || c.NotAfter.Before(now.Add(certWarnBefore)) {
			soon = append(soon, c.Subject.CommonName+" ("+c.NotAfter.UTC().Format("2006-01-02")+")")
		}
	}
	if len(soon) == 0 {
		return nil
	}
	var tenants []uuid.UUID
	err = s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct tenant_id from patch_trusted_keys where status = 'active'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	body := "A vendor signing certificate in the configured roots file expires within 30 days: " + joinLimited(soon)
	for _, id := range tenants {
		s.emitAlertOnce(ctx, id, kindExpiringCert,
			"Patch signing certificate expiring",
			body, "/patches/imports")
	}
	return nil
}

func certsFromPEM(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func joinLimited(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > 5 {
		parts = append(parts[:5], fmt.Sprintf("and %d more", len(parts)-5))
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
}
