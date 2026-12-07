package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TransferReceipt is one entry from the acquisition host: the file it claims
// to have sent, its SHA-256, size, and whether its signature checked out.
type TransferReceipt struct {
	ID          uuid.UUID `json:"id"`
	FileName    string    `json:"file_name"`
	FileSHA256  string    `json:"file_sha256"`
	Size        int64     `json:"size"`
	Adapter     string    `json:"adapter"`
	SentAt      string    `json:"sent_at"`
	ReceivedAt  string    `json:"received_at"`
	KeyID       string    `json:"key_id"`
	SignatureOK bool      `json:"signature_ok"`
	BundleID    string    `json:"bundle_id,omitempty"`
}

// RecordTransferReceipt records that a file arrived from an acquisition host.
// It is called after the bundle is ingested so the receipt can carry the
// actual bundle_id when it matches.
func (s *Service) RecordTransferReceipt(ctx context.Context, tenantID uuid.UUID, r TransferReceipt) error {
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		receivedAt := s.nowStr()
		_, err := tx.Exec(ctx, `
			insert into patch_transfer_receipts
				(id, tenant_id, file_name, file_sha256, size, adapter, sent_at,
				 received_at, key_id, signature_ok, bundle_id)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			store.NewID(), tenantID, r.FileName, r.FileSHA256, r.Size,
			r.Adapter, r.SentAt, receivedAt, r.KeyID, r.SignatureOK, r.BundleID)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: "system:intake", Action: "transfer.receipt",
			ObjectType: "receipt", ObjectID: r.FileName,
			Details: map[string]any{
				"file_sha256": r.FileSHA256, "size": r.Size,
				"adapter": r.Adapter, "sent_at": r.SentAt,
				"signature_ok": r.SignatureOK, "key_id": r.KeyID,
				"bundle_id": r.BundleID,
			},
		})
	})
	return err
}

// Reconciliation compares transfer receipts with the bundles that actually
// arrived. A receipt without a matching bundle_id means the file never
// arrived (or was substituted); a bundle without a receipt means it came
// through a path the host did not log.
type Reconciliation struct {
	Matched              []TransferReceipt `json:"matched"`
	ReceiptWithoutBundle []TransferReceipt `json:"receipt_without_bundle"`
	BundleWithoutReceipt []Bundle          `json:"bundle_without_receipt"`
	UnsignedReceipts     int               `json:"unsigned_or_invalid_receipts"`
}

// ReconcileTransfers compares receipts against validated bundles.
func (s *Service) ReconcileTransfers(ctx context.Context, tenantID uuid.UUID) (Reconciliation, error) {
	rec := Reconciliation{
		Matched:              []TransferReceipt{},
		ReceiptWithoutBundle: []TransferReceipt{},
		BundleWithoutReceipt: []Bundle{},
	}
	// Read before the receipts' transaction: ListBundles takes its own
	// connection, and taking a second while holding one can exhaust the pool
	// under concurrent requests.
	bundles, err := s.ListBundles(ctx, tenantID)
	if err != nil {
		return rec, err
	}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, file_name, file_sha256, size, adapter, sent_at,
				received_at, key_id, signature_ok, bundle_id
			from patch_transfer_receipts order by received_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		all := []TransferReceipt{}
		for rows.Next() {
			var r TransferReceipt
			if err := rows.Scan(&r.ID, &r.FileName, &r.FileSHA256, &r.Size,
				&r.Adapter, &r.SentAt, &r.ReceivedAt, &r.KeyID,
				&r.SignatureOK, &r.BundleID); err != nil {
				return err
			}
			all = append(all, r)
			if !r.SignatureOK {
				rec.UnsignedReceipts++
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		arrived := map[string]bool{}
		for _, b := range bundles {
			if b.FileSHA256 != "" {
				arrived[b.FileSHA256] = true
			}
		}
		for _, r := range all {
			if r.BundleID != "" || arrived[r.FileSHA256] {
				rec.Matched = append(rec.Matched, r)
			} else {
				rec.ReceiptWithoutBundle = append(rec.ReceiptWithoutBundle, r)
			}
		}
		for _, b := range bundles {
			found := false
			for _, r := range all {
				if r.BundleID == b.BundleID || (b.FileSHA256 != "" && r.FileSHA256 == b.FileSHA256) {
					found = true
					break
				}
			}
			if !found {
				rec.BundleWithoutReceipt = append(rec.BundleWithoutReceipt, b)
			}
		}
		return nil
	})
	return rec, err
}

// AcqRequestState is the lifecycle state of an acquisition request.
type AcqRequestState string

const (
	AcqRequestPending   AcqRequestState = "pending"
	AcqRequestApproved  AcqRequestState = "approved"
	AcqRequestFulfilled AcqRequestState = "fulfilled"
	AcqRequestCancelled AcqRequestState = "cancelled"
)

// AcquisitionRequest is one exported list of winget packages and Windows KBs
// the fleet is missing, submitted for the acquisition zone to fetch.
type AcquisitionRequest struct {
	ID               uuid.UUID       `json:"id"`
	TenantID         uuid.UUID       `json:"-"`
	RequestID        string          `json:"request_id"`
	CreatedAt        string          `json:"created_at"`
	CreatedBy        string          `json:"created_by"`
	IntelGeneratedAt string          `json:"intel_generated_at,omitempty"`
	Apps             []AcqApp        `json:"apps"`
	KBs              []AcqKB         `json:"kbs"`
	State            AcqRequestState `json:"state"`
	ApprovedBy       string          `json:"approved_by,omitempty"`
	ApprovedAt       string          `json:"approved_at,omitempty"`
	FulfilledAt      string          `json:"fulfilled_at,omitempty"`
	CancelReason     string          `json:"cancel_reason,omitempty"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// AcqApp is one winget app in an acquisition request.
type AcqApp struct {
	WingetID      string   `json:"winget_id"`
	Name          string   `json:"name,omitempty"`
	Version       string   `json:"version"`
	Architectures []string `json:"architectures"`
	Endpoints     int      `json:"endpoints"`
}

// AcqKB is one Windows KB in an acquisition request.
type AcqKB struct {
	KB        string `json:"kb"`
	Product   string `json:"product,omitempty"`
	Title     string `json:"title,omitempty"`
	Build     int    `json:"build"`
	Arch      string `json:"arch"`
	Server    bool   `json:"server,omitempty"`
	Endpoints int    `json:"endpoints"`
}

// SubmitAcquisitionRequest records a new acquisition request. The request_id
// is a unique identifier for the file carried to the acquisition zone.
func (s *Service) SubmitAcquisitionRequest(ctx context.Context, tenantID uuid.UUID,
	actor string, reqID string, apps []AcqApp, kbs []AcqKB, intelGeneratedAt string) (AcquisitionRequest, error) {

	if reqID == "" {
		reqID = fmt.Sprintf("acq-%s", uuid.New().String()[:12])
	}
	now := s.nowStr()
	appsJSON, _ := json.Marshal(apps)
	kbsJSON, _ := json.Marshal(kbs)

	var out AcquisitionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		_, err := tx.Exec(ctx, `
			insert into patch_acquisition_requests
				(id, tenant_id, request_id, created_at, created_by, intel_generated_at,
				 apps, kbs, state)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			id, tenantID, reqID, now, actor, intelGeneratedAt, appsJSON, kbsJSON, string(AcqRequestPending))
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "acquisition.requested",
			ObjectType: "acquisition_request", ObjectID: reqID,
			Details: map[string]any{
				"request_id": reqID, "apps": len(apps), "kbs": len(kbs),
				"intel_generated_at": intelGeneratedAt,
			},
		}); err != nil {
			return err
		}
		out = AcquisitionRequest{
			ID: id, TenantID: tenantID, RequestID: reqID,
			CreatedAt: now, CreatedBy: actor,
			IntelGeneratedAt: intelGeneratedAt,
			Apps:             apps, KBs: kbs, State: AcqRequestPending,
			UpdatedAt: s.now(),
		}
		return nil
	})
	return out, err
}

// ApproveAcquisitionRequest moves a pending request to approved so the
// acquisition zone may fetch the listed items.
func (s *Service) ApproveAcquisitionRequest(ctx context.Context, tenantID uuid.UUID,
	actor, reqID string) (AcquisitionRequest, error) {

	var out AcquisitionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		now := s.nowStr()
		res, err := tx.Exec(ctx, `
			update patch_acquisition_requests
			set state = $3, approved_by = $4, approved_at = $5, updated_at = $6
			where request_id = $1 and tenant_id = $2 and state = $7`,
			reqID, tenantID, string(AcqRequestApproved), actor, now, s.now(), string(AcqRequestPending))
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return errf(ErrNotFound, "acquisition request %q not pending", reqID)
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "acquisition.approved",
			ObjectType: "acquisition_request", ObjectID: reqID,
			Details: map[string]any{"request_id": reqID},
		}); err != nil {
			return err
		}
		out, err = s.getAcquisitionRequest(ctx, tx, reqID)
		return err
	})
	return out, err
}

// FulfillAcquisitionRequest marks a request as fulfilled (the acquisition
// zone produced signed bundles for all listed items).
func (s *Service) FulfillAcquisitionRequest(ctx context.Context, tenantID uuid.UUID,
	actor, reqID string) (AcquisitionRequest, error) {

	var out AcquisitionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		now := s.nowStr()
		res, err := tx.Exec(ctx, `
			update patch_acquisition_requests
			set state = $3, fulfilled_at = $4, updated_at = $5
			where request_id = $1 and tenant_id = $2 and state in ($6,$7)`,
			reqID, tenantID, string(AcqRequestFulfilled), now, s.now(),
			string(AcqRequestApproved), string(AcqRequestPending))
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return errf(ErrNotFound, "acquisition request %q not actionable", reqID)
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "acquisition.fulfilled",
			ObjectType: "acquisition_request", ObjectID: reqID,
			Details: map[string]any{"request_id": reqID},
		}); err != nil {
			return err
		}
		out, err = s.getAcquisitionRequest(ctx, tx, reqID)
		return err
	})
	return out, err
}

// CancelAcquisitionRequest records the cancellation of a pending or approved
// request.
func (s *Service) CancelAcquisitionRequest(ctx context.Context, tenantID uuid.UUID,
	actor, reqID, reason string) (AcquisitionRequest, error) {

	if strings.TrimSpace(reason) == "" {
		return AcquisitionRequest{}, errf(ErrInvalid, "a reason is required")
	}
	var out AcquisitionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		res, err := tx.Exec(ctx, `
			update patch_acquisition_requests
			set state = $3, cancel_reason = $4, updated_at = $5
			where request_id = $1 and tenant_id = $2 and state in ($6,$7)`,
			reqID, tenantID, string(AcqRequestCancelled), reason, s.now(),
			string(AcqRequestPending), string(AcqRequestApproved))
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return errf(ErrNotFound, "acquisition request %q not cancellable", reqID)
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "acquisition.cancelled",
			ObjectType: "acquisition_request", ObjectID: reqID,
			Details: map[string]any{"request_id": reqID, "reason": reason},
		}); err != nil {
			return err
		}
		out, err = s.getAcquisitionRequest(ctx, tx, reqID)
		return err
	})
	return out, err
}

// ListAcquisitionRequests returns all acquisition requests for the tenant,
// optionally filtered by state.
func (s *Service) ListAcquisitionRequests(ctx context.Context, tenantID uuid.UUID,
	state AcqRequestState) ([]AcquisitionRequest, error) {

	out := []AcquisitionRequest{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select id, request_id, created_at, created_by, intel_generated_at,
			apps, kbs, state, approved_by, approved_at, fulfilled_at,
			cancel_reason, updated_at from patch_acquisition_requests`
		var args []any
		if state != "" {
			q += ` where state = $1`
			args = append(args, string(state))
		}
		q += ` order by created_at desc`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AcquisitionRequest
			var appsJSON, kbsJSON []byte
			if err := rows.Scan(&r.ID, &r.RequestID, &r.CreatedAt, &r.CreatedBy,
				&r.IntelGeneratedAt, &appsJSON, &kbsJSON, &r.State,
				&r.ApprovedBy, &r.ApprovedAt, &r.FulfilledAt,
				&r.CancelReason, &r.UpdatedAt); err != nil {
				return err
			}
			_ = json.Unmarshal(appsJSON, &r.Apps)
			_ = json.Unmarshal(kbsJSON, &r.KBs)
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// getAcquisitionRequest loads one request by its request_id.
func (s *Service) getAcquisitionRequest(ctx context.Context, tx pgx.Tx, reqID string) (AcquisitionRequest, error) {
	var r AcquisitionRequest
	var appsJSON, kbsJSON []byte
	err := tx.QueryRow(ctx, `
		select id, request_id, created_at, created_by, intel_generated_at,
			apps, kbs, state, approved_by, approved_at, fulfilled_at,
			cancel_reason, updated_at
		from patch_acquisition_requests where request_id = $1`, reqID).
		Scan(&r.ID, &r.RequestID, &r.CreatedAt, &r.CreatedBy, &r.IntelGeneratedAt,
			&appsJSON, &kbsJSON, &r.State, &r.ApprovedBy, &r.ApprovedAt,
			&r.FulfilledAt, &r.CancelReason, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal(appsJSON, &r.Apps)
	_ = json.Unmarshal(kbsJSON, &r.KBs)
	return r, nil
}

// ListBundles returns the tenant's bundles, newest first. This shadows the
// same-named helper from the SQLite legacy so the server package can list
// bundles without importing internal/patch.
func (s *Service) ListBundles(ctx context.Context, tenantID uuid.UUID) ([]Bundle, error) {
	out := []Bundle{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select bundle_id, source, sequence, key_id, state, filename,
				file_sha256, file_size, received_at, package_count, error
			from patch_bundles order by received_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b Bundle
			if err := rows.Scan(&b.BundleID, &b.Source, &b.Sequence, &b.KeyID,
				&b.State, &b.Filename, &b.FileSHA256, &b.FileSize,
				&b.ReceivedAt, &b.PackageCount, &b.Error); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// IntelSnapshot is one parsed update-intelligence document the acquisition zone
// built and transferred to the isolated server.
type IntelSnapshot struct {
	ID          uuid.UUID          `json:"id"`
	Source      string             `json:"source"`
	Version     int                `json:"version"`
	GeneratedAt string             `json:"generated_at"`
	AppsSource  string             `json:"apps_source,omitempty"`
	Windows     []WindowsRelease   `json:"windows,omitempty"`
	Apps        []IntelApp         `json:"apps,omitempty"`
	Resolved    []LibraryInstaller `json:"resolved,omitempty"`
	Warnings    []string           `json:"warnings,omitempty"`
	ImportedAt  time.Time          `json:"imported_at"`
	ImportedBy  string             `json:"imported_by"`
}

// WindowsRelease is the newest cumulative update for one Windows build, as
// stored in an intel snapshot.
type WindowsRelease struct {
	Product     string `json:"product"`
	Build       int    `json:"build"`
	Server      bool   `json:"server,omitempty"`
	Arch        string `json:"arch"`
	KB          string `json:"kb"`
	UBR         int    `json:"ubr,omitempty"`
	ReleaseDate string `json:"release_date,omitempty"`
}

// IntelApp is one winget app entry in an intel snapshot.
type IntelApp struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher,omitempty"`
	Description string `json:"description,omitempty"`
}

// LibraryInstaller is one installer entry of a winget manifest, cached in
// the Library for the console's Import button.
type LibraryInstaller struct {
	Arch        string `json:"arch"`
	Type        string `json:"type"`
	Scope       string `json:"scope,omitempty"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	ProductCode string `json:"product_code,omitempty"`
	Silent      bool   `json:"silent,omitempty"`
	NestedType  string `json:"nested_type,omitempty"`
	NestedPath  string `json:"nested_path,omitempty"`
}

// RecordIntelSnapshot stores one intel snapshot and the resolved installer
// details it carries.
func (s *Service) RecordIntelSnapshot(ctx context.Context, tenantID uuid.UUID,
	snap IntelSnapshot) (IntelSnapshot, error) {

	windowsJSON, _ := json.Marshal(snap.Windows)
	appsJSON, _ := json.Marshal(snap.Apps)
	resolvedJSON, _ := json.Marshal(snap.Resolved)
	warningsJSON, _ := json.Marshal(snap.Warnings)

	var out IntelSnapshot
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		_, err := tx.Exec(ctx, `
			insert into patch_intel_snapshots
				(id, tenant_id, source, version, generated_at, apps_source,
				 windows, apps, resolved, warnings, imported_at, imported_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			id, tenantID, snap.Source, snap.Version, snap.GeneratedAt, snap.AppsSource,
			windowsJSON, appsJSON, resolvedJSON, warningsJSON, s.now(), "system:intake")
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: "system:intake", Action: "intel.recorded",
			ObjectType: "intel_snapshot", ObjectID: id.String(),
			Details: map[string]any{
				"source": snap.Source, "version": snap.Version,
				"generated_at": snap.GeneratedAt,
				"entries":      len(snap.Apps) + len(snap.Windows) + len(snap.Resolved),
			},
		}); err != nil {
			return err
		}
		if err := s.libraryFromIntelTx(ctx, tx, tenantID, snap); err != nil {
			return err
		}
		out = snap
		out.ID = id
		out.ImportedAt = s.now()
		out.ImportedBy = "system:intake"
		return nil
	})
	return out, err
}

// libraryFromIntelTx copies Windows KBs from a snapshot into the library so
// a WSUS export dropped in the inbox shows up on the Library tab. The export
// has no payload, so the row says it cannot be imported as a package.
func (s *Service) libraryFromIntelTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, snap IntelSnapshot) error {
	now := s.nowStr()
	for _, w := range snap.Windows {
		kb := strings.TrimSpace(w.KB)
		if kb == "" {
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(kb), "KB") {
			kb = "KB" + kb
		}
		desc := strings.TrimSpace(w.Product)
		if desc == "" {
			desc = kb
		}
		_, err := tx.Exec(ctx, `
			insert into patch_library
				(id, tenant_id, winget_id, version, publisher, description,
				 license, homepage, publisher_url, installers, resolved_at,
				 importable, import_reason, updated_at)
			values ($1,$2,$3,$4,'Microsoft',$5,'','','','[]',$6,'no',$7,$8)
			on conflict (tenant_id, winget_id, version) do update set
				description = excluded.description,
				importable = excluded.importable,
				import_reason = excluded.import_reason,
				updated_at = excluded.updated_at`,
			store.NewID(), tenantID, "wsus:"+kb, kb, desc, now,
			"WSUS export lists this update only; the file is not in the catalog", s.now())
		if err != nil {
			return err
		}
	}
	return nil
}

// LatestIntelSnapshot returns the most recent intel snapshot, or nil.
func (s *Service) LatestIntelSnapshot(ctx context.Context, tenantID uuid.UUID) (*IntelSnapshot, error) {
	var out *IntelSnapshot
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		var source, generatedAt, appsSource, importedBy string
		var version int
		var importedAt time.Time
		err := tx.QueryRow(ctx, `
			select id, source, version, generated_at, apps_source, imported_at, imported_by
			from patch_intel_snapshots order by imported_at desc limit 1`).
			Scan(&id, &source, &version, &generatedAt, &appsSource, &importedAt, &importedBy)
		if err != nil {
			return err
		}
		snap := &IntelSnapshot{
			ID: id, Source: source, Version: version,
			GeneratedAt: generatedAt, AppsSource: appsSource,
			ImportedAt: importedAt, ImportedBy: importedBy,
		}
		if err := s.loadIntelSnapshotBody(ctx, tx, id, snap); err != nil {
			return err
		}
		out = snap
		return nil
	})
	return out, err
}

// loadIntelSnapshotBody reads the JSONB columns of one intel snapshot row.
func (s *Service) loadIntelSnapshotBody(ctx context.Context, tx pgx.Tx, id uuid.UUID, snap *IntelSnapshot) error {
	var windowsJSON, appsJSON, resolvedJSON, warningsJSON []byte
	err := tx.QueryRow(ctx, `
		select windows, apps, resolved, warnings
		from patch_intel_snapshots where id = $1`, id).
		Scan(&windowsJSON, &appsJSON, &resolvedJSON, &warningsJSON)
	if err != nil {
		return err
	}
	_ = json.Unmarshal(windowsJSON, &snap.Windows)
	_ = json.Unmarshal(appsJSON, &snap.Apps)
	_ = json.Unmarshal(resolvedJSON, &snap.Resolved)
	_ = json.Unmarshal(warningsJSON, &snap.Warnings)
	return nil
}

// LibraryEntry is one winget package version cached in the Library.
type LibraryEntry struct {
	ID           uuid.UUID          `json:"id"`
	WingetID     string             `json:"winget_id"`
	Version      string             `json:"version"`
	Publisher    string             `json:"publisher"`
	Description  string             `json:"description"`
	License      string             `json:"license"`
	Homepage     string             `json:"homepage"`
	PublisherURL string             `json:"publisher_url"`
	Installers   []LibraryInstaller `json:"installers,omitempty"`
	ResolvedAt   string             `json:"resolved_at"`
	Importable   string             `json:"importable"`
	ImportReason string             `json:"import_reason,omitempty"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// LibraryTag is one tag attached to a library entry.
type LibraryTag struct {
	TenantID  uuid.UUID `json:"-"`
	PackageID string    `json:"package_id"`
	Tag       string    `json:"tag"`
	TaggedBy  string    `json:"tagged_by,omitempty"`
	TaggedAt  time.Time `json:"tagged_at"`
}

// UpsertLibraryEntry writes or replaces one library entry. The installers
// slice is marshalled as JSONB.
func (s *Service) UpsertLibraryEntry(ctx context.Context, tenantID uuid.UUID, e LibraryEntry) (LibraryEntry, error) {
	installersJSON, _ := json.Marshal(e.Installers)
	var out LibraryEntry
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		_, err := tx.Exec(ctx, `
			insert into patch_library
				(id, tenant_id, winget_id, version, publisher, description,
				 license, homepage, publisher_url, installers, resolved_at,
				 importable, import_reason, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
			on conflict (tenant_id, winget_id, version) do update set
				publisher = excluded.publisher,
				description = excluded.description,
				license = excluded.license,
				homepage = excluded.homepage,
				publisher_url = excluded.publisher_url,
				installers = excluded.installers,
				resolved_at = excluded.resolved_at,
				importable = excluded.importable,
				import_reason = excluded.import_reason,
				updated_at = excluded.updated_at
			returning id, updated_at`,
			id, tenantID, e.WingetID, e.Version, e.Publisher, e.Description,
			e.License, e.Homepage, e.PublisherURL, installersJSON, e.ResolvedAt,
			e.Importable, e.ImportReason, s.now())
		if err != nil {
			return err
		}
		var updatedAt time.Time
		err = tx.QueryRow(ctx, `
			select id, updated_at from patch_library
			where tenant_id = $1 and winget_id = $2 and version = $3`,
			tenantID, e.WingetID, e.Version).Scan(&out.ID, &updatedAt)
		if err != nil {
			return err
		}
		out.WingetID = e.WingetID
		out.Version = e.Version
		out.Publisher = e.Publisher
		out.Description = e.Description
		out.License = e.License
		out.Homepage = e.Homepage
		out.PublisherURL = e.PublisherURL
		out.Installers = e.Installers
		out.ResolvedAt = e.ResolvedAt
		out.Importable = e.Importable
		out.ImportReason = e.ImportReason
		out.UpdatedAt = updatedAt
		return nil
	})
	return out, err
}

// ListLibrary returns cached library entries, optionally filtered by
// importable status and/or a winget_id prefix search.
func (s *Service) ListLibrary(ctx context.Context, tenantID uuid.UUID,
	importable, search string) ([]LibraryEntry, error) {

	out := []LibraryEntry{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select id, winget_id, version, publisher, description, license,
			homepage, publisher_url, installers, resolved_at, importable,
			import_reason, updated_at from patch_library where 1=1`
		var args []any
		arg := 1
		if importable != "" {
			q += fmt.Sprintf(" and importable = $%d", arg)
			args = append(args, importable)
			arg++
		}
		if search != "" {
			q += fmt.Sprintf(" and winget_id like $%d", arg)
			args = append(args, search+"%")
			arg++
		}
		q += ` order by winget_id, version desc`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e LibraryEntry
			var installersJSON []byte
			if err := rows.Scan(&e.ID, &e.WingetID, &e.Version, &e.Publisher,
				&e.Description, &e.License, &e.Homepage, &e.PublisherURL,
				&installersJSON, &e.ResolvedAt, &e.Importable,
				&e.ImportReason, &e.UpdatedAt); err != nil {
				return err
			}
			_ = json.Unmarshal(installersJSON, &e.Installers)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// AddLibraryTag attaches a tag to a library entry (identified by its
// winget_id and version).
func (s *Service) AddLibraryTag(ctx context.Context, tenantID uuid.UUID,
	actor, wingetID, version, tag string) (LibraryTag, error) {

	out := LibraryTag{TenantID: tenantID, PackageID: wingetID + "@" + version, Tag: tag}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_library_tags (tenant_id, package_id, tag, tagged_by)
			values ($1,$2,$3,$4)
			on conflict (tenant_id, package_id, tag) do update set tagged_at = now()`,
			tenantID, wingetID+"@"+version, tag, actor)
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "library.tagged",
			ObjectType: "library", ObjectID: wingetID,
			Details: map[string]any{"winget_id": wingetID, "version": version, "tag": tag},
		}); err != nil {
			return err
		}
		out.TaggedBy = actor
		out.TaggedAt = s.now()
		return nil
	})
	return out, err
}

// ListLibraryTags returns all tags for a library entry.
func (s *Service) ListLibraryTags(ctx context.Context, tenantID uuid.UUID,
	wingetID, version string) ([]LibraryTag, error) {

	out := []LibraryTag{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tag, tagged_by, tagged_at
			from patch_library_tags
			where tenant_id = $1 and package_id = $2
			order by tagged_at`, tenantID, wingetID+"@"+version)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t LibraryTag
			if err := rows.Scan(&t.Tag, &t.TaggedBy, &t.TaggedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// ResolvedInstaller is one installer entry of a winget manifest, cached in
// the Library for the console's Import button.
type ResolvedInstaller struct {
	Arch        string `json:"arch"`
	Type        string `json:"type"`
	Scope       string `json:"scope,omitempty"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	ProductCode string `json:"product_code,omitempty"`
	Silent      bool   `json:"silent,omitempty"`
	NestedType  string `json:"nested_type,omitempty"`
	NestedPath  string `json:"nested_path,omitempty"`
}

// Sort acquisition request states in a stable order for display.
var acqStateOrder = map[AcqRequestState]int{
	AcqRequestPending:   0,
	AcqRequestApproved:  1,
	AcqRequestFulfilled: 2,
	AcqRequestCancelled: 3,
}

func (a AcqRequestState) order() int { return acqStateOrder[a] }

// Sort acquisition requests by state then creation time.
func sortAcqRequests(rs []AcquisitionRequest) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].State != rs[j].State {
			return acqStateOrder[rs[i].State] < acqStateOrder[rs[j].State]
		}
		return rs[i].CreatedAt < rs[j].CreatedAt
	})
}
