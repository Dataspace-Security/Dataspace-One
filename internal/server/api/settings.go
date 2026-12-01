package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/edition"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// ServerInfoResponse is the body of GET /api/v1/admin/server.
type ServerInfoResponse struct {
	Version  string          `json:"version"`
	Commit   string          `json:"commit"`
	Mode     string          `json:"mode"`
	Keys     []store.KeyInfo `json:"keys,omitempty"`
	Storage  StorageInfo     `json:"storage"`
	Intake   IntakeInfo      `json:"intake"`
	Settings SettingsInfo    `json:"settings"`
}

// StorageInfo holds the object-store configuration.
type StorageInfo struct {
	Backend string `json:"backend"`
	Bucket  string `json:"bucket,omitempty"`
}

// IntakeInfo holds the intake configuration.
type IntakeInfo struct {
	Mode     string `json:"mode"`
	BatchMax int    `json:"batch_max"`
}

// SettingsInfo holds the writable server settings.
type SettingsInfo struct {
	InstanceName       string `json:"instance_name"`
	ConsoleName        string `json:"console_name"`
	HSTSEnabled        bool   `json:"hsts_enabled"`
	HSTSMaxAge         int    `json:"hsts_max_age"`
	MFARequired        string `json:"mfa_required"`
	EgressLockEnabled  bool   `json:"egress_lock_enabled"`
	FailClosedBlocking bool   `json:"fail_closed_blocking"`
	BackupRetention    int    `json:"backup_retention"`
}

// UpdateServerSettingsRequest is the body of PUT /api/v1/admin/server.
type UpdateServerSettingsRequest struct {
	InstanceName       string `json:"instance_name"`
	ConsoleName        string `json:"console_name"`
	HSTSEnabled        *bool  `json:"hsts_enabled"`
	HSTSMaxAge         *int   `json:"hsts_max_age"`
	MFARequired        string `json:"mfa_required"`
	EgressLockEnabled  *bool  `json:"egress_lock_enabled"`
	FailClosedBlocking *bool  `json:"fail_closed_blocking"`
	BackupRetention    *int   `json:"backup_retention"`
}

// handleGetServerInfo returns deployment info for the Settings page.
func (s *Server) handleGetServerInfo(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}

	ctx := r.Context()

	// Version/commit from the stamped vars set in New().
	info := ServerInfoResponse{
		Version: s.version,
		Commit:  s.commit,
		Mode: edition.Resolve(map[bool]string{true: "single", false: "multi"}[s.singleTenant],
			s.licensing != nil, s.patch != nil).Mode,
	}

	// Key labels.
	if s.sealer != nil || s.bundles != nil {
		keys, _ := store.KeyLabels(ctx, s.sealer, s.bundles, p.TenantID)
		info.Keys = keys
	}

	// Storage config — read from the server struct fields.
	info.Storage = StorageInfo{
		Backend: s.objectStoreBackend,
		Bucket:  s.objectStoreBucket,
	}

	// Intake config.
	info.Intake = IntakeInfo{
		Mode:     "api",
		BatchMax: 1000,
	}

	// Server settings from the database.
	row, err := s.db.ServerSettings(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	info.Settings = SettingsInfo{
		InstanceName:       row.InstanceName,
		ConsoleName:        row.ConsoleName,
		HSTSEnabled:        row.HSTSEnabled,
		HSTSMaxAge:         row.HSTSMaxAge,
		MFARequired:        row.MFARequired,
		EgressLockEnabled:  row.EgressLockEnabled,
		FailClosedBlocking: row.FailClosedBlocking,
		BackupRetention:    row.BackupRetention,
	}

	writeJSON(w, r, http.StatusOK, info)
}

// handlePutServerSettings updates writable server settings. Owner-only.
func (s *Server) handlePutServerSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}

	var body UpdateServerSettingsRequest
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid JSON body")
		return
	}

	existing, err := s.db.ServerSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	updated := store.ServerSettings{
		TenantID:           p.TenantID,
		InstanceName:       existing.InstanceName,
		ConsoleName:        existing.ConsoleName,
		SigningKeyLabel:    existing.SigningKeyLabel,
		CAKeyLabel:         existing.CAKeyLabel,
		ObjectStoreBackend: existing.ObjectStoreBackend,
		ObjectStoreBucket:  existing.ObjectStoreBucket,
		IntakeMode:         existing.IntakeMode,
		IntakeBatchMax:     existing.IntakeBatchMax,
		HSTSEnabled:        existing.HSTSEnabled,
		HSTSMaxAge:         existing.HSTSMaxAge,
		MFARequired:        existing.MFARequired,
		EgressLockEnabled:  existing.EgressLockEnabled,
		FailClosedBlocking: existing.FailClosedBlocking,
		BackupRetention:    existing.BackupRetention,
		UpdatedAt:          existing.UpdatedAt,
	}

	if body.InstanceName != "" {
		updated.InstanceName = body.InstanceName
	}
	if body.ConsoleName != "" {
		updated.ConsoleName = body.ConsoleName
	}
	if body.HSTSEnabled != nil {
		updated.HSTSEnabled = *body.HSTSEnabled
	}
	if body.HSTSMaxAge != nil {
		updated.HSTSMaxAge = *body.HSTSMaxAge
	}
	if body.MFARequired != "" {
		updated.MFARequired = body.MFARequired
	}
	if body.EgressLockEnabled != nil {
		updated.EgressLockEnabled = *body.EgressLockEnabled
	}
	if body.FailClosedBlocking != nil {
		updated.FailClosedBlocking = *body.FailClosedBlocking
	}
	if body.BackupRetention != nil {
		updated.BackupRetention = *body.BackupRetention
	}

	if err := s.db.PutServerSettings(r.Context(), p.TenantID, updated, &p.UserID, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "server.settings.updated", "server", p.TenantID.String(),
		map[string]any{
			"instance_name":        updated.InstanceName,
			"console_name":         updated.ConsoleName,
			"hsts_enabled":         updated.HSTSEnabled,
			"hsts_max_age":         updated.HSTSMaxAge,
			"mfa_required":         updated.MFARequired,
			"egress_lock_enabled":  updated.EgressLockEnabled,
			"fail_closed_blocking": updated.FailClosedBlocking,
			"backup_retention":     updated.BackupRetention,
		})

	writeJSON(w, r, http.StatusOK, map[string]string{"ok": "updated"})
}

// edition resolves the deployment edition for the response from the struct
// fields populated at startup.
func (s *Server) edition() edition.Edition {
	return edition.Resolve(
		map[bool]string{true: "single", false: "multi"}[s.singleTenant],
		s.licensing != nil,
		s.patch != nil,
	)
}
