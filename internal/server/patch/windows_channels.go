package patch

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Windows' own update channels beside DSS One (PRD 7.5).
//
// Windows Update for Business: when on, each Windows device's signed ops
// document carries the quality and feature update deferrals for its DSS One
// fleet ring, and the agent writes them to the documented Windows Update
// policy values (HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate:
// DeferQualityUpdates / DeferQualityUpdatesPeriodInDays, DeferFeatureUpdates
// / DeferFeatureUpdatesPeriodInDays -- the registry form of the Update CSP),
// so Windows' own Windows Update follows the same pilot-to-general order as
// DSS One deployments. The agent reports what is in force (inventory kind
// "wufb"), including values someone else (Group Policy, Intune) set.
//
// ConfigMgr co-existence: the agent reports a Configuration Manager client
// and the software updates ConfigMgr has deployed to it (inventory kinds
// "configmgr" and "configmgr_update"). DSS One never installs an update
// ConfigMgr manages on that device, and with ConfigMgrDeferOS on it leaves
// every OS patch (cumulative updates, feature upgrades, Windows Update
// installs) on such a device to ConfigMgr; applications stay with DSS One.

// WUfBRing is the deferral for one fleet ring.
type WUfBRing struct {
	QualityDays int `json:"quality_days"`
	FeatureDays int `json:"feature_days"`
}

// WindowsChannels is the tenant's Windows channel settings.
type WindowsChannels struct {
	WUfBEnabled bool `json:"wufb_enabled"`
	// Rings are the deferrals for fleet rings 0 (pilot) to 4 (general).
	Rings            []WUfBRing `json:"rings"`
	ConfigMgrDeferOS bool       `json:"configmgr_defer_os"`
	UpdatedBy        string     `json:"updated_by,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

// FleetRingNames names fleet rings 0..4 as the console does.
var FleetRingNames = []string{"pilot", "canary", "early", "broad", "general"}

// DefaultWUfBRings widens the gap ring by ring: the pilot ring gets updates
// as Windows releases them, general ten days (quality) and four months
// (feature) later.
func DefaultWUfBRings() []WUfBRing {
	return []WUfBRing{{0, 0}, {2, 30}, {4, 60}, {7, 90}, {10, 120}}
}

func (w WindowsChannels) validate() error {
	if len(w.Rings) != len(FleetRingNames) {
		return errf(ErrInvalid, "rings must list the %d fleet rings, pilot to general", len(FleetRingNames))
	}
	for i, r := range w.Rings {
		// The limits Windows itself enforces on these policy values.
		if r.QualityDays < 0 || r.QualityDays > 30 {
			return errf(ErrInvalid, "%s: quality update deferral must be 0 to 30 days", FleetRingNames[i])
		}
		if r.FeatureDays < 0 || r.FeatureDays > 365 {
			return errf(ErrInvalid, "%s: feature update deferral must be 0 to 365 days", FleetRingNames[i])
		}
	}
	return nil
}

func windowsChannelsTx(ctx context.Context, tx pgx.Tx) (WindowsChannels, error) {
	out := WindowsChannels{Rings: DefaultWUfBRings()}
	var rings []byte
	var at time.Time
	err := tx.QueryRow(ctx, `select wufb_enabled, wufb_rings, configmgr_defer_os, updated_by, updated_at
		from patch_windows_channels`).Scan(&out.WUfBEnabled, &rings, &out.ConfigMgrDeferOS, &out.UpdatedBy, &at)
	if noRows(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var rs []WUfBRing
	if json.Unmarshal(rings, &rs) == nil && len(rs) == len(FleetRingNames) {
		out.Rings = rs
	}
	out.UpdatedAt = &at
	return out, nil
}

// WindowsChannels returns the tenant's Windows channel settings.
func (s *Service) WindowsChannels(ctx context.Context, tenantID uuid.UUID) (WindowsChannels, error) {
	var out WindowsChannels
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = windowsChannelsTx(ctx, tx)
		return err
	})
	return out, err
}

// SetWindowsChannels saves them and audits the change. Devices pick the
// WUfB deferrals up with their next ops document.
func (s *Service) SetWindowsChannels(ctx context.Context, tenantID uuid.UUID, actor string, in WindowsChannels) (WindowsChannels, error) {
	if in.Rings == nil {
		in.Rings = DefaultWUfBRings()
	}
	if err := in.validate(); err != nil {
		return WindowsChannels{}, err
	}
	var out WindowsChannels
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := windowsChannelsTx(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_windows_channels (tenant_id, wufb_enabled, wufb_rings, configmgr_defer_os, updated_by, updated_at)
			values ($1,$2,$3,$4,$5,$6)
			on conflict (tenant_id) do update set wufb_enabled = excluded.wufb_enabled, wufb_rings = excluded.wufb_rings,
				configmgr_defer_os = excluded.configmgr_defer_os, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, in.WUfBEnabled, mustJSON(in.Rings), in.ConfigMgrDeferOS, actor, s.now().UTC()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.windows_channels_changed", ObjectType: "patch_settings",
			ObjectID: tenantID.String(), Details: map[string]any{
				"wufb_enabled": in.WUfBEnabled, "rings": in.Rings, "configmgr_defer_os": in.ConfigMgrDeferOS,
				"before": map[string]any{"wufb_enabled": before.WUfBEnabled, "rings": before.Rings, "configmgr_defer_os": before.ConfigMgrDeferOS},
			}}); err != nil {
			return err
		}
		out, err = windowsChannelsTx(ctx, tx)
		return err
	})
	return out, err
}

// ConfigMgr inventory kinds.
const (
	ConfigMgrClientKind = "configmgr"
	ConfigMgrUpdateKind = "configmgr_update"
)

// configMgrClient reports whether a device's inventory shows a ConfigMgr client.
func configMgrClient(e Endpoint) bool {
	for _, it := range e.Inventory {
		if it.Kind == ConfigMgrClientKind {
			return true
		}
	}
	return false
}

// osPatch is a package that patches Windows itself rather than an application.
func osPatch(p Package) bool {
	switch p.Kind {
	case "msu", manifest.KindFeature:
		return true
	case manifest.KindNative:
		return p.Native != nil && p.Native.Source == manifest.NativeWindowsUpdate
	}
	return false
}

// configMgrDecision is configMgrOwns without the database: why ConfigMgr,
// not DSS One, installs p on e ("" when DSS One does).
func configMgrDecision(p Package, e Endpoint, deferOS bool) string {
	if !strings.EqualFold(e.OS, "windows") || !configMgrClient(e) {
		return ""
	}
	if p.KB != "" {
		for _, it := range e.Inventory {
			if it.Kind == ConfigMgrUpdateKind && strings.EqualFold(it.ID, p.KB) {
				return "ConfigMgr has deployed " + p.KB + " to this device; DSS One does not install it as well"
			}
		}
	}
	if deferOS && osPatch(p) {
		return "OS patches are left to ConfigMgr on devices with its client (Windows channel settings)"
	}
	return ""
}

// configMgrOwns reads the tenant setting and decides for one device.
func configMgrOwns(ctx context.Context, tx pgx.Tx, p Package, e Endpoint) string {
	if !strings.EqualFold(e.OS, "windows") || !configMgrClient(e) {
		return ""
	}
	var deferOS bool
	if err := tx.QueryRow(ctx, `select configmgr_defer_os from patch_windows_channels`).Scan(&deferOS); err != nil && !noRows(err) {
		// Unreadable setting: still never double-install a managed KB.
		deferOS = false
	}
	return configMgrDecision(p, e, deferOS)
}
