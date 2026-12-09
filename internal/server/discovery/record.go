package discovery

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Inputs cleans a source's machines for storage, dropping rows naming none.
func Inputs(found []Asset) []store.DiscoveredInput {
	rows := make([]store.DiscoveredInput, 0, len(found))
	for _, a := range found {
		c, ok := Clean(a)
		if !ok {
			continue
		}
		rows = append(rows, store.DiscoveredInput{SourceRef: c.SourceRef, Hostname: c.Hostname,
			HostKey: HostKey(c.Hostname), OS: c.OS, IPAddress: c.IPAddress, MACAddress: c.MACAddress,
			Department: c.Department, Location: c.Location})
	}
	return rows
}

// Record stores a source's machines and tells the workspace about new ones
// with no agent. notifier may be nil.
func Record(ctx context.Context, db *store.DB, notifier *notify.Service, tenantID uuid.UUID, source string, found []Asset, replace bool, now time.Time) ([]store.DiscoveredAsset, error) {
	added, err := db.ReplaceDiscovered(ctx, tenantID, source, Inputs(found), replace, now)
	if err != nil {
		return nil, err
	}
	if len(added) > 0 && notifier != nil {
		notifier.Emit(ctx, tenantID, notify.DeviceUnmanagedFound, Notice(source, added))
	}
	return added, nil
}

// SourceLabel names a source in a sentence.
func SourceLabel(source string) string {
	switch source {
	case store.SourceCSV:
		return "an inventory import"
	case store.SourceIntune:
		return "Intune"
	case store.SourceJamf:
		return "Jamf"
	case store.SourceEntra:
		return "Entra ID"
	case store.SourceAzure:
		return "Azure"
	case store.SourceAWS:
		return "AWS"
	case store.SourceGCP:
		return "Google Cloud"
	case store.SourceNetwork:
		return "an agent's network view"
	case store.SourceLDAP:
		return "Active Directory"
	case store.SourceNetworkScan:
		return "a network scan"
	case store.SourceDHCP:
		return "DHCP leases"
	case store.SourceSCCM:
		return "SCCM"
	}
	return source
}

// Notice is the notification for newly found machines with no agent: names
// and OS only.
func Notice(source string, added []store.DiscoveredAsset) notify.Payload {
	const named = 5
	lines := make([]string, 0, named+1)
	for i, a := range added {
		if i == named {
			lines = append(lines, fmt.Sprintf("and %d more", len(added)-named))
			break
		}
		name := a.Hostname
		if name == "" {
			name = a.SourceRef
		}
		if a.OS != "" {
			name += " (" + a.OS + ")"
		}
		lines = append(lines, name)
	}
	title := fmt.Sprintf("%d machines without the agent found in %s", len(added), SourceLabel(source))
	if len(added) == 1 {
		title = "A machine without the agent found in " + SourceLabel(source)
	}
	return notify.Payload{Title: title, Body: strings.Join(lines, "\n"), Link: "/devices/coverage"}
}
