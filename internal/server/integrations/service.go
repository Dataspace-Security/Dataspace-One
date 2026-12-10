package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Service runs connections against the store: the scheduled read, the
// test button, an approved containment, and the Zabbix health push.
type Service struct {
	DB     *store.DB
	Sealer pki.Sealer
	Reach  siem.Reach
	Log    *slog.Logger
	// StaleAfter is when a device that has not checked in counts as stale
	// in the health items; 0 is 30 minutes.
	StaleAfter time.Duration
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Conn opens a stored connection's credential and settings.
func (s *Service) Conn(ctx context.Context, c store.ToolConnection) (Conn, error) {
	cfg, err := Parse(c.Kind, c.Config)
	if err != nil {
		return Conn{}, err
	}
	out := Conn{Kind: c.Kind, URL: c.URL, Config: cfg, Reach: s.Reach}
	if len(c.SecretSealed) > 0 {
		if s.Sealer == nil {
			return Conn{}, errors.New("integrations: no key encryption key is configured to open the credential")
		}
		secret, err := s.Sealer.Open(ctx, c.SecretSealed)
		if err != nil {
			return Conn{}, fmt.Errorf("integrations: the stored credential could not be opened: %w", err)
		}
		out.Secret = secret
	}
	if NeedsSecret(c.Kind) && len(out.Secret) == 0 {
		return Conn{}, errors.New("integrations: this connection has no credential")
	}
	return out, nil
}

// SyncResult is one read's outcome.
type SyncResult struct {
	Seen   int `json:"seen"`
	Mapped int `json:"mapped"`
	Pushed int `json:"pushed,omitempty"`
}

// Sync reads one connection now and stores what it found, or for Zabbix
// pushes the workspace's health. A failure is recorded on the connection
// and leaves the stored assets as they were.
func (s *Service) Sync(ctx context.Context, c store.ToolConnection) (SyncResult, error) {
	res, err := s.sync(ctx, c)
	if err != nil {
		_ = s.DB.NoteToolSyncFailure(context.WithoutCancel(ctx), c.TenantID, c.ID, UserMessage(err))
	}
	return res, err
}

func (s *Service) sync(ctx context.Context, c store.ToolConnection) (SyncResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	if c.Kind == KindZabbix {
		conn, err := s.Conn(ctx, c)
		if err != nil {
			return SyncResult{}, err
		}
		items, err := s.HealthItems(ctx, c.TenantID)
		if err != nil {
			return SyncResult{}, err
		}
		if _, err := Push(ctx, conn, items); err != nil {
			return SyncResult{}, err
		}
		if _, _, err := s.DB.ReplaceToolAssets(ctx, c.TenantID, c.ID, nil); err != nil {
			return SyncResult{}, err
		}
		return SyncResult{Pushed: len(items)}, nil
	}

	var rows []store.ToolAsset
	if c.Kind == KindHyperV {
		var err error
		if rows, err = s.DB.HyperVGuests(ctx, c.TenantID); err != nil {
			return SyncResult{}, err
		}
	} else {
		conn, err := s.Conn(ctx, c)
		if err != nil {
			return SyncResult{}, err
		}
		assets, err := Read(ctx, conn)
		if err != nil {
			return SyncResult{}, err
		}
		rows = Rows(assets)
	}
	seen, mapped, err := s.DB.ReplaceToolAssets(ctx, c.TenantID, c.ID, rows)
	if err != nil {
		return SyncResult{}, err
	}
	return SyncResult{Seen: seen, Mapped: mapped}, nil
}

// Rows bounds and converts assets for storage.
func Rows(assets []Asset) []store.ToolAsset {
	cut := func(s string, n int) string {
		s = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1
			}
			return r
		}, s))
		if len(s) > n {
			s = s[:n]
		}
		return s
	}
	out := make([]store.ToolAsset, 0, len(assets))
	seen := map[string]bool{}
	for _, a := range assets {
		id := cut(a.ExternalID, 300)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		risk := a.Risk
		if RiskRank(risk) == 0 {
			risk = ""
		}
		details, _ := json.Marshal(a.Details)
		if len(details) > 16<<10 || string(details) == "null" {
			details = []byte(`{}`)
		}
		out = append(out, store.ToolAsset{ExternalID: id, AssetKind: a.Kind, Hostname: cut(a.Hostname, 255),
			Serial: cut(a.Serial, 128), MACAddress: NormalizeMAC(a.MAC), IPAddress: cut(a.IP, 64),
			OS: cut(a.OS, 200), State: cut(a.State, 64), Risk: risk, OpenAlerts: max(a.OpenAlerts, 0),
			Details: details})
	}
	return out
}

// Test runs a stored connection's test and records the outcome as its
// health. Hyper-V has no remote end: its test counts the hosts reporting
// VMs, which proves agents on Hyper-V hosts are sending the inventory.
func (s *Service) Test(ctx context.Context, c store.ToolConnection) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var msg string
	var err error
	if c.Kind == KindHyperV {
		var guests []store.ToolAsset
		guests, err = s.DB.HyperVGuests(ctx, c.TenantID)
		if err == nil {
			hosts := map[string]bool{}
			for _, g := range guests {
				var d map[string]any
				_ = json.Unmarshal(g.Details, &d)
				if h, ok := d["host"].(string); ok {
					hosts[h] = true
				}
			}
			if len(guests) == 0 {
				err = errors.New("integrations: no agent on a Hyper-V host has reported VMs yet; install the agent on the hosts and wait for their next inventory")
			} else {
				msg = fmt.Sprintf("%d VMs reported by agents on %d Hyper-V hosts.", len(guests), len(hosts))
			}
		}
	} else {
		var conn Conn
		if conn, err = s.Conn(ctx, c); err == nil {
			msg, err = Test(ctx, conn)
		}
	}
	note := ""
	if err != nil {
		note = UserMessage(err)
	}
	_ = s.DB.NoteToolTest(context.WithoutCancel(ctx), c.TenantID, c.ID, note)
	return msg, err
}

// HealthItems is the workspace's health as Zabbix items.
func (s *Service) HealthItems(ctx context.Context, tenantID uuid.UUID) ([]HealthItem, error) {
	stale := s.StaleAfter
	if stale <= 0 {
		stale = 30 * time.Minute
	}
	m, err := s.DB.IntegrationHealth(ctx, tenantID, stale)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]HealthItem, 0, len(keys)+1)
	for _, k := range keys {
		out = append(out, HealthItem{Key: k, Value: strconv.Itoa(m[k])})
	}
	return append(out, HealthItem{Key: "dssone.ping", Value: "1"}), nil
}

// Run syncs due connections until ctx ends. Safe on every replica: a
// connection is claimed by the same statement that schedules its next run.
func (s *Service) Run(ctx context.Context) {
	host, _ := os.Hostname()
	holder := host + "-" + uuid.NewString()[:8]
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		due, err := s.DB.DueToolConnections(ctx, holder, 20)
		if err != nil && ctx.Err() == nil {
			s.log().Warn("tool connections: listing due connections failed", "err", err)
		}
		for _, c := range due {
			if ctx.Err() != nil {
				return
			}
			if res, err := s.Sync(ctx, c); err != nil {
				s.log().Warn("tool connection sync failed", "tenant", c.TenantID, "connection", c.Name, "kind", c.Kind, "err", UserMessage(err))
			} else {
				s.log().Debug("tool connection synced", "tenant", c.TenantID, "connection", c.Name, "seen", res.Seen, "mapped", res.Mapped)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// UserMessage is an error as a person reads it: without the package
// prefix, first letter capitalised.
func UserMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimPrefix(err.Error(), "integrations: ")
	if msg == "" {
		return msg
	}
	return strings.ToUpper(msg[:1]) + msg[1:]
}
