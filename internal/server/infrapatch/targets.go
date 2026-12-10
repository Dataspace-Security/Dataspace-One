package infrapatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TargetConfig is a target's non-secret settings.
type TargetConfig struct {
	// TLSPinSHA256 is the hex SHA-256 of the device's certificate (DER),
	// for a device with its own self-signed certificate. Empty: the
	// certificate must chain to the system roots.
	TLSPinSHA256 string `json:"tls_pin_sha256,omitempty"`
	// Username: the vCenter or IOS-XE account, the Proxmox token id
	// (user@realm!tokenid), the SSH user.
	Username string `json:"username,omitempty"`
	// SSH only.
	SSHHostKey     string `json:"ssh_host_key,omitempty"` // SHA256:... fingerprint
	VersionCommand string `json:"version_command,omitempty"`
	BackupCommand  string `json:"backup_command,omitempty"`
	VersionRegex   string `json:"version_regex,omitempty"`
}

// Target is a network device or hypervisor manager.
type Target struct {
	ID         uuid.UUID      `json:"id"`
	Kind       string         `json:"kind"`
	Category   string         `json:"category"`
	Role       string         `json:"role"`
	Name       string         `json:"name"`
	Address    string         `json:"address"`
	Config     TargetConfig   `json:"config"`
	Version    string         `json:"version"`
	Model      string         `json:"model"`
	Serial     string         `json:"serial"`
	Hostname   string         `json:"hostname"`
	Facts      map[string]any `json:"facts"`
	LastReadAt *time.Time     `json:"last_read_at,omitempty"`
	LastError  string         `json:"last_error"`
	CreatedBy  string         `json:"created_by"`
	CreatedAt  time.Time      `json:"created_at"`
	// Recovery is what the vendor supports for going back (not stored).
	Recovery Recovery `json:"recovery"`
	// ToolConnection is the connected-tool connection (0580, Integrations >
	// Connected tools) a vCenter or Proxmox target reads its address and
	// credential from (0631): one place to configure a hypervisor manager.
	// Empty for a network device, which keeps its own.
	ToolConnection string `json:"tool_connection,omitempty"`
	// caPEM is the connection's CA certificate for an internal certificate
	// authority, when it has one. Never sent to the console.
	caPEM string
}

// NewTarget is a registration.
type NewTarget struct {
	Kind    string       `json:"kind"`
	Role    string       `json:"role"`
	Name    string       `json:"name"`
	Address string       `json:"address"`
	Config  TargetConfig `json:"config"`
	// Secret is the API token, API key or password. Write-only. A
	// hypervisor target takes none: its credential is its connection's.
	Secret string `json:"secret"`
	// ToolConnection names the connected-tool connection of the same kind
	// a vCenter or Proxmox target uses. Required for those; refused for a
	// network device.
	ToolConnection string `json:"tool_connection,omitempty"`
}

var (
	pinRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sshFPRe   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	pveUserRe = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$`)
	roles     = map[string]bool{"firewall": true, "switch": true, "router": true, "access_point": true,
		"load_balancer": true, "wireless_controller": true, "manager": true, "other": true}
)

func categoryForKind(kind string) (string, bool) {
	switch kind {
	case KindFortiGate, KindPANOS, KindIOSXE, KindSSH:
		return CatNetwork, true
	case KindVCenter, KindProxmox:
		return CatHypervisor, true
	}
	return "", false
}

// validate checks a registration; secret may be empty on an update.
func (n *NewTarget) validate(needSecret bool) error {
	n.Kind = strings.ToLower(strings.TrimSpace(n.Kind))
	cat, ok := categoryForKind(n.Kind)
	if !ok {
		return errf(ErrInvalid, "kind must be fortigate, panos, iosxe, ssh, vcenter or proxmox")
	}
	n.Name = clean(n.Name, 120)
	if n.Name == "" {
		return errf(ErrInvalid, "name is required")
	}
	if n.Role == "" {
		n.Role = "other"
		if cat == CatHypervisor {
			n.Role = "manager"
		}
	}
	if !roles[n.Role] {
		return errf(ErrInvalid, "unknown role %q", n.Role)
	}
	n.ToolConnection = strings.TrimSpace(n.ToolConnection)
	if cat == CatHypervisor {
		// The address, the account and the credential are the connection's
		// (0631); only the name, the role and a TLS pin are the target's.
		if n.ToolConnection == "" {
			return errf(ErrInvalid, "name the %s connection under Integrations > Connected tools this target uses", n.Kind)
		}
		if strings.TrimSpace(n.Secret) != "" {
			return errf(ErrInvalid, "the credential is the connected tool's; change it there")
		}
		c := &n.Config
		c.TLSPinSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c.TLSPinSHA256), ":", ""))
		if c.TLSPinSHA256 != "" && !pinRe.MatchString(c.TLSPinSHA256) {
			return errf(ErrInvalid, "tls_pin_sha256 must be the certificate's SHA-256 in hex")
		}
		n.Config = TargetConfig{TLSPinSHA256: c.TLSPinSHA256}
		n.Address, n.Secret = "", ""
		return nil
	}
	if n.ToolConnection != "" {
		return errf(ErrInvalid, "only a vCenter or Proxmox target uses a connected tool")
	}
	n.Address = strings.TrimSpace(n.Address)
	n.Address = strings.TrimPrefix(n.Address, "https://")
	host := n.Address
	if h, _, err := net.SplitHostPort(n.Address); err == nil {
		host = h
	}
	if host == "" || len(n.Address) > 255 || strings.ContainsAny(n.Address, "/?#@ ") {
		return errf(ErrInvalid, "address must be a host name or address, optionally with :port")
	}
	c := &n.Config
	c.TLSPinSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c.TLSPinSHA256), ":", ""))
	if c.TLSPinSHA256 != "" && !pinRe.MatchString(c.TLSPinSHA256) {
		return errf(ErrInvalid, "tls_pin_sha256 must be the certificate's SHA-256 in hex")
	}
	c.Username = clean(c.Username, 120)
	switch n.Kind {
	case KindIOSXE, KindVCenter, KindSSH:
		if c.Username == "" {
			return errf(ErrInvalid, "username is required for %s", n.Kind)
		}
	case KindProxmox:
		if !pveUserRe.MatchString(c.Username) {
			return errf(ErrInvalid, "username is the API token id, user@realm!tokenid")
		}
	}
	if n.Kind == KindSSH {
		if !sshFPRe.MatchString(c.SSHHostKey) {
			return errf(ErrInvalid, "ssh_host_key must be the SHA256: fingerprint of the device's host key")
		}
		for _, cmd := range []string{c.VersionCommand, c.BackupCommand} {
			if err := CheckReadOnlyCommand(cmd); err != nil {
				return err
			}
		}
		if c.VersionRegex != "" {
			re, err := regexp.Compile(c.VersionRegex)
			if err != nil || re.NumSubexp() < 1 || len(c.VersionRegex) > 200 {
				return errf(ErrInvalid, "version_regex must compile and capture the version in a group")
			}
		}
	} else {
		c.SSHHostKey, c.VersionCommand, c.BackupCommand, c.VersionRegex = "", "", "", ""
	}
	if needSecret && strings.TrimSpace(n.Secret) == "" {
		return errf(ErrInvalid, "the credential is required")
	}
	if len(n.Secret) > 4096 {
		return errf(ErrInvalid, "the credential is too long")
	}
	return nil
}

// targetSelect reads a target with, for a hypervisor manager, the
// connected-tool connection it uses (0631): the address and account come
// from there, so changing the connection changes what patching dials.
const targetSelect = `select t.id, t.kind, t.category, t.role, t.name, t.address, t.config, t.version, t.model,
	t.serial, t.hostname, t.facts, t.last_read_at, t.last_error, t.created_by, t.created_at,
	c.name, c.url, coalesce(c.config::text, '{}')
	from infra_targets t
	left join tool_connections c on c.tenant_id = t.tenant_id and c.id = t.tool_connection_id`

// targetSecretSQL reads the sealed credential a target is dialled with: its
// connection's for a hypervisor manager, its own for a network device.
const targetSecretSQL = `select coalesce(c.secret_sealed, t.secret_sealed)
	from infra_targets t
	left join tool_connections c on c.tenant_id = t.tenant_id and c.id = t.tool_connection_id
	where t.id = $1`

// connectionSettings is the part of a connected tool's settings
// (integrations.Config) a hypervisor target uses.
type connectionSettings struct {
	Username string `json:"username"`
	TokenID  string `json:"token_id"`
	CAPEM    string `json:"ca_pem"`
}

// connectionAddress is the host[:port] of a connection's https URL.
func connectionAddress(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
		return u.Host
	}
	a := strings.TrimPrefix(strings.TrimSpace(raw), "https://")
	if i := strings.IndexAny(a, "/?#"); i >= 0 {
		a = a[:i]
	}
	return a
}

func scanTarget(r pgx.Row) (Target, error) {
	var t Target
	var cfg, facts []byte
	var connName, connURL *string
	var connCfg string
	err := r.Scan(&t.ID, &t.Kind, &t.Category, &t.Role, &t.Name, &t.Address, &cfg, &t.Version, &t.Model,
		&t.Serial, &t.Hostname, &facts, &t.LastReadAt, &t.LastError, &t.CreatedBy, &t.CreatedAt,
		&connName, &connURL, &connCfg)
	if err != nil {
		return t, err
	}
	_ = json.Unmarshal(cfg, &t.Config)
	_ = json.Unmarshal(facts, &t.Facts)
	if t.Facts == nil {
		t.Facts = map[string]any{}
	}
	if connName != nil {
		var cs connectionSettings
		_ = json.Unmarshal([]byte(connCfg), &cs)
		t.ToolConnection, t.caPEM = *connName, cs.CAPEM
		if connURL != nil {
			t.Address = connectionAddress(*connURL)
		}
		t.Config.Username = cs.Username
		if t.Kind == KindProxmox {
			t.Config.Username = cs.TokenID
		}
	}
	t.Recovery = VendorRecovery(t.Kind)
	return t, nil
}

// toolConnectionTx finds the connected-tool connection a hypervisor target
// names, of the same kind.
func toolConnectionTx(ctx context.Context, tx pgx.Tx, kind, name string) (uuid.UUID, string, error) {
	var id uuid.UUID
	var gotKind, rawURL string
	err := tx.QueryRow(ctx, `select id, kind, url from tool_connections where name = $1`, name).Scan(&id, &gotKind, &rawURL)
	if noRows(err) {
		return uuid.Nil, "", errf(ErrInvalid, "no connected tool is named %q", name)
	}
	if err != nil {
		return uuid.Nil, "", err
	}
	if gotKind != kind {
		return uuid.Nil, "", errf(ErrInvalid, "%q is a %s connection, not %s", name, gotKind, kind)
	}
	return id, connectionAddress(rawURL), nil
}

func listTargetsTx(ctx context.Context, tx pgx.Tx) ([]Target, error) {
	rows, err := tx.Query(ctx, targetSelect+` order by t.category, t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListTargets returns the registered devices and managers.
func (s *Service) ListTargets(ctx context.Context, tenantID uuid.UUID) ([]Target, error) {
	var out []Target
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = listTargetsTx(ctx, tx)
		return err
	})
	return out, err
}

// GetTarget returns one.
func (s *Service) GetTarget(ctx context.Context, tenantID, id uuid.UUID) (Target, error) {
	var t Target
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		t, err = scanTarget(tx.QueryRow(ctx, targetSelect+` where t.id = $1`, id))
		if noRows(err) {
			return ErrNotFound
		}
		return err
	})
	return t, err
}

// CreateTarget registers a device with its sealed credential.
func (s *Service) CreateTarget(ctx context.Context, tenantID uuid.UUID, a Actor, n NewTarget) (Target, error) {
	if !s.Ready() {
		return Target{}, ErrNotConfigured
	}
	if err := n.validate(true); err != nil {
		return Target{}, err
	}
	cat, _ := categoryForKind(n.Kind)
	var sealed []byte
	if cat != CatHypervisor {
		var err error
		if sealed, err = s.sealer.Seal(ctx, []byte(n.Secret)); err != nil {
			return Target{}, err
		}
	}
	cfg, _ := json.Marshal(n.Config)
	id := store.NewID()
	var out Target
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var connID *uuid.UUID
		if cat == CatHypervisor {
			cid, addr, err := toolConnectionTx(ctx, tx, n.Kind, n.ToolConnection)
			if err != nil {
				return err
			}
			// The address column keeps what the connection pointed at when
			// the target was registered, for the record; dialling reads
			// the connection's current one.
			connID, n.Address = &cid, addr
			if n.Address == "" {
				n.Address = n.ToolConnection
			}
		}
		if _, err := tx.Exec(ctx, `insert into infra_targets (id, tenant_id, kind, category, role, name, address,
			config, secret_sealed, created_by, tool_connection_id) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			id, tenantID, n.Kind, cat, n.Role, n.Name, n.Address, cfg, sealed, a.Email, connID); err != nil {
			if isUnique(err) {
				return errf(ErrConflict, "a device named %q already exists", n.Name)
			}
			return err
		}
		if err := s.audit(ctx, tx, tenantID, a, "infra.target_registered", "infra_target", id.String(),
			map[string]any{"kind": n.Kind, "name": n.Name, "address": n.Address, "role": n.Role,
				"tls_pinned": n.Config.TLSPinSHA256 != "", "ssh_host_key": n.Config.SSHHostKey,
				"tool_connection": n.ToolConnection}); err != nil {
			return err
		}
		var err error
		out, err = scanTarget(tx.QueryRow(ctx, targetSelect+` where t.id = $1`, id))
		return err
	})
	return out, err
}

// UpdateTarget changes settings and, when given, the credential.
func (s *Service) UpdateTarget(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, n NewTarget) (Target, error) {
	if !s.Ready() {
		return Target{}, ErrNotConfigured
	}
	cur, err := s.GetTarget(ctx, tenantID, id)
	if err != nil {
		return Target{}, err
	}
	n.Kind = cur.Kind
	if err := n.validate(false); err != nil {
		return Target{}, err
	}
	var sealed []byte
	if n.Secret != "" {
		if sealed, err = s.sealer.Seal(ctx, []byte(n.Secret)); err != nil {
			return Target{}, err
		}
	}
	cfg, _ := json.Marshal(n.Config)
	var out Target
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var connID *uuid.UUID
		if cur.Category == CatHypervisor {
			cid, addr, err := toolConnectionTx(ctx, tx, cur.Kind, n.ToolConnection)
			if err != nil {
				return err
			}
			connID, n.Address = &cid, addr
			if n.Address == "" {
				n.Address = n.ToolConnection
			}
		}
		if _, err := tx.Exec(ctx, `update infra_targets set role = $2, name = $3, address = $4, config = $5,
			secret_sealed = coalesce($6, secret_sealed), tool_connection_id = coalesce($7, tool_connection_id)
			where id = $1`, id, n.Role, n.Name, n.Address, cfg, sealed, connID); err != nil {
			if isUnique(err) {
				return errf(ErrConflict, "a device named %q already exists", n.Name)
			}
			return err
		}
		if err := s.audit(ctx, tx, tenantID, a, "infra.target_updated", "infra_target", id.String(),
			map[string]any{"name": n.Name, "address": n.Address, "credential_replaced": sealed != nil,
				"tls_pinned": n.Config.TLSPinSHA256 != "", "tool_connection": n.ToolConnection}); err != nil {
			return err
		}
		var err error
		out, err = scanTarget(tx.QueryRow(ctx, targetSelect+` where t.id = $1`, id))
		return err
	})
	return out, err
}

// DeleteTarget removes a device, its credential and its backups. A device
// named by an active change cannot be removed.
func (s *Service) DeleteTarget(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var busy bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from infra_changes where $1 = any(target_ids)
			and status in ('pending_approval', 'approved', 'running', 'waiting'))`, id).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return errf(ErrConflict, "an open change names this device")
		}
		var name string
		err := tx.QueryRow(ctx, `delete from infra_targets where id = $1 returning name`, id).Scan(&name)
		if noRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, a, "infra.target_deleted", "infra_target", id.String(), map[string]any{"name": name})
	})
}

// openSecret reads a target's sealed credential.
func (s *Service) openSecret(ctx context.Context, tenantID, id uuid.UUID) ([]byte, error) {
	if s.sealer == nil {
		return nil, ErrNotConfigured
	}
	var sealed []byte
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, targetSecretSQL, id).Scan(&sealed)
		if noRows(err) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(sealed) == 0 {
		return nil, errf(ErrInvalid, "the connected tool this target uses has no credential saved")
	}
	return s.sealer.Open(ctx, sealed)
}

// readTimeout bounds one read of a device.
const readTimeout = 3 * time.Minute

// RefreshTarget reads the version (and, for a manager, its hosts or nodes)
// from the vendor and stores it. Read-only on the device.
func (s *Service) RefreshTarget(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID) (Target, error) {
	t, err := s.GetTarget(ctx, tenantID, id)
	if err != nil {
		return t, err
	}
	secret, err := s.openSecret(ctx, tenantID, id)
	if err != nil {
		return t, err
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	facts := map[string]any{}
	var df DeviceFacts
	readErr := func() error {
		switch t.Kind {
		case KindVCenter:
			vc, err := s.drivers.VCenter(t, secret)
			if err != nil {
				return err
			}
			clusters, err := vc.Clusters(rctx)
			if err != nil {
				return err
			}
			hosts, err := vc.Hosts(rctx)
			if err != nil {
				return err
			}
			facts["clusters"], facts["hosts"] = clusters, hosts
		case KindProxmox:
			px, err := s.drivers.Proxmox(t, secret)
			if err != nil {
				return err
			}
			nodes, err := px.Nodes(rctx)
			if err != nil {
				return err
			}
			facts["nodes"] = nodes
		default:
			nd, err := s.drivers.Network(t, secret)
			if err != nil {
				return err
			}
			if df, err = nd.Facts(rctx); err != nil {
				return err
			}
			if imgs, err := nd.Images(rctx); err == nil && len(imgs) > 0 {
				facts["images"] = imgs
			}
		}
		return nil
	}()
	msg := ""
	if readErr != nil {
		msg = clean(readErr.Error(), 500)
	}
	rawFacts, _ := json.Marshal(facts)
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if readErr == nil {
			if _, err := tx.Exec(ctx, `update infra_targets set version = $2, model = $3, serial = $4, hostname = $5,
				facts = $6, last_read_at = $7, last_error = '' where id = $1`,
				id, clean(df.Version, 80), clean(df.Model, 120), clean(df.Serial, 80), clean(df.Hostname, 120), rawFacts, s.now()); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `update infra_targets set last_error = $2 where id = $1`, id, msg); err != nil {
			return err
		}
		detail := map[string]any{"name": t.Name, "version": df.Version}
		if readErr != nil {
			detail["error"] = msg
		}
		return s.audit(ctx, tx, tenantID, a, "infra.target_read", "infra_target", id.String(), detail)
	})
	if err != nil {
		return t, err
	}
	if readErr != nil {
		return t, readErr
	}
	return s.GetTarget(ctx, tenantID, id)
}

// ConfigBackup is a stored backup's listing (never its content).
type ConfigBackup struct {
	ID        uuid.UUID  `json:"id"`
	TargetID  uuid.UUID  `json:"target_id"`
	ChangeID  *uuid.UUID `json:"change_id,omitempty"`
	TakenAt   time.Time  `json:"taken_at"`
	SHA256    string     `json:"sha256"`
	SizeBytes int        `json:"size_bytes"`
	TakenBy   string     `json:"taken_by"`
	Reason    string     `json:"reason"`
}

// BackupTarget reads the configuration from the device and stores it sealed.
func (s *Service) BackupTarget(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, changeID *uuid.UUID, reason string) (ConfigBackup, error) {
	t, err := s.GetTarget(ctx, tenantID, id)
	if err != nil {
		return ConfigBackup{}, err
	}
	if t.Category != CatNetwork {
		return ConfigBackup{}, errf(ErrInvalid, "configuration backups are for network devices")
	}
	secret, err := s.openSecret(ctx, tenantID, id)
	if err != nil {
		return ConfigBackup{}, err
	}
	nd, err := s.drivers.Network(t, secret)
	if err != nil {
		return ConfigBackup{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	cfg, err := nd.Backup(rctx)
	if err != nil {
		return ConfigBackup{}, err
	}
	if len(cfg) == 0 {
		return ConfigBackup{}, errf(ErrUnavailable, "the device returned an empty configuration")
	}
	return s.storeBackup(ctx, tenantID, a, t, cfg, changeID, reason)
}

func (s *Service) storeBackup(ctx context.Context, tenantID uuid.UUID, a Actor, t Target, cfg []byte, changeID *uuid.UUID, reason string) (ConfigBackup, error) {
	sealed, err := s.sealer.Seal(ctx, cfg)
	if err != nil {
		return ConfigBackup{}, err
	}
	sum := sha256.Sum256(cfg)
	b := ConfigBackup{ID: store.NewID(), TargetID: t.ID, ChangeID: changeID, TakenAt: s.now().UTC().Truncate(time.Microsecond),
		SHA256: hex.EncodeToString(sum[:]), SizeBytes: len(cfg), TakenBy: a.Email, Reason: clean(reason, 200)}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `insert into infra_config_backups (id, tenant_id, target_id, change_id, taken_at,
			sha256, size_bytes, content_sealed, taken_by, reason) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			b.ID, tenantID, t.ID, changeID, b.TakenAt, b.SHA256, b.SizeBytes, sealed, b.TakenBy, b.Reason); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, a, "infra.config_backup_taken", "infra_target", t.ID.String(),
			map[string]any{"name": t.Name, "sha256": b.SHA256, "size_bytes": b.SizeBytes, "reason": b.Reason})
	})
	return b, err
}

// ListBackups lists a device's backups, newest first.
func (s *Service) ListBackups(ctx context.Context, tenantID, targetID uuid.UUID) ([]ConfigBackup, error) {
	out := []ConfigBackup{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, target_id, change_id, taken_at, sha256, size_bytes, taken_by, reason
			from infra_config_backups where target_id = $1 order by taken_at desc limit 100`, targetID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b ConfigBackup
			if err := rows.Scan(&b.ID, &b.TargetID, &b.ChangeID, &b.TakenAt, &b.SHA256, &b.SizeBytes, &b.TakenBy, &b.Reason); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// backupContent opens one stored backup.
func (s *Service) backupContent(ctx context.Context, tenantID, id uuid.UUID) ([]byte, error) {
	var sealed []byte
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select content_sealed from infra_config_backups where id = $1`, id).Scan(&sealed)
		if noRows(err) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.sealer.Open(ctx, sealed)
}

// DiffBackups is the line diff between two backups of one device, with
// secret-looking lines masked (the diff is shown in the console and kept
// with the change; the backups themselves stay sealed).
func (s *Service) DiffBackups(ctx context.Context, tenantID uuid.UUID, a Actor, before, after uuid.UUID) (ConfigDiff, error) {
	x, err := s.backupContent(ctx, tenantID, before)
	if err != nil {
		return ConfigDiff{}, err
	}
	y, err := s.backupContent(ctx, tenantID, after)
	if err != nil {
		return ConfigDiff{}, err
	}
	d := DiffConfigs(x, y)
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return s.audit(ctx, tx, tenantID, a, "infra.config_diff_viewed", "infra_config_backup", after.String(),
			map[string]any{"before": before.String(), "added": d.Added, "removed": d.Removed})
	})
	return d, err
}

func isUnique(err error) bool {
	var pe interface{ SQLState() string }
	return errors.As(err, &pe) && pe.SQLState() == "23505"
}
