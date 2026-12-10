package itops

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// ErrNotConfigured means the deployment has no key encryption key, so no ops
// document can be signed and no retrieved file sealed.
var ErrNotConfigured = errors.New("itops: this deployment has no key encryption key")

// KeySource is the tenant's bundle signing key, the key agents pin at
// enrolment. bundle.Service satisfies it.
type KeySource interface {
	EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error)
}

const cacheTTL = 5 * time.Minute

// ReleaseCodeLifetime is the longest an offline release code runs.
const ReleaseCodeLifetime = 24 * time.Hour

type cachedSigner struct {
	public  string
	key     *pki.SigningKey
	expires time.Time
}

type cachedKey struct {
	key     []byte
	expires time.Time
}

// Service is the IT-operations workflow shared by the console API and the
// agent listener.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	keys   KeySource
	notify *notify.Service
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	signers map[uuid.UUID]cachedSigner
	codes   map[uuid.UUID]cachedKey
}

// New builds the service. notifier and log may be nil.
func New(db *store.DB, sealer pki.Sealer, keys KeySource, notifier *notify.Service, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		db: db, sealer: sealer, keys: keys, notify: notifier, log: log, now: time.Now,
		signers: map[uuid.UUID]cachedSigner{}, codes: map[uuid.UUID]cachedKey{},
	}
}

// SetClock replaces the service's clock. Tests only.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// CapabilityCheck is the switch read the other Phase 8 features are wired
// with: the script library with
// api.Server.SetScriptCapability(itops.CapabilityCheck(db, protocol.CapabilityScriptExecution)),
// and remote connect likewise with protocol.CapabilityRemoteConnect. It needs
// only the database, so it works on a deployment without a key encryption key.
func CapabilityCheck(db *store.DB, name string) func(context.Context, uuid.UUID) (bool, error) {
	return func(ctx context.Context, tenantID uuid.UUID) (bool, error) {
		c, err := db.GetTenantCapability(ctx, tenantID, name)
		return c.Enabled, err
	}
}

// Ready reports whether the service can sign and seal. Nil-safe.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.keys != nil }

// RetrievalGrant signs the bounded grant one file-retrieval command carries:
// the one path the device may read for that retrieval. It is sealed under the
// tenant's active bundle signing key -- the key the device pinned at
// enrolment and verifies every signed document with -- so a forged or
// captured command names no path the agent will read. The grant is per
// retrieval: its retrieval id and device must match the command, which is
// what the agent's Open enforces on the other end.
func (s *Service) RetrievalGrant(ctx context.Context, tenantID, deviceID, retrievalID uuid.UUID) (protocol.SignedRetrievalGrant, error) {
	if !s.Ready() {
		return protocol.SignedRetrievalGrant{}, ErrNotConfigured
	}
	ret, err := s.db.GetRetrieval(ctx, tenantID, retrievalID)
	if err != nil {
		return protocol.SignedRetrievalGrant{}, fmt.Errorf("itops: retrieval grant: %w", err)
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return protocol.SignedRetrievalGrant{}, err
	}
	return protocol.SignRetrievalGrant(protocol.RetrievalGrant{
		Retrieval: retrievalID.String(),
		DeviceID:  deviceID.String(),
		Allowed:   []string{ret.Path},
		IssuedAt:  s.now().UTC(),
	}, signer.Sign)
}

// QuarantineGrant signs the grant one quarantine release or delete command
// carries, under the tenant's active bundle signing key: the agent acts on
// one vault entry, on this device, only with it.
func (s *Service) QuarantineGrant(ctx context.Context, tenantID, deviceID uuid.UUID, quarantineID, action string) (protocol.SignedQuarantineGrant, error) {
	if !s.Ready() {
		return protocol.SignedQuarantineGrant{}, ErrNotConfigured
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return protocol.SignedQuarantineGrant{}, err
	}
	return protocol.SignQuarantineGrant(protocol.QuarantineGrant{
		DeviceID: deviceID.String(), QuarantineID: quarantineID, Action: action, IssuedAt: s.now().UTC(),
	}, signer.Sign)
}

// RemediationGrant signs the grant one discovery-remediation command carries
// (PRD 39), under the same tenant key as a quarantine grant. The caller fills
// in the action; this stamps the device, the issue time and the expiry.
// protocol.SignRemediationGrant refuses a delete without an approval id, so no
// path through here can produce one.
func (s *Service) RemediationGrant(ctx context.Context, tenantID, deviceID uuid.UUID, g protocol.RemediationGrant) (protocol.SignedRemediationGrant, error) {
	if !s.Ready() {
		return protocol.SignedRemediationGrant{}, ErrNotConfigured
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return protocol.SignedRemediationGrant{}, err
	}
	now := s.now().UTC()
	g.DeviceID, g.IssuedAt, g.ExpiresAt = deviceID.String(), now, now.Add(protocol.RemediationGrantTTL)
	return protocol.SignRemediationGrant(g, signer.Sign)
}

// Document builds and signs one device's ops document.
func (s *Service) Document(ctx context.Context, tenantID, deviceID uuid.UUID) (protocol.SignedOpsSettings, error) {
	if !s.Ready() {
		return protocol.SignedOpsSettings{}, ErrNotConfigured
	}
	st, err := s.db.OpsStateFor(ctx, tenantID, deviceID)
	if err != nil {
		return protocol.SignedOpsSettings{}, err
	}
	on := func(name string) bool { return st.Capabilities[name].Enabled }
	doc := protocol.OpsSettings{
		TenantID: tenantID.String(), DeviceID: deviceID.String(),
		IssuedAt: st.Now.UTC(), OrgName: st.OrgName,
		Capabilities: protocol.OpsCapabilities{
			DeviceIsolation: on(protocol.CapabilityDeviceIsolation),
			FileRetrieval:   on(protocol.CapabilityFileRetrieval),
			RemoteConnect:   on(protocol.CapabilityRemoteConnect),
			ScriptExecution: on(protocol.CapabilityScriptExecution),
			FIM:             on(protocol.CapabilityFIM),
			AppControl:      on(protocol.CapabilityAppControl),
			NetworkScan:     on(protocol.CapabilityNetworkScan),
		},
	}
	// Active network discovery (0480): only while the switch is on AND this
	// device is a designated scanner. The agent scans on nothing else.
	if doc.Capabilities.NetworkScan {
		scanner, err := s.db.IsNetworkScanner(ctx, tenantID, deviceID)
		if err != nil {
			return protocol.SignedOpsSettings{}, err
		}
		if scanner {
			o := NetworkScanOptionsOf(st.Capabilities[protocol.CapabilityNetworkScan].Options)
			doc.NetworkScan = &protocol.NetworkScanSettings{IntervalHours: o.IntervalHours,
				RatePerSecond: o.RatePerSecond, Ports: append([]int(nil), protocol.NetworkScanPorts...)}
		}
	}
	if doc.Capabilities.AppControl {
		rules, err := s.db.ListAppRules(ctx, tenantID)
		if err != nil {
			return protocol.SignedOpsSettings{}, err
		}
		doc.AppControl = AppControlSettingsFor(AppControlOptionsOf(st.Capabilities[protocol.CapabilityAppControl].Options), rules)
		// While app control is on, the device reports its administrators
		// and its launches (learning, privileged, portable).
		doc.HostReport = &protocol.HostReportSettings{Admins: true, Launches: true,
			IntervalMinutes: protocol.HostReportDefaultMinutes}
	}
	// A server (tagged in Remote) also reports its listening ports and the
	// connections it opens, for dependency mapping (PRD 13). Nothing else
	// collects that, and only servers are asked.
	if tag, err := s.db.RemoteTagFor(ctx, tenantID, deviceID); err != nil {
		return protocol.SignedOpsSettings{}, err
	} else if tag == "server" {
		if doc.HostReport == nil {
			doc.HostReport = &protocol.HostReportSettings{IntervalMinutes: protocol.HostReportDefaultMinutes}
		}
		doc.HostReport.Network = true
	}
	// A patch relay (0428): the listening port is opened on this signed
	// document's say-so, and closed when the assignment is removed.
	if relay, err := s.db.PatchRelayFor(ctx, tenantID, deviceID); err != nil {
		return protocol.SignedOpsSettings{}, err
	} else if relay != nil {
		doc.Relay = &protocol.RelaySettings{Port: relay.Port, Gateway: relay.Gateway, CacheMB: relay.CacheMB}
	} else if share, err := s.db.PeerSharingFor(ctx, tenantID, deviceID); err != nil {
		return protocol.SignedOpsSettings{}, err
	} else if share != nil {
		// Device-to-device sharing at its site (0429): every device serves
		// what it has downloaded, on the site's port.
		doc.Relay = &protocol.RelaySettings{Port: share.Port, CacheMB: share.CacheMB, Peer: true}
	}
	if doc.Capabilities.FIM {
		doc.FIM = protocol.FIMSettings{Enabled: true,
			ExtraPaths: FIMOptionsOf(st.Capabilities[protocol.CapabilityFIM].Options).ExtraPaths}
		// The watched paths for this device's group (gaps-p7): with their
		// options in Watches, and in ExtraPaths too so an agent that only
		// knows ExtraPaths still watches them.
		watches, err := s.db.FIMWatchesForDevice(ctx, tenantID, deviceID)
		if err != nil {
			return protocol.SignedOpsSettings{}, err
		}
		doc.FIM.Watches = watches
		have := map[string]bool{}
		for _, p := range doc.FIM.ExtraPaths {
			have[p] = true
		}
		for _, w := range watches {
			if !have[w.Path] {
				have[w.Path] = true
				doc.FIM.ExtraPaths = append(doc.FIM.ExtraPaths, w.Path)
			}
		}
	}
	// Windows Update for Business deferral for this device's fleet ring
	// (0510), and the configuration baseline rules and approved
	// remediations (0511). Neither depends on a capability switch: WUfB is
	// a patch setting the tenant turned on, and a baseline only reads
	// settings until an administrator approves a change for this device.
	wufb, err := s.db.WUfBPolicyFor(ctx, tenantID, deviceID)
	if err != nil {
		return protocol.SignedOpsSettings{}, err
	}
	doc.WUfB = wufb
	bl, err := s.db.BaselineFor(ctx, tenantID, deviceID)
	if err != nil {
		return protocol.SignedOpsSettings{}, err
	}
	doc.Baseline = bl
	// An isolation is only sent while the capability is on: switching it off
	// lets every isolated device back on at its next poll.
	if iso := st.Isolation; iso != nil && doc.Capabilities.DeviceIsolation {
		order := &protocol.IsolationOrder{
			ID: iso.ID.String(), IssuedAt: iso.RequestedAt.UTC(), ExpiresAt: iso.ExpiresAt.UTC(),
			AllowDNS: iso.AllowDNS,
		}
		if err := json.Unmarshal(iso.Allow, &order.Allow); err != nil {
			return protocol.SignedOpsSettings{}, fmt.Errorf("itops: stored exceptions: %w", err)
		}
		doc.Isolation = order
	}
	if doc.Capabilities.DeviceIsolation {
		key, err := s.codeKey(ctx, tenantID)
		if err != nil {
			return protocol.SignedOpsSettings{}, err
		}
		doc.CodeKey = exceptioncode.DeviceKey(key, deviceID.String())
	}
	// The policy context (PRD 3.2): site, users' risk bands, compliance flags.
	// A failure to read it leaves it out rather than withholding the whole
	// document -- the isolation order and capability switches matter more,
	// and the endpoint reads a missing context as unknown.
	if c, err := s.db.DeviceContext(ctx, tenantID, deviceID, st.Now); err != nil {
		s.log.Warn("itops: device context left out of the ops document", "tenant", tenantID,
			"device", deviceID, "err", err)
	} else {
		doc.Context = &c
	}
	// The device's distribution region (0613): its region's object store
	// and relays. Left out on a read failure, like the context: the device
	// then fetches from its site or the server, as before regions existed.
	if dist, err := s.db.DistributionFor(ctx, tenantID, deviceID); err != nil {
		s.log.Warn("itops: distribution region left out of the ops document", "tenant", tenantID,
			"device", deviceID, "err", err)
	} else {
		doc.Distribution = dist
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return protocol.SignedOpsSettings{}, err
	}
	return protocol.SignOpsSettings(doc, signer.Sign)
}

// ReleaseCode is an offline release code just issued. Code is shown once and
// is in nothing this service logs or audits.
type ReleaseCode struct {
	Code        string    `json:"code"`
	ExpiresAt   time.Time `json:"expires_at"`
	IsolationID uuid.UUID `json:"isolation_id"`
}

// IssueReleaseCode mints an offline code that releases the device's current
// isolation and nothing else (protocol.IsolationReleasePolicy). It runs until
// the isolation ends or ReleaseCodeLifetime, whichever is sooner.
// store.ErrNotIsolated when there is nothing to release.
func (s *Service) IssueReleaseCode(ctx context.Context, tenantID, deviceID uuid.UUID) (ReleaseCode, error) {
	if !s.Ready() {
		return ReleaseCode{}, ErrNotConfigured
	}
	iso, seq, err := s.db.NextIsolationReleaseCode(ctx, tenantID, deviceID)
	if err != nil {
		return ReleaseCode{}, err
	}
	key, err := s.codeKey(ctx, tenantID)
	if err != nil {
		return ReleaseCode{}, err
	}
	now := s.now().UTC()
	d := min(ReleaseCodeLifetime, iso.ExpiresAt.Sub(now))
	if d < exceptioncode.Quantum {
		d = exceptioncode.Quantum
	}
	expires := exceptioncode.ExpiryFor(now, d)
	if !expires.After(now) {
		expires = expires.Add(exceptioncode.Quantum)
	}
	devKey := exceptioncode.DeviceKey(key, deviceID.String())
	code := exceptioncode.Mint(devKey, deviceID.String(), protocol.IsolationReleasePolicy(iso.ID.String()), seq, expires)
	return ReleaseCode{Code: code, ExpiresAt: expires, IsolationID: iso.ID}, nil
}

// Seal protects a retrieved file at rest.
func (s *Service) Seal(ctx context.Context, plain []byte) ([]byte, error) {
	if !s.Ready() {
		return nil, ErrNotConfigured
	}
	return s.sealer.Seal(ctx, plain)
}

// Open returns a retrieved file's bytes.
func (s *Service) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	if !s.Ready() {
		return nil, ErrNotConfigured
	}
	return s.sealer.Open(ctx, sealed)
}

// Notify sends a notice; nil-safe.
func (s *Service) Notify(ctx context.Context, tenantID uuid.UUID, kind notify.Kind, p notify.Payload) {
	if s == nil || s.notify == nil {
		return
	}
	s.notify.Emit(ctx, tenantID, kind, p)
}

// sweepInterval is how often expired retrieved files are deleted.
const sweepInterval = 15 * time.Minute

// Run deletes retrieved files past their expiry until ctx ends. Idempotent,
// so safe on every replica.
func (s *Service) Run(ctx context.Context) {
	if s == nil {
		return
	}
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		if n, err := s.db.PurgeExpiredRetrievals(ctx); err != nil {
			s.log.Warn("itops: purge expired retrievals", "err", err)
		} else if n > 0 {
			s.log.Info("itops: expired retrieved files deleted", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// codeKey is the tenant's offline-code key, the one exceptions.Service uses,
// created on first use. Both services read the same row, so a device's code
// key is the same whichever document carried it.
func (s *Service) codeKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	now := s.now()
	s.mu.Lock()
	if c, ok := s.codes[tenantID]; ok && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()

	sealed, err := s.db.ExceptionCodeKey(ctx, tenantID)
	if errors.Is(err, store.ErrNoExceptionCodeKey) {
		fresh := make([]byte, exceptioncode.KeySize)
		if _, err := rand.Read(fresh); err != nil {
			return nil, fmt.Errorf("itops: generate key: %w", err)
		}
		mine, err := s.sealer.Seal(ctx, fresh)
		if err != nil {
			return nil, fmt.Errorf("itops: seal key: %w", err)
		}
		sealed, err = s.db.EnsureExceptionCodeKey(ctx, tenantID, mine)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return nil, fmt.Errorf("itops: open code key: %w", err)
	}
	if len(key) != exceptioncode.KeySize {
		return nil, errors.New("itops: stored code key has the wrong length")
	}
	s.mu.Lock()
	s.codes[tenantID] = cachedKey{key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}

// signer loads the tenant's active signing key through the cache; the public
// key is part of the cache key, so a rotation is picked up at once.
func (s *Service) signer(ctx context.Context, tenantID uuid.UUID) (*pki.SigningKey, error) {
	rec, err := s.keys.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("itops: signing key: %w", err)
	}
	now := s.now()
	s.mu.Lock()
	if c, ok := s.signers[tenantID]; ok && c.public == string(rec.PublicKey) && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()
	key, err := pki.LoadSigningKey(ctx, rec.PublicKey, rec.PrivateKey, s.sealer)
	if err != nil {
		return nil, fmt.Errorf("itops: load signing key: %w", err)
	}
	s.mu.Lock()
	s.signers[tenantID] = cachedSigner{public: string(rec.PublicKey), key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}
