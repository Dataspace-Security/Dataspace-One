package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var siemNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

type siemRequest struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	URL     string `json:"url"`
	Secret  string `json:"secret,omitempty"`
	MinRisk *int   `json:"min_risk,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	// Config is the kind's non-secret settings; Sentinel's directory,
	// application, rule and stream names (siem.SentinelConfig).
	Config json.RawMessage `json:"config,omitempty"`
}

func (s *Server) handleListSIEMDestinations(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// The secret is not in the struct's JSON at all (store.SIEMDestination
	// tags it `-`), so there is no path by which a console read returns a
	// signing key -- not even to the admin who set it.
	dests, err := s.db.ListSIEMDestinations(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if dests == nil {
		dests = []store.SIEMDestination{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"destinations": dests,
		"lag_seconds":  int(siem.Lag / time.Second),
	})
}

// handlePutSIEMDestination creates or updates a forwarding destination.
//
// Admin-only, and audited. This is the one setting in the product that causes
// our servers to connect outward to an address a tenant typed, and it decides
// where a copy of their event stream goes -- both of which are exactly the kind
// of change an auditor asks to see a trail for.
func (s *Server) handlePutSIEMDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	// gaps-p8 (GC6): an integration change may need a second person.
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "siem.put", nil, nil, "save a SIEM destination") {
		return
	}

	var req siemRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}

	dest, err := s.validateSIEM(req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, integrationMessage(err))
		return
	}
	dest.TenantID = p.TenantID
	// A HEC destination is useless without its token. A re-save may leave it
	// out (the stored one is kept, as a webhook secret is), but one must exist.
	if (dest.Kind == siem.KindSplunkHEC || dest.Kind == siem.KindLogScaleHEC || dest.Kind == siem.KindSentinel ||
		dest.Kind == siem.KindElastic) && req.Secret == "" {
		stored, err := s.siemByName(r, p.TenantID, dest.Name)
		if err != nil || len(stored.SecretSealed) == 0 || stored.Kind != dest.Kind {
			msg := "a Splunk HEC destination needs its token (the HEC token from Splunk)"
			if dest.Kind == siem.KindLogScaleHEC {
				msg = "a LogScale HEC destination needs its ingest token"
			}
			if dest.Kind == siem.KindSentinel {
				msg = "a Sentinel destination needs its application's client secret (from Entra ID)"
			}
			if dest.Kind == siem.KindElastic {
				msg = "an Elastic destination needs an API key (the encoded key Kibana shows when it is created)"
			}
			writeError(w, r, http.StatusBadRequest, msg)
			return
		}
	}
	// Turning a feed on is the paid part; saving one switched off is not, so
	// a downgraded workspace can still pause or edit what it has.
	if dest.Enabled && !s.requireFeature(w, r, p, billing.FeatureSIEM) {
		return
	}

	if req.Secret != "" {
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
			return
		}
		sealed, err := s.sealer.Seal(r.Context(), []byte(req.Secret))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		dest.SecretSealed = sealed
	}

	saved, err := s.db.PutSIEMDestination(r.Context(), dest, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The URL is in the audit entry; the secret never is.
	s.auditOn(r, p, "siem.configure", "siem_destination", saved.Name, map[string]any{
		"kind": saved.Kind, "url": saved.URL,
		"min_risk": saved.MinRisk, "enabled": saved.Enabled,
		"signed": len(dest.SecretSealed) > 0,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

func (s *Server) handleDeleteSIEMDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "siem.delete",
		map[string]string{"name": name}, []byte{}, "remove SIEM destination "+name) {
		return
	}
	if err := s.db.DeleteSIEMDestination(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "siem.delete", "siem_destination", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}

// handleTestSIEMDestination sends one synthetic event.
//
// Configuring a feed and finding out it was wrong when an incident is missing
// from the SIEM three weeks later is the outcome this exists to prevent. The
// test event is clearly marked as one so nobody pages an analyst over it.
func (s *Server) handleTestSIEMDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureSIEM) {
		return
	}

	stored, err := s.siemByName(r, p.TenantID, r.PathValue("name"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	sendErr, badConfig, internal := s.sendSIEMTest(r, p, stored)
	if internal != nil {
		s.fail(w, r, internal)
		return
	}
	if badConfig != nil {
		writeError(w, r, http.StatusBadRequest, integrationMessage(badConfig))
		return
	}

	if sendErr != nil {
		// Reported to the admin rather than swallowed: the whole point of the
		// button is to see the failure now.
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": integrationMessage(sendErr)})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) siemByName(r *http.Request, tenantID uuid.UUID, name string) (store.SIEMDestination, error) {
	dests, err := s.db.ListSIEMDestinations(r.Context(), tenantID)
	if err != nil {
		return store.SIEMDestination{}, err
	}
	for _, d := range dests {
		if d.Name == name {
			return d, nil
		}
	}
	return store.SIEMDestination{}, pgx.ErrNoRows
}

// testEvent is a synthetic event with no real data in it. The detector counts
// are zero and the path is obviously fake, so an analyst who sees it in their
// console knows immediately what it is.
func testEvent() store.Event {
	now := time.Now().UTC()
	return store.Event{
		ID:         store.NewID(),
		EventID:    "test-" + store.NewID().String(),
		DeviceID:   uuid.Nil,
		OccurredAt: now,
		ReceivedAt: now,
		Channel:    "test",
		Operation:  "connectivity-test",
		ActorUser:  "dataspace-dlp",
		ObjectPath: "(connectivity test - no data)",
		Matches:    json.RawMessage(`{}`),
		Verdict:    "allow",
		RiskScore:  0,
	}
}

// validateSIEM checks a destination before it is stored.
//
// Validated here as well as in the dialer's control hook. The hook is the one
// that cannot be raced and is what actually protects the deployment; this is so
// an administrator typing an address we will never connect to finds out while
// they are looking at the form, rather than from a "last error" field ten
// minutes later.
func (s *Server) validateSIEM(req siemRequest) (store.SIEMDestination, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !siemNameRe.MatchString(name) {
		return store.SIEMDestination{}, fmt.Errorf("name must be 2-63 characters of a-z, 0-9, _ or -")
	}

	d := store.SIEMDestination{
		Name: name, Kind: req.Kind, URL: strings.TrimSpace(req.URL),
		MinRisk: 40, Enabled: true,
	}
	if req.MinRisk != nil {
		if *req.MinRisk < 0 || *req.MinRisk > 100 {
			return store.SIEMDestination{}, fmt.Errorf("min_risk must be between 0 and 100")
		}
		d.MinRisk = *req.MinRisk
	}
	if req.Enabled != nil {
		d.Enabled = *req.Enabled
	}

	switch req.Kind {
	case siem.KindSyslogTCP, siem.KindSyslogTLS, siem.KindQRadar, siem.KindWazuh:
		host, port, err := net.SplitHostPort(d.URL)
		if err != nil || host == "" || port == "" || strings.ContainsAny(d.URL, "/@?#") {
			return store.SIEMDestination{}, fmt.Errorf("syslog destination must be host:port")
		}
		if err := s.siemAddrOK(host); err != nil {
			return store.SIEMDestination{}, err
		}
		if req.Kind == siem.KindQRadar {
			cfg, err := siem.ParseQRadarConfig(req.Config)
			if err != nil {
				return store.SIEMDestination{}, errors.New(strings.TrimPrefix(err.Error(), "siem: "))
			}
			d.Config, _ = json.Marshal(cfg)
		}
	case siem.KindElastic:
		u, err := url.Parse(d.URL)
		if err != nil || u.Host == "" || u.User != nil {
			return store.SIEMDestination{}, fmt.Errorf("elastic url is the Elasticsearch endpoint, like https://my-deployment.es.example.com:9243")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
			return store.SIEMDestination{}, fmt.Errorf("elastic url must be https")
		}
		if err := s.siemAddrOK(u.Hostname()); err != nil {
			return store.SIEMDestination{}, err
		}
		cfg, err := siem.ParseElasticConfig(req.Config)
		if err != nil {
			return store.SIEMDestination{}, errors.New(strings.TrimPrefix(err.Error(), "siem: "))
		}
		d.Config, _ = json.Marshal(cfg)
	case siem.KindSentinel:
		// The URL is the data collection endpoint's logs ingestion
		// endpoint; the rest is in config, checked here so a typo in a GUID
		// is a form error rather than a 404 from Azure later.
		u, err := url.Parse(d.URL)
		if err != nil || u.Host == "" {
			return store.SIEMDestination{}, fmt.Errorf("sentinel url (the data collection endpoint) is not a URL")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
			return store.SIEMDestination{}, fmt.Errorf("sentinel url must be https")
		}
		if err := s.siemAddrOK(u.Hostname()); err != nil {
			return store.SIEMDestination{}, err
		}
		cfg, err := siem.ParseSentinelConfig(req.Config)
		if err != nil {
			return store.SIEMDestination{}, errors.New(strings.TrimPrefix(err.Error(), "siem: "))
		}
		d.Config, _ = json.Marshal(cfg)
	case siem.KindWebhook, siem.KindSplunkHEC, siem.KindLogScaleHEC:
		u, err := url.Parse(d.URL)
		if err != nil || u.Host == "" {
			return store.SIEMDestination{}, fmt.Errorf("%s url is not a URL", req.Kind)
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
			return store.SIEMDestination{}, fmt.Errorf("%s url must be https", req.Kind)
		}
		if err := s.siemAddrOK(u.Hostname()); err != nil {
			return store.SIEMDestination{}, err
		}
	default:
		return store.SIEMDestination{}, fmt.Errorf("kind must be one of syslog_tcp, syslog_tls, webhook, splunk_hec, logscale_hec, sentinel, elastic, qradar, wazuh")

	}
	return d, nil
}

// siemAddrOK rejects a literal IP the guard would refuse anyway. A hostname is
// not resolved here -- resolving at validation time would prove nothing about
// what the dialer later connects to, and the control hook covers that case.
//
// The one exception is "localhost" and any name under ".localhost": RFC 6761
// reserves them for loopback, so they are refused exactly as 127.0.0.1 is
// (they were accepted at save and then failed every send at dial time).
func (s *Server) siemAddrOK(host string) error {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		if err := s.siemReach.Blocked(netip.MustParseAddr("127.0.0.1")); err != nil {
			return fmt.Errorf("%s is a loopback name, which this deployment does not allow", host)
		}
		return nil
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return nil
	}
	return s.siemReach.Blocked(ip)
}

// sendSIEMTest sends one test event to a stored destination, audits it and
// records a failure on the destination, as the per-destination test always
// has. badConfig is set when no sink could be built from the destination
// (nothing was sent, and nothing is audited); internal when its credential
// could not be opened. Shared with test-all.
func (s *Server) sendSIEMTest(r *http.Request, p tenancy.Principal, stored store.SIEMDestination) (sendErr, badConfig, internal error) {
	dest := siem.Destination{
		Name: stored.Name, Kind: stored.Kind, URL: stored.URL,
		// MinRisk is deliberately not applied: a test that silently delivered
		// nothing because the threshold filtered it would read as a pass.
		Reach:  s.siemReach,
		Config: stored.Config,
	}
	if len(stored.SecretSealed) > 0 && s.sealer != nil {
		secret, err := s.sealer.Open(r.Context(), stored.SecretSealed)
		if err != nil {
			return nil, nil, err
		}
		dest.Secret = secret
	}

	sink, err := siem.NewSink(dest)
	if err != nil {
		return nil, err, nil
	}
	defer sink.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	sendErr = sink.Send(ctx, s.siemHost, []store.Event{testEvent()})

	s.auditOn(r, p, "siem.test", "siem_destination", stored.Name, map[string]any{
		"ok": sendErr == nil,
	})

	if sendErr != nil {
		_ = s.db.RecordSIEMFailure(r.Context(), p.TenantID, stored.ID, sendErr.Error())
	}
	return sendErr, nil, nil
}

// integrationMessage is an integration error as a person reads it: without
// the package's "siem: " or "ticketing: " prefix, starting with a capital
// (Govern/Admin live test). What a remote endpoint answered stays as it was
// after the first letter.
func integrationMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, prefix := range []string{"siem: ", "ticketing: "} {
		for strings.HasPrefix(msg, prefix) {
			msg = strings.TrimPrefix(msg, prefix)
		}
	}
	if msg == "" || leadsWithIdentifier(msg) {
		return msg
	}
	r, size := utf8.DecodeRuneInString(msg)
	return string(unicode.ToUpper(r)) + msg[size:]
}

// leadsWithIdentifier reports whether msg starts with a hostname, address
// or identifier that must keep its case: "localhost", "qa.localhost:9",
// "10.0.0.5", "rbacRole", "export_csv" (D9). Capitalising one ("Localhost",
// "Qa.localhost") misnames it.
func leadsWithIdentifier(msg string) bool {
	word, _, _ := strings.Cut(msg, " ")
	word = strings.TrimRight(word, ",;:.!?)\"'")
	if word == "" {
		return false
	}
	if strings.EqualFold(word, "localhost") || strings.ContainsAny(word, ".:/_@[]0123456789") {
		return true
	}
	// camelCase: an upper-case letter after the first.
	for _, r := range word[1:] {
		if unicode.IsUpper(r) {
			return true
		}
	}
	return false
}
