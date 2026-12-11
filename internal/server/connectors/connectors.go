// Package connectors reads cloud drives and databases for sensitive data:
// Microsoft 365 (OneDrive and SharePoint through Microsoft Graph), Google
// Drive, Dropbox Business, Box, and sampled Postgres tables (PRD 2.7
// Cloud/SaaS DLP and PRD 1.1 discovery connectors).
//
// This is after-the-fact control, not inline. A connector sees a file some
// time after it was written or shared -- minutes for a delta sync, hours for
// a schedule -- and a remediation such as removing a public link happens
// after anyone who had the link may already have used it. The console says
// so beside every connector (PRD risk 12).
//
// Shape of a sync (worker.go): take the connector's lease, ask the provider
// for what changed since its cursor (a full listing the first time), read
// each changed file up to a size cap, inspect it with the same detection
// engine the endpoint agent runs, and put what is sensitive into
// discovery_findings with its owner and sharing exposure. File content is
// held in memory for the inspection only and never stored: a finding keeps
// detector names and counts, never values, the same rule as the endpoint
// scan.
//
// Writes to a provider (remove a public link, restrict external sharing,
// apply a sensitivity label) and owner notification happen only with the
// connector's remediate switch on, which is off by default, and each one is
// audited (remediate.go).
package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Kinds.
const (
	KindM365      = "m365"
	KindGoogle    = "google"
	KindDropbox   = "dropbox"
	KindBox       = "box"
	KindPostgres  = "postgres"
	KindMySQL     = "mysql"
	KindSQLServer = "sqlserver"
)

// Kinds lists every kind the API accepts.
var Kinds = []string{KindM365, KindGoogle, KindDropbox, KindBox, KindPostgres, KindMySQL, KindSQLServer}

// Remediation actions.
const (
	ActionRemovePublicLink = "remove_public_link"
	ActionRestrictExternal = "restrict_external"
	ActionApplyLabel       = "apply_label"
	ActionNotifyOwner      = "notify_owner"
)

// ValidAction reports whether a is a remediation action.
func ValidAction(a string) bool {
	switch a {
	case ActionRemovePublicLink, ActionRestrictExternal, ActionApplyLabel, ActionNotifyOwner:
		return true
	}
	return false
}

// Exposure levels, widest last.
const (
	ExposureUnknown  = ""
	ExposurePrivate  = "private"
	ExposureInternal = "internal"
	ExposureExternal = "external"
	ExposurePublic   = "public"
)

func exposureRank(e string) int {
	switch e {
	case ExposurePrivate:
		return 1
	case ExposureInternal:
		return 2
	case ExposureExternal:
		return 3
	case ExposurePublic:
		return 4
	}
	return 0
}

// Bounds.
const (
	// DefaultMaxFileMB is how much of a file is read when the connector
	// does not say; MaxFileMBLimit the most it may say. The cap is on memory
	// as much as on time: a file is held whole while it is inspected.
	DefaultMaxFileMB = 16
	MaxFileMBLimit   = 64
	// MaxScopeEntries bounds the users, sites and tables a connector names.
	MaxScopeEntries = 500
	DefaultRowCap   = 200
	MaxRowCap       = 1000
)

// AutoAction is a remediation the schedule applies by itself to a finding
// that matches, when the connector's remediate switch is on.
type AutoAction struct {
	Action string `json:"action"`
	// MinLabel is the lowest label the action applies to (e.g. RESTRICTED).
	MinLabel string `json:"min_label"`
	// Exposure, when set, limits the action to findings shared that widely
	// or wider (e.g. "external" covers external and public).
	Exposure string `json:"exposure,omitempty"`
}

// Config is a connector's non-secret settings. Which fields apply depends on
// the kind; Validate says which are required.
type Config struct {
	// Microsoft 365: the directory (tenant) id and app registration client
	// id; the secret is the client secret. Users (UPNs) and Sites (Graph
	// site ids) narrow the scope; empty reads every OneDrive and every site.
	DirectoryID    string   `json:"directory_id,omitempty"`
	ClientID       string   `json:"client_id,omitempty"`
	Users          []string `json:"users,omitempty"`
	Sites          []string `json:"sites,omitempty"`
	SkipOneDrive   bool     `json:"skip_onedrive,omitempty"`
	SkipSharePoint bool     `json:"skip_sharepoint,omitempty"`

	// Google Workspace: the admin the service account impersonates to list
	// users (domain-wide delegation); the secret is the service account's
	// JSON key. Users (above) narrows the scope. SharedDrives also reads
	// shared drives, as the admin.
	AdminEmail   string `json:"admin_email,omitempty"`
	SharedDrives bool   `json:"shared_drives,omitempty"`

	// Dropbox Business: the team app's key; the secret is
	// {"app_secret": ..., "refresh_token": ...}.
	AppKey string `json:"app_key,omitempty"`

	// Box needs no settings: the secret is the JWT app's config JSON as Box
	// downloads it (client id and secret, key id, private key, passphrase,
	// enterprise id).

	// Databases: where, as whom (a read-only account; the secret is its
	// password), which tables (schema.table), and how many rows to sample.
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Database string   `json:"database,omitempty"`
	Username string   `json:"username,omitempty"`
	Tables   []string `json:"tables,omitempty"`
	RowCap   int      `json:"row_cap,omitempty"`
	// TLS is require (the default), verify-full, or disable.
	TLS string `json:"tls,omitempty"`

	// Common. InternalDomains are the organisation's own email domains:
	// sharing with anyone else is external. MaxFileMB caps how much of each
	// file is read. Labels maps a DSS label name to the provider's label id
	// (a Purview sensitivity label GUID, a Drive label id, a Box
	// classification key) for apply_label.
	InternalDomains []string          `json:"internal_domains,omitempty"`
	MaxFileMB       int               `json:"max_file_mb,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	AutoActions     []AutoAction      `json:"auto_actions,omitempty"`
}

var (
	reGUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	reSiteID = regexp.MustCompile(`^[A-Za-z0-9.,_-]{1,300}$`)
	reIdent  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)
	reHost   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	reKey    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	reLabel  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)
)

func isEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && len(s) <= 320
}

// Validate checks the settings for kind and normalises what it can (lower
// case domains, defaults). It is the only gate between a console form and
// the provider calls, so it is strict about shapes: ids and names that end
// up in URLs or SQL identifiers are checked against their exact grammar.
func (c *Config) Validate(kind string) error {
	if len(c.Users) > MaxScopeEntries || len(c.Sites) > MaxScopeEntries || len(c.Tables) > MaxScopeEntries {
		return fmt.Errorf("connectors: at most %d users, sites or tables", MaxScopeEntries)
	}
	for i, d := range c.InternalDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !reDomain.MatchString(d) {
			return fmt.Errorf("connectors: %q is not a domain", d)
		}
		c.InternalDomains[i] = d
	}
	if c.MaxFileMB == 0 {
		c.MaxFileMB = DefaultMaxFileMB
	}
	if c.MaxFileMB < 1 || c.MaxFileMB > MaxFileMBLimit {
		return fmt.Errorf("connectors: max_file_mb must be 1-%d", MaxFileMBLimit)
	}
	for k, v := range c.Labels {
		if _, ok := labelRank(k); !ok {
			return fmt.Errorf("connectors: %q is not a label", k)
		}
		if !reLabel.MatchString(v) {
			return fmt.Errorf("connectors: the provider label for %s is not a label id", k)
		}
	}
	for _, a := range c.AutoActions {
		if !ValidAction(a.Action) {
			return fmt.Errorf("connectors: %q is not an action", a.Action)
		}
		if _, ok := labelRank(a.MinLabel); !ok {
			return fmt.Errorf("connectors: auto action needs a min_label")
		}
		if a.Exposure != "" && exposureRank(a.Exposure) == 0 {
			return fmt.Errorf("connectors: %q is not an exposure", a.Exposure)
		}
	}
	isDB := kind == KindPostgres || kind == KindMySQL || kind == KindSQLServer
	if isDB && len(c.AutoActions) > 0 {
		return errors.New("connectors: a database connector has no remediation actions")
	}

	switch kind {
	case KindM365:
		if !reGUID.MatchString(c.DirectoryID) || !reGUID.MatchString(c.ClientID) {
			return errors.New("connectors: directory_id and client_id must be GUIDs")
		}
		if c.SkipOneDrive && c.SkipSharePoint {
			return errors.New("connectors: nothing to read with both OneDrive and SharePoint skipped")
		}
		for _, u := range c.Users {
			if !isEmail(u) {
				return fmt.Errorf("connectors: %q is not a user principal name", u)
			}
		}
		for _, s := range c.Sites {
			if !reSiteID.MatchString(s) {
				return fmt.Errorf("connectors: %q is not a Graph site id", s)
			}
		}
	case KindGoogle:
		if !isEmail(c.AdminEmail) {
			return errors.New("connectors: admin_email is required")
		}
		for _, u := range c.Users {
			if !isEmail(u) {
				return fmt.Errorf("connectors: %q is not an email address", u)
			}
		}
	case KindDropbox:
		if !reKey.MatchString(c.AppKey) {
			return errors.New("connectors: app_key is required")
		}
	case KindBox:
	case KindPostgres:
		if !reHost.MatchString(c.Host) {
			return errors.New("connectors: host is required")
		}
		if c.Port == 0 {
			c.Port = 5432
		}
		if c.Port < 1 || c.Port > 65535 {
			return errors.New("connectors: port must be 1-65535")
		}
		if !reIdent.MatchString(c.Database) && !reHost.MatchString(c.Database) {
			return errors.New("connectors: database is required")
		}
		if c.Username == "" || len(c.Username) > 63 || strings.ContainsAny(c.Username, " \t\r\n'\"\\") {
			return errors.New("connectors: username is required")
		}
		if len(c.Tables) == 0 {
			return errors.New("connectors: name at least one table (schema.table)")
		}
		for _, t := range c.Tables {
			if _, _, ok := splitTable(t); !ok {
				return fmt.Errorf("connectors: %q is not schema.table", t)
			}
		}
		if c.RowCap == 0 {
			c.RowCap = DefaultRowCap
		}
		if c.RowCap < 1 || c.RowCap > MaxRowCap {
			return fmt.Errorf("connectors: row_cap must be 1-%d", MaxRowCap)
		}
		switch c.TLS {
		case "":
			c.TLS = "require"
		case "require", "verify-full", "disable":
		default:
			return errors.New("connectors: tls must be require, verify-full or disable")
		}
	case KindMySQL, KindSQLServer:
		// The schema and the console know these kinds so that adding a
		// driver later is a code change here, not a migration. This build
		// carries only the Postgres driver (pgx), and adding a MySQL or SQL
		// Server driver is a dependency decision, not one to slip in.
		return fmt.Errorf("connectors: %s sampling needs a database driver this server build does not include; Postgres is supported", kind)
	default:
		return fmt.Errorf("connectors: unknown kind %q", kind)
	}
	return nil
}

func splitTable(t string) (schema, table string, ok bool) {
	schema, table, ok = strings.Cut(t, ".")
	if !ok {
		return "", "", false
	}
	return schema, table, reIdent.MatchString(schema) && reIdent.MatchString(table)
}

// labelRank is a built-in label's rank.
func labelRank(name string) (int, bool) {
	for _, l := range []detection.Label{detection.Public, detection.Internal, detection.Confidential,
		detection.Restricted, detection.HighlyRestricted} {
		if l.Name == name {
			return l.Rank, true
		}
	}
	return 0, false
}

// Share is one grant of access to an item, as the provider reports it.
type Share struct {
	// ID is the provider's id for the grant (a permission id, a
	// collaboration id, a shared link's URL), used to remove it. Never
	// stored or shown: a public link's URL is the credential.
	ID string `json:"-"`
	// Kind is link, user, group, domain or anyone.
	Kind string `json:"kind"`
	// Scope is public, external or internal.
	Scope string `json:"scope"`
	Role  string `json:"role,omitempty"`
	// Who is an email address, a domain, or a description ("anyone with the
	// link"); never a URL.
	Who string `json:"who,omitempty"`
}

// Widest is the widest scope among shares, private when there are none.
func Widest(shares []Share) string {
	out := ExposurePrivate
	for _, s := range shares {
		if exposureRank(s.Scope) > exposureRank(out) {
			out = s.Scope
		}
	}
	return out
}

// classifier decides whether an address or domain is the organisation's.
type classifier struct{ domains []string }

func newClassifier(cfg Config, owner string) classifier {
	c := classifier{domains: append([]string(nil), cfg.InternalDomains...)}
	// The owner's own domain is internal even when the connector does not
	// list it: sharing with a colleague is not external sharing.
	if _, d, ok := strings.Cut(strings.ToLower(owner), "@"); ok && d != "" {
		c.domains = append(c.domains, d)
	}
	return c
}

func (c classifier) internalDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return false
	}
	for _, x := range c.domains {
		if d == x || strings.HasSuffix(d, "."+x) {
			return true
		}
	}
	return false
}

// scopeOfEmail is internal for an address in an internal domain, external
// for any other address, and internal when there is no address to judge
// (a group or a directory object the provider names without one).
func (c classifier) scopeOfEmail(email string) string {
	_, d, ok := strings.Cut(email, "@")
	if !ok {
		return ExposureInternal
	}
	if c.internalDomain(d) {
		return ExposureInternal
	}
	return ExposureExternal
}

// Item is one file (or sampled column) a provider reports.
type Item struct {
	// Ref is the provider's stable id for the item, qualified so the
	// provider can act on it later (drive and item id, user and file id).
	Ref  string
	Path string
	Size int64
	// SizeUnknown is set for items whose size the provider does not report
	// (Google Docs), which are read even though Size is 0.
	SizeUnknown bool
	Modified    *time.Time
	Owner       string
	Version     string
	WebURL      string
	Folder      bool
	// Deleted is the provider saying the item is gone; Prefix that
	// everything under Ref is gone too (a deleted Dropbox folder).
	Deleted bool
	Prefix  bool

	// Content is filled by providers that read content while listing (the
	// database sampler); Download returns it.
	Content []byte
	// mime and downloadKey are provider-private.
	mime string
}

// Cursor is a provider's change cursors, by drive, user or stream.
type Cursor map[string]string

// Progress is how far a sync got.
type Progress struct {
	// Full: every part of the scope was listed from the start in this run,
	// so items not seen are gone. Complete: nothing is left to read.
	Full     bool
	Complete bool
}

// ErrBudget is what emit returns when a run has inspected its share; the
// provider stops at the last point it can resume from and returns the
// cursor for it.
var ErrBudget = errors.New("connectors: run budget reached")

// NotInspectable is what Download returns for an item the provider lists
// but cannot read as content (a Google Form, say). The worker counts it as
// skipped, with Reason, rather than as inspected and clean.
type NotInspectable struct {
	Reason string
}

func (e *NotInspectable) Error() string { return "connectors: not inspectable: " + e.Reason }

// Provider is one connector kind's reader.
type Provider interface {
	// Test checks the credential and scope with one cheap call.
	Test(ctx context.Context) error
	// Sync reports every item changed since cursor (everything, for an
	// empty cursor) to emit, and returns the cursor to resume from. On an
	// error the cursor returned is still the furthest safe point.
	Sync(ctx context.Context, cursor Cursor, emit func(Item) error) (Cursor, Progress, error)
	// Download reads up to max bytes of the item; truncated reports that
	// there was more.
	Download(ctx context.Context, it Item, max int64) (data []byte, truncated bool, err error)
	// Shares reads the item's current sharing; nil for kinds without any.
	Shares(ctx context.Context, ref, owner string) ([]Share, error)
	// Resumable reports whether Sync can stop part-way and resume from its
	// cursor. A provider that cannot is allowed to finish its listing.
	Resumable() bool
}

// Remediator is a provider that can change sharing and labels.
type Remediator interface {
	// RemoveShares removes the given grants from the item.
	RemoveShares(ctx context.Context, ref string, shares []Share) error
	// ApplyLabel sets the provider's label with id labelID on the item.
	ApplyLabel(ctx context.Context, ref, labelID string) error
}

// New builds the provider for kind. cfg must have passed Validate.
func New(kind string, cfg Config, secret []byte, env *Env) (Provider, error) {
	if env == nil {
		env = &Env{}
	}
	if len(secret) == 0 {
		return nil, errors.New("connectors: no credential")
	}
	switch kind {
	case KindM365:
		return newGraph(cfg, string(secret), env), nil
	case KindGoogle:
		return newGoogle(cfg, secret, env)
	case KindDropbox:
		return newDropbox(cfg, secret, env)
	case KindBox:
		return newBox(cfg, secret, env)
	case KindPostgres:
		return newPostgres(cfg, string(secret), env), nil
	}
	return nil, fmt.Errorf("connectors: %s is not supported by this build", kind)
}

// PublicError is the text a failure may show in the console: this
// package's own messages, which name a provider and a status, or a generic
// line. Provider error bodies are never passed through; they can echo
// request details.
func PublicError(err error) string {
	var rl *RateLimited
	if errors.As(err, &rl) {
		return fmt.Sprintf("the provider is rate limiting; retrying after %s", rl.After.Round(time.Second))
	}
	if msg := err.Error(); strings.HasPrefix(msg, "connectors: ") {
		return strings.TrimPrefix(msg, "connectors: ")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "the provider did not answer in time"
	}
	return "the request failed"
}
