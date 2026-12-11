package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

// Google Workspace: Drive through a service account with domain-wide
// delegation. The service account impersonates each user to read the files
// that user owns, and the admin to list users and shared drives.
//
// Scopes to authorise for the client id in the Admin console:
// drive.readonly and admin.directory.user.readonly to monitor; drive as
// well if the remediate switch will be turned on (removing a permission and
// applying a Drive label are writes). Per user, the first sync lists the
// user's own files and takes a changes start token; later syncs read the
// changes feed from it.

const (
	googleScopeRead  = "https://www.googleapis.com/auth/drive.readonly"
	googleScopeWrite = "https://www.googleapis.com/auth/drive"
	googleScopeUsers = "https://www.googleapis.com/auth/admin.directory.user.readonly"
	googleFileFields = "id,name,mimeType,size,md5Checksum,modifiedTime,owners(emailAddress),webViewLink,trashed,driveId"
	maxGoogleUsers   = 100000
)

type googleKey struct {
	Type        string `json:"type"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	KeyID       string `json:"private_key_id"`
}

type google struct {
	cfg   Config
	env   *Env
	key   googleKey
	hc    *http.Client
	drive string
	admin string
	token string

	mu      sync.Mutex
	sources map[string]oauth2.TokenSource
}

func newGoogle(cfg Config, secret []byte, env *Env) (*google, error) {
	var key googleKey
	if err := json.Unmarshal(secret, &key); err != nil || key.Type != "service_account" ||
		key.ClientEmail == "" || key.PrivateKey == "" {
		return nil, errors.New("connectors: the Google credential must be a service account JSON key")
	}
	return &google{
		cfg: cfg, env: env, key: key, hc: env.client(),
		drive:   env.host("drive", "https://www.googleapis.com"),
		admin:   env.host("admin", "https://admin.googleapis.com"),
		token:   env.host("oauth2", "https://oauth2.googleapis.com") + "/token",
		sources: map[string]oauth2.TokenSource{},
	}, nil
}

func (g *google) Resumable() bool { return true }

// as is an api acting as subject with scope: domain-wide delegation, one
// token source per (subject, scope), cached for the provider's life.
func (g *google) as(subject, scope string) *api {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := subject + " " + scope
	ts, ok := g.sources[k]
	if !ok {
		conf := &jwt.Config{
			Email: g.key.ClientEmail, PrivateKey: []byte(g.key.PrivateKey), PrivateKeyID: g.key.KeyID,
			Scopes: []string{scope}, TokenURL: g.token, Subject: subject,
		}
		ts = oauth2.ReuseTokenSource(nil, conf.TokenSource(withClient(context.Background(), g.hc)))
		g.sources[k] = ts
	}
	return &api{env: g.env, hc: g.hc, auth: bearer(ts)}
}

func (g *google) Test(ctx context.Context) error {
	var out struct {
		Users []struct {
			Email string `json:"primaryEmail"`
		} `json:"users"`
	}
	if len(g.cfg.Users) > 0 {
		var about struct {
			User struct {
				Email string `json:"emailAddress"`
			} `json:"user"`
		}
		return g.as(g.cfg.Users[0], googleScopeRead).getJSON(ctx, g.drive+"/drive/v3/about?fields=user", nil, &about)
	}
	return g.as(g.cfg.AdminEmail, googleScopeUsers).getJSON(ctx,
		g.admin+"/admin/directory/v1/users?customer=my_customer&maxResults=1", nil, &out)
}

func (g *google) users(ctx context.Context) ([]string, error) {
	if len(g.cfg.Users) > 0 {
		return g.cfg.Users, nil
	}
	a := g.as(g.cfg.AdminEmail, googleScopeUsers)
	var out []string
	token := ""
	for first := true; first || token != ""; first = false {
		u := g.admin + "/admin/directory/v1/users?customer=my_customer&maxResults=500&projection=basic"
		if token != "" {
			u += "&pageToken=" + url.QueryEscape(token)
		}
		var body struct {
			Users []struct {
				Email     string `json:"primaryEmail"`
				Suspended bool   `json:"suspended"`
			} `json:"users"`
			Next string `json:"nextPageToken"`
		}
		if err := a.getJSON(ctx, u, nil, &body); err != nil {
			return nil, err
		}
		for _, x := range body.Users {
			if !x.Suspended && x.Email != "" {
				out = append(out, x.Email)
			}
		}
		if len(out) >= maxGoogleUsers {
			break
		}
		token = body.Next
	}
	return out, nil
}

type googleFile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	MimeType string `json:"mimeType"`
	Size     string `json:"size"`
	MD5      string `json:"md5Checksum"`
	ModRaw   string `json:"modifiedTime"`
	Owners   []struct {
		Email string `json:"emailAddress"`
	} `json:"owners"`
	WebView string `json:"webViewLink"`
	Trashed bool   `json:"trashed"`
	DriveID string `json:"driveId"`
}

// scope is one part of the sync: a user's own files, or a shared drive.
type googleScope struct {
	key     string // cursor key
	subject string // who to impersonate
	driveID string // shared drive, or ""
	label   string // for the path
}

// Cursor values: "c:<changes page token>", or "l:<start token>|<list page
// token>" part-way through a first listing.
func (g *google) Sync(ctx context.Context, cur Cursor, emit func(Item) error) (Cursor, Progress, error) {
	next := Cursor{}
	for k, v := range cur {
		next[k] = v
	}
	users, err := g.users(ctx)
	if err != nil {
		return next, Progress{}, err
	}
	var scopes []googleScope
	for _, u := range users {
		scopes = append(scopes, googleScope{key: "user:" + strings.ToLower(u), subject: u, label: "My Drive " + u})
	}
	if g.cfg.SharedDrives {
		drives, err := g.sharedDrives(ctx)
		if err != nil {
			return next, Progress{}, err
		}
		for _, d := range drives {
			scopes = append(scopes, googleScope{key: "drive:" + d.ID, subject: g.cfg.AdminEmail, driveID: d.ID, label: "Shared drive " + d.Name})
		}
	}
	prog := Progress{Full: true, Complete: true}
	for _, s := range scopes {
		if v := cur[s.key]; v != "" {
			prog.Full = false
		}
		if err := g.syncScope(ctx, s, next, emit); err != nil {
			return next, Progress{}, err
		}
	}
	return next, prog, nil
}

func (g *google) sharedDrives(ctx context.Context) ([]struct{ ID, Name string }, error) {
	a := g.as(g.cfg.AdminEmail, googleScopeRead)
	var out []struct{ ID, Name string }
	token := ""
	for first := true; first || token != ""; first = false {
		u := g.drive + "/drive/v3/drives?useDomainAdminAccess=true&pageSize=100"
		if token != "" {
			u += "&pageToken=" + url.QueryEscape(token)
		}
		var body struct {
			Drives []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"drives"`
			Next string `json:"nextPageToken"`
		}
		if err := a.getJSON(ctx, u, nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Drives {
			out = append(out, struct{ ID, Name string }{d.ID, d.Name})
		}
		token = body.Next
	}
	return out, nil
}

func (g *google) syncScope(ctx context.Context, s googleScope, next Cursor, emit func(Item) error) error {
	a := g.as(s.subject, googleScopeRead)
	driveQ := ""
	if s.driveID != "" {
		driveQ = "&driveId=" + url.QueryEscape(s.driveID) + "&includeItemsFromAllDrives=true&supportsAllDrives=true"
	}
	v := next[s.key]
	var start, listToken string
	switch {
	case strings.HasPrefix(v, "c:"):
		return g.changes(ctx, a, s, strings.TrimPrefix(v, "c:"), driveQ, next, emit)
	case strings.HasPrefix(v, "l:"):
		start, listToken, _ = strings.Cut(strings.TrimPrefix(v, "l:"), "|")
	default:
		// The start token is taken before the listing, so a change made
		// while it runs is seen again by the changes feed rather than lost.
		var st struct {
			Token string `json:"startPageToken"`
		}
		u := g.drive + "/drive/v3/changes/startPageToken?" + strings.TrimPrefix(driveQ, "&")
		if err := a.getJSON(ctx, u, nil, &st); err != nil {
			return err
		}
		start = st.Token
	}
	q := "trashed=false and mimeType!='application/vnd.google-apps.folder'"
	corpora := "&corpora=drive"
	if s.driveID == "" {
		q += " and '" + strings.ReplaceAll(s.subject, "'", "\\'") + "' in owners"
		corpora = "&corpora=user"
	}
	for first := true; first || listToken != ""; first = false {
		u := g.drive + "/drive/v3/files?pageSize=1000&q=" + url.QueryEscape(q) + corpora + driveQ +
			"&fields=" + url.QueryEscape("nextPageToken,files("+googleFileFields+")")
		if listToken != "" {
			u += "&pageToken=" + url.QueryEscape(listToken)
		}
		var body struct {
			Files []googleFile `json:"files"`
			Next  string       `json:"nextPageToken"`
		}
		if err := a.getJSON(ctx, u, nil, &body); err != nil {
			return err
		}
		for _, f := range body.Files {
			if err := emit(g.item(s, f)); err != nil {
				// Resume this page next time.
				next[s.key] = "l:" + start + "|" + listToken
				return err
			}
		}
		listToken = body.Next
		if listToken != "" {
			next[s.key] = "l:" + start + "|" + listToken
		}
	}
	next[s.key] = "c:" + start
	return nil
}

func (g *google) changes(ctx context.Context, a *api, s googleScope, token, driveQ string, next Cursor, emit func(Item) error) error {
	restrict := "&restrictToMyDrive=true"
	if s.driveID != "" {
		restrict = ""
	}
	for pages := 0; token != "" && pages < maxPages; pages++ {
		u := g.drive + "/drive/v3/changes?pageSize=1000&includeRemoved=true" + restrict + driveQ +
			"&pageToken=" + url.QueryEscape(token) +
			"&fields=" + url.QueryEscape("nextPageToken,newStartPageToken,changes(fileId,removed,file("+googleFileFields+"))")
		var body struct {
			Changes []struct {
				FileID  string      `json:"fileId"`
				Removed bool        `json:"removed"`
				File    *googleFile `json:"file"`
			} `json:"changes"`
			Next     string `json:"nextPageToken"`
			NewStart string `json:"newStartPageToken"`
		}
		if err := a.getJSON(ctx, u, nil, &body); err != nil {
			return err
		}
		for _, c := range body.Changes {
			var it Item
			switch {
			case c.Removed || c.File == nil || c.File.Trashed:
				it = Item{Ref: s.subject + "|" + c.FileID, Deleted: true}
			default:
				// In a user's feed, a file someone else owns and shared with
				// them is the owner's to report; reading it here would count
				// it twice under two refs.
				if s.driveID == "" && !ownedBy(c.File, s.subject) {
					continue
				}
				it = g.item(s, *c.File)
			}
			if err := emit(it); err != nil {
				next[s.key] = "c:" + token
				return err
			}
		}
		switch {
		case body.NewStart != "":
			next[s.key] = "c:" + body.NewStart
			return nil
		case body.Next != "":
			token = body.Next
			next[s.key] = "c:" + token
		default:
			return nil
		}
	}
	return nil
}

func ownedBy(f *googleFile, email string) bool {
	for _, o := range f.Owners {
		if strings.EqualFold(o.Email, email) {
			return true
		}
	}
	return false
}

func (g *google) item(s googleScope, f googleFile) Item {
	owner := ""
	if len(f.Owners) > 0 {
		owner = f.Owners[0].Email
	}
	if s.driveID != "" && owner == "" {
		owner = s.label
	}
	var mod *time.Time
	if t, err := time.Parse(time.RFC3339, f.ModRaw); err == nil {
		mod = &t
	}
	size, _ := strconv.ParseInt(f.Size, 10, 64)
	version := f.MD5
	if version == "" {
		version = "m:" + f.ModRaw
	}
	return Item{
		Ref:         s.subject + "|" + f.ID,
		Path:        s.label + "/" + f.Name,
		Size:        size,
		SizeUnknown: f.Size == "",
		Modified:    mod,
		Owner:       owner,
		Version:     version,
		WebURL:      f.WebView,
		Folder:      f.MimeType == "application/vnd.google-apps.folder",
		mime:        f.MimeType,
	}
}

func googleRef(ref string) (subject, id string, err error) {
	subject, id, ok := strings.Cut(ref, "|")
	if !ok || subject == "" || id == "" {
		return "", "", errors.New("connectors: malformed item reference")
	}
	return subject, id, nil
}

// googleExport is the text form a native Google file is exported as for
// inspection. Types not listed (forms, drawings, sites) are not read.
var googleExport = map[string]string{
	"application/vnd.google-apps.document":     "text/plain",
	"application/vnd.google-apps.spreadsheet":  "text/csv",
	"application/vnd.google-apps.presentation": "text/plain",
}

// googleSkipReason names a native Google type that cannot be exported as
// text, for the scan's skipped counts: "Google form not exportable as text".
func googleSkipReason(mime string) string {
	kind := strings.TrimPrefix(mime, "application/vnd.google-apps.")
	if kind == "" || kind == mime {
		kind = "file of type " + mime
	}
	return "Google " + kind + " not exportable as text"
}

func (g *google) Download(ctx context.Context, it Item, limit int64) ([]byte, bool, error) {
	subject, id, err := googleRef(it.Ref)
	if err != nil {
		return nil, false, err
	}
	a := g.as(subject, googleScopeRead)
	u := g.drive + "/drive/v3/files/" + url.PathEscape(id)
	hdr := http.Header{}
	if strings.HasPrefix(it.mime, "application/vnd.google-apps.") {
		export, ok := googleExport[it.mime]
		if !ok {
			return nil, false, &NotInspectable{Reason: googleSkipReason(it.mime)}
		}
		u += "/export?mimeType=" + url.QueryEscape(export)
	} else {
		u += "?alt=media&supportsAllDrives=true"
		hdr.Set("Range", "bytes=0-"+strconv.FormatInt(limit, 10))
	}
	resp, err := a.call(ctx, http.MethodGet, u, nil, hdr)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, false, &StatusError{Host: resp.Request.URL.Host, Status: resp.StatusCode}
	}
	data, more, err := readCapped(resp.Body, limit)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode == http.StatusPartialContent && it.Size > int64(len(data)) {
		more = true
	}
	return data, more, nil
}

func (g *google) Shares(ctx context.Context, ref, owner string) ([]Share, error) {
	subject, id, err := googleRef(ref)
	if err != nil {
		return nil, err
	}
	var body struct {
		Permissions []struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Role     string `json:"role"`
			Email    string `json:"emailAddress"`
			Domain   string `json:"domain"`
			Discover bool   `json:"allowFileDiscovery"`
			Deleted  bool   `json:"deleted"`
		} `json:"permissions"`
	}
	u := g.drive + "/drive/v3/files/" + url.PathEscape(id) + "/permissions?supportsAllDrives=true&fields=" +
		url.QueryEscape("permissions(id,type,role,emailAddress,domain,allowFileDiscovery,deleted)")
	if err := g.as(subject, googleScopeRead).getJSON(ctx, u, nil, &body); err != nil {
		return nil, err
	}
	cls := newClassifier(g.cfg, firstNonEmpty(owner, subject))
	var out []Share
	for _, p := range body.Permissions {
		if p.Deleted || p.Role == "owner" || p.Role == "organizer" {
			continue
		}
		s := Share{ID: p.ID, Kind: p.Type, Role: p.Role}
		switch p.Type {
		case "anyone":
			s.Scope, s.Who = ExposurePublic, "anyone with the link"
			if p.Discover {
				s.Who = "anyone on the internet (searchable)"
			}
		case "domain":
			s.Who = p.Domain
			s.Scope = ExposureExternal
			if cls.internalDomain(p.Domain) {
				s.Scope = ExposureInternal
			}
		default:
			s.Who, s.Scope = p.Email, cls.scopeOfEmail(p.Email)
		}
		out = append(out, s)
	}
	return out, nil
}

func (g *google) RemoveShares(ctx context.Context, ref string, shares []Share) error {
	subject, id, err := googleRef(ref)
	if err != nil {
		return err
	}
	a := g.as(subject, googleScopeWrite)
	for _, s := range shares {
		u := g.drive + "/drive/v3/files/" + url.PathEscape(id) + "/permissions/" + url.PathEscape(s.ID) + "?supportsAllDrives=true"
		if err := a.doJSON(ctx, http.MethodDelete, u, nil, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// ApplyLabel applies a Drive label (by id) with no field values.
func (g *google) ApplyLabel(ctx context.Context, ref, labelID string) error {
	subject, id, err := googleRef(ref)
	if err != nil {
		return err
	}
	return g.as(subject, googleScopeWrite).doJSON(ctx, http.MethodPost,
		g.drive+"/drive/v3/files/"+url.PathEscape(id)+"/modifyLabels",
		map[string]any{"labelModifications": []map[string]any{{"labelId": labelID}}}, nil, nil)
}
