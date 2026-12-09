package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2/clientcredentials"
)

// Microsoft 365: OneDrive and SharePoint document libraries through
// Microsoft Graph, with an app registration's client credentials.
//
// Application permissions needed: Files.Read.All and Sites.Read.All to
// monitor, User.Read.All to enumerate OneDrives; Files.ReadWrite.All (and
// Sites.ReadWrite.All for SharePoint) only if the remediate switch will be
// turned on. Each drive is read with a delta query, so after the first full
// listing a sync fetches only what changed, including sharing changes
// (Prefer: deltashowsharingchanges).

const (
	maxDrives = 5000
	maxPages  = 100000
)

type graph struct {
	cfg   Config
	env   *Env
	api   *api
	base  string
	plain *http.Client
}

func newGraph(cfg Config, secret string, env *Env) *graph {
	hc := env.client()
	login := env.host("login", "https://login.microsoftonline.com")
	base := env.host("graph", "https://graph.microsoft.com")
	cc := &clientcredentials.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: secret,
		TokenURL:     login + "/" + url.PathEscape(cfg.DirectoryID) + "/oauth2/v2.0/token",
		Scopes:       []string{base + "/.default"},
	}
	ts := cc.TokenSource(withClient(context.Background(), hc))
	return &graph{cfg: cfg, env: env, base: base, plain: hc,
		api: &api{env: env, hc: hc, auth: bearer(ts)}}
}

func (g *graph) Resumable() bool { return true }

func (g *graph) Test(ctx context.Context) error {
	var out struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if !g.cfg.SkipSharePoint {
		var site struct {
			ID string `json:"id"`
		}
		return g.api.getJSON(ctx, g.base+"/v1.0/sites/root?$select=id", nil, &site)
	}
	return g.api.getJSON(ctx, g.base+"/v1.0/users?$top=1&$select=id", nil, &out)
}

type graphDrive struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Owner string `json:"-"`
	// Site or user the drive belongs to, for the path.
	Label string `json:"-"`
}

// pages walks a Graph collection, following @odata.nextLink on the same
// host only.
func (g *graph) pages(ctx context.Context, u string, page func(next func(out any) error) error) error {
	for n := 0; u != "" && n < maxPages; n++ {
		var link struct {
			Next string `json:"@odata.nextLink"`
		}
		var raw rawJSON
		if err := g.api.getJSON(ctx, u, nil, &raw); err != nil {
			return err
		}
		if err := raw.decode(&link); err != nil {
			return err
		}
		if err := page(raw.decode); err != nil {
			return err
		}
		u = link.Next
		if u != "" && !sameHost(u, g.base) {
			u = ""
		}
	}
	return nil
}

// drives is the scope: every OneDrive (or the named users'), and every
// SharePoint site's document libraries (or the named sites').
func (g *graph) drives(ctx context.Context) ([]graphDrive, error) {
	var out []graphDrive
	if !g.cfg.SkipOneDrive {
		users := g.cfg.Users
		if len(users) == 0 {
			err := g.pages(ctx, g.base+"/v1.0/users?$select=id,userPrincipalName,accountEnabled&$top=999", func(dec func(any) error) error {
				var body struct {
					Value []struct {
						UPN     string `json:"userPrincipalName"`
						Enabled *bool  `json:"accountEnabled"`
					} `json:"value"`
				}
				if err := dec(&body); err != nil {
					return err
				}
				for _, u := range body.Value {
					if u.UPN != "" && (u.Enabled == nil || *u.Enabled) {
						users = append(users, u.UPN)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		for _, upn := range users {
			var d graphDrive
			err := g.api.getJSON(ctx, g.base+"/v1.0/users/"+url.PathEscape(upn)+"/drive?$select=id,name", nil, &d)
			if IsStatus(err, http.StatusNotFound) {
				continue // no OneDrive provisioned
			}
			if err != nil {
				return nil, err
			}
			d.Owner, d.Label = upn, "OneDrive "+upn
			out = append(out, d)
			if len(out) >= maxDrives {
				return out, nil
			}
		}
	}
	if !g.cfg.SkipSharePoint {
		type site struct {
			ID   string `json:"id"`
			Name string `json:"displayName"`
			URL  string `json:"webUrl"`
		}
		var sites []site
		if len(g.cfg.Sites) > 0 {
			for _, id := range g.cfg.Sites {
				sites = append(sites, site{ID: id, Name: id})
			}
		} else {
			err := g.pages(ctx, g.base+"/v1.0/sites/getAllSites?$select=id,displayName,webUrl&$top=999", func(dec func(any) error) error {
				var body struct {
					Value []site `json:"value"`
				}
				if err := dec(&body); err != nil {
					return err
				}
				sites = append(sites, body.Value...)
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		for _, s := range sites {
			err := g.pages(ctx, g.base+"/v1.0/sites/"+url.PathEscape(s.ID)+"/drives?$select=id,name,owner", func(dec func(any) error) error {
				var body struct {
					Value []struct {
						ID    string     `json:"id"`
						Name  string     `json:"name"`
						Owner graphOwner `json:"owner"`
					} `json:"value"`
				}
				if err := dec(&body); err != nil {
					return err
				}
				for _, d := range body.Value {
					out = append(out, graphDrive{ID: d.ID, Name: d.Name, Owner: d.Owner.email(), Label: s.Name + "/" + d.Name})
				}
				return nil
			})
			if IsStatus(err, http.StatusNotFound) || IsStatus(err, http.StatusForbidden) {
				continue // a site the app cannot read is skipped, not fatal
			}
			if err != nil {
				return nil, err
			}
			if len(out) >= maxDrives {
				return out[:maxDrives], nil
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

type graphIdentity struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	LoginName   string `json:"loginName"`
}

type graphOwner struct {
	User  *graphIdentity `json:"user"`
	Group *graphIdentity `json:"group"`
}

func (o graphOwner) email() string {
	switch {
	case o.User != nil && o.User.Email != "":
		return o.User.Email
	case o.User != nil:
		return o.User.DisplayName
	case o.Group != nil && o.Group.Email != "":
		return o.Group.Email
	case o.Group != nil:
		return o.Group.DisplayName
	}
	return ""
}

type graphItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	CTag    string `json:"cTag"`
	WebURL  string `json:"webUrl"`
	Deleted *struct {
		State string `json:"state"`
	} `json:"deleted"`
	Folder *struct{} `json:"folder"`
	File   *struct {
		MimeType string `json:"mimeType"`
	} `json:"file"`
	Root   *struct{} `json:"root"`
	Parent struct {
		Path string `json:"path"`
	} `json:"parentReference"`
	Modified  *time.Time `json:"lastModifiedDateTime"`
	CreatedBy graphOwner `json:"createdBy"`
}

const graphDeltaPrefer = "deltashowsharingchanges, hierarchicalsharing, deltashowremovedasdeleted, deltatraversepermissiongaps"

// Sync runs each drive's delta query from its stored link: a delta link
// (changes since the last complete pass) or a next link (part-way through a
// pass the budget stopped). No link starts a full pass.
func (g *graph) Sync(ctx context.Context, cur Cursor, emit func(Item) error) (Cursor, Progress, error) {
	next := Cursor{}
	for k, v := range cur {
		next[k] = v
	}
	drives, err := g.drives(ctx)
	if err != nil {
		return next, Progress{}, err
	}
	prog := Progress{Full: true, Complete: true}
	hdr := http.Header{"Prefer": {graphDeltaPrefer}}
	for _, d := range drives {
		link := cur[d.ID]
		if link == "" || !sameHost(link, g.base) {
			link = g.base + "/v1.0/drives/" + url.PathEscape(d.ID) + "/root/delta"
		} else {
			prog.Full = false
		}
		for pages := 0; link != "" && pages < maxPages; pages++ {
			var body struct {
				Value     []graphItem `json:"value"`
				Next      string      `json:"@odata.nextLink"`
				DeltaLink string      `json:"@odata.deltaLink"`
			}
			err := g.api.getJSON(ctx, link, hdr, &body)
			if IsStatus(err, http.StatusGone) {
				// The delta token expired (resyncRequired): start the drive
				// over. This run is no longer a full pass for retirement.
				link = g.base + "/v1.0/drives/" + url.PathEscape(d.ID) + "/root/delta"
				prog.Full = false
				continue
			}
			if err != nil {
				return next, Progress{}, err
			}
			for _, it := range body.Value {
				if it.Root != nil {
					continue
				}
				if err := emit(g.item(d, it)); err != nil {
					// Re-reading this page next time is harmless: findings
					// are upserted on the item.
					next[d.ID] = link
					return next, Progress{}, err
				}
			}
			switch {
			case body.DeltaLink != "":
				next[d.ID] = body.DeltaLink
				link = ""
			case body.Next != "" && sameHost(body.Next, g.base):
				link = body.Next
				next[d.ID] = link
			default:
				link = ""
			}
		}
	}
	return next, prog, nil
}

func (g *graph) item(d graphDrive, it graphItem) Item {
	path := it.Parent.Path
	if _, after, ok := strings.Cut(path, ":"); ok {
		path = after
	} else {
		path = ""
	}
	owner := it.CreatedBy.email()
	if strings.HasPrefix(d.Label, "OneDrive ") {
		owner = d.Owner
	}
	if owner == "" {
		owner = d.Owner
	}
	return Item{
		Ref:      d.ID + "/" + it.ID,
		Path:     d.Label + path + "/" + it.Name,
		Size:     it.Size,
		Modified: it.Modified,
		Owner:    owner,
		Version:  it.CTag,
		WebURL:   it.WebURL,
		Folder:   it.Folder != nil || it.File == nil,
		Deleted:  it.Deleted != nil,
	}
}

func splitRef(ref string) (string, string, error) {
	a, b, ok := strings.Cut(ref, "/")
	if !ok || a == "" || b == "" {
		return "", "", errors.New("connectors: malformed item reference")
	}
	return a, b, nil
}

func (g *graph) itemURL(ref string) (string, error) {
	drive, item, err := splitRef(ref)
	if err != nil {
		return "", err
	}
	return g.base + "/v1.0/drives/" + url.PathEscape(drive) + "/items/" + url.PathEscape(item), nil
}

// Download asks for the item's short-lived download URL and reads it
// without the bearer token: the URL is pre-authenticated, and the token
// should not travel to whatever host it names.
func (g *graph) Download(ctx context.Context, it Item, limit int64) ([]byte, bool, error) {
	u, err := g.itemURL(it.Ref)
	if err != nil {
		return nil, false, err
	}
	var meta struct {
		URL string `json:"@microsoft.graph.downloadUrl"`
	}
	if err := g.api.getJSON(ctx, u+"?$select=id,@microsoft.graph.downloadUrl", nil, &meta); err != nil {
		return nil, false, err
	}
	if meta.URL == "" {
		return nil, false, errors.New("connectors: Graph gave no download address for the file")
	}
	return g.env.fetch(ctx, g.plain, meta.URL, limit)
}

// Shares reads the item's permissions: sharing links by scope, and grants
// to people by whether they are inside the organisation. The owner's own
// permission is not exposure and is left out.
func (g *graph) Shares(ctx context.Context, ref, owner string) ([]Share, error) {
	u, err := g.itemURL(ref)
	if err != nil {
		return nil, err
	}
	var body struct {
		Value []struct {
			ID    string   `json:"id"`
			Roles []string `json:"roles"`
			Link  *struct {
				Scope string `json:"scope"`
				Type  string `json:"type"`
			} `json:"link"`
			GrantedToV2 *struct {
				User     *graphIdentity `json:"user"`
				SiteUser *graphIdentity `json:"siteUser"`
				Group    *graphIdentity `json:"group"`
			} `json:"grantedToV2"`
			Identities []struct {
				User     *graphIdentity `json:"user"`
				SiteUser *graphIdentity `json:"siteUser"`
			} `json:"grantedToIdentitiesV2"`
		} `json:"value"`
	}
	if err := g.api.getJSON(ctx, u+"/permissions", nil, &body); err != nil {
		return nil, err
	}
	cls := newClassifier(g.cfg, owner)
	who := func(id *graphIdentity) (string, string) {
		if id == nil {
			return "", ExposureInternal
		}
		if strings.Contains(strings.ToLower(id.LoginName), "#ext#") {
			return firstNonEmpty(id.Email, id.DisplayName), ExposureExternal
		}
		if id.Email != "" {
			return id.Email, cls.scopeOfEmail(id.Email)
		}
		return id.DisplayName, ExposureInternal
	}
	var out []Share
	for _, p := range body.Value {
		if contains(p.Roles, "owner") {
			continue
		}
		role := strings.Join(p.Roles, ",")
		if p.Link != nil {
			s := Share{ID: p.ID, Kind: "link", Role: role}
			switch p.Link.Scope {
			case "anonymous":
				s.Scope, s.Who = ExposurePublic, "anyone with the link"
			case "organization":
				s.Scope, s.Who = ExposureInternal, "people in the organisation with the link"
			default:
				// A "specific people" link: as wide as the widest of them.
				s.Scope, s.Who = ExposureInternal, "specific people"
				for _, id := range p.Identities {
					w, sc := who(firstIdentity(id.User, id.SiteUser))
					if exposureRank(sc) > exposureRank(s.Scope) {
						s.Scope, s.Who = sc, w
					}
				}
			}
			out = append(out, s)
			continue
		}
		if p.GrantedToV2 != nil {
			kind := "user"
			id := firstIdentity(p.GrantedToV2.User, p.GrantedToV2.SiteUser)
			if id == nil && p.GrantedToV2.Group != nil {
				kind, id = "group", p.GrantedToV2.Group
			}
			w, sc := who(id)
			out = append(out, Share{ID: p.ID, Kind: kind, Scope: sc, Role: role, Who: w})
		}
	}
	return out, nil
}

func firstIdentity(ids ...*graphIdentity) *graphIdentity {
	for _, id := range ids {
		if id != nil {
			return id
		}
	}
	return nil
}

func (g *graph) RemoveShares(ctx context.Context, ref string, shares []Share) error {
	u, err := g.itemURL(ref)
	if err != nil {
		return err
	}
	for _, s := range shares {
		if err := g.api.doJSON(ctx, http.MethodDelete, u+"/permissions/"+url.PathEscape(s.ID), nil, nil, nil); err != nil {
			return fmt.Errorf("%w (an inherited permission is removed on the folder or site it comes from)", err)
		}
	}
	return nil
}

// ApplyLabel assigns a Purview sensitivity label. Graph answers 202 and
// applies it asynchronously; a metered API on Microsoft's side.
func (g *graph) ApplyLabel(ctx context.Context, ref, labelID string) error {
	u, err := g.itemURL(ref)
	if err != nil {
		return err
	}
	return g.api.doJSON(ctx, http.MethodPost, u+"/assignSensitivityLabel", map[string]any{
		"sensitivityLabelId": labelID,
		"assignmentMethod":   "standard",
		"justificationText":  "Applied by DSS One after content inspection found sensitive data.",
	}, nil, nil)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
