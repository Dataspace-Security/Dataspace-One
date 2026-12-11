package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Dropbox Business: a team-scoped app, with a refresh token from the team
// admin's authorisation. Scopes: team_info.read, members.read,
// files.metadata.read, files.content.read, sharing.read; sharing.write for
// remediation. Each active member's files are listed recursively with
// list_folder, whose cursor is itself a change feed: later syncs ask for
// what changed since.
//
// Item references are the member id and the lower-case path: Dropbox
// reports a deletion by path only, and a deleted folder as one entry, so a
// path is what both a deletion and a later remediation can name.

type dropboxSecret struct {
	AppSecret    string `json:"app_secret"`
	RefreshToken string `json:"refresh_token"`
}

type dropbox struct {
	cfg     Config
	env     *Env
	api     *api
	hc      *http.Client
	base    string
	content string
}

func newDropbox(cfg Config, secret []byte, env *Env) (*dropbox, error) {
	var s dropboxSecret
	if err := json.Unmarshal(secret, &s); err != nil || s.AppSecret == "" || s.RefreshToken == "" {
		return nil, errors.New(`connectors: the Dropbox credential must be {"app_secret": ..., "refresh_token": ...}`)
	}
	base := env.host("dropbox_api", "https://api.dropboxapi.com")
	hc := env.client()
	conf := &oauth2.Config{
		ClientID: cfg.AppKey, ClientSecret: s.AppSecret,
		Endpoint: oauth2.Endpoint{TokenURL: base + "/oauth2/token", AuthStyle: oauth2.AuthStyleInParams},
	}
	ts := conf.TokenSource(withClient(context.Background(), hc), &oauth2.Token{RefreshToken: s.RefreshToken})
	return &dropbox{cfg: cfg, env: env, hc: hc, base: base,
		content: env.host("dropbox_content", "https://content.dropboxapi.com"),
		api:     &api{env: env, hc: hc, auth: bearer(oauth2.ReuseTokenSource(nil, ts))}}, nil
}

func (d *dropbox) Resumable() bool { return true }

func (d *dropbox) rpc(ctx context.Context, path, member string, in, out any) error {
	hdr := http.Header{}
	if member != "" {
		hdr.Set("Dropbox-API-Select-User", member)
	}
	if in == nil {
		in = struct{}{}
	}
	return d.api.doJSON(ctx, http.MethodPost, d.base+path, in, hdr, out)
}

func (d *dropbox) Test(ctx context.Context) error {
	var info struct {
		Name string `json:"name"`
	}
	return d.rpc(ctx, "/2/team/get_info", "", nil, &info)
}

type dropboxMember struct {
	ID    string
	Email string
}

func (d *dropbox) members(ctx context.Context) ([]dropboxMember, error) {
	var out []dropboxMember
	path, in := "/2/team/members/list_v2", any(map[string]any{"limit": 1000})
	for pages := 0; pages < maxPages; pages++ {
		var body struct {
			Members []struct {
				Profile struct {
					ID     string `json:"team_member_id"`
					Email  string `json:"email"`
					Status struct {
						Tag string `json:".tag"`
					} `json:"status"`
				} `json:"profile"`
			} `json:"members"`
			Cursor  string `json:"cursor"`
			HasMore bool   `json:"has_more"`
		}
		if err := d.rpc(ctx, path, "", in, &body); err != nil {
			return nil, err
		}
		for _, m := range body.Members {
			if m.Profile.Status.Tag == "active" {
				out = append(out, dropboxMember{ID: m.Profile.ID, Email: m.Profile.Email})
			}
		}
		if !body.HasMore {
			break
		}
		path, in = "/2/team/members/list/continue_v2", map[string]any{"cursor": body.Cursor}
	}
	if len(d.cfg.Users) > 0 {
		want := map[string]bool{}
		for _, u := range d.cfg.Users {
			want[strings.ToLower(u)] = true
		}
		var kept []dropboxMember
		for _, m := range out {
			if want[strings.ToLower(m.Email)] {
				kept = append(kept, m)
			}
		}
		out = kept
	}
	return out, nil
}

type dropboxEntry struct {
	Tag         string     `json:".tag"`
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	PathLower   string     `json:"path_lower"`
	PathDisplay string     `json:"path_display"`
	Size        int64      `json:"size"`
	Modified    *time.Time `json:"server_modified"`
	ContentHash string     `json:"content_hash"`
}

func (d *dropbox) Sync(ctx context.Context, cur Cursor, emit func(Item) error) (Cursor, Progress, error) {
	next := Cursor{}
	for k, v := range cur {
		next[k] = v
	}
	members, err := d.members(ctx)
	if err != nil {
		return next, Progress{}, err
	}
	prog := Progress{Full: true, Complete: true}
	for _, m := range members {
		key := "member:" + m.ID
		c := cur[key]
		path, in := "/2/files/list_folder", any(map[string]any{
			"path": "", "recursive": true, "limit": 2000, "include_non_downloadable_files": false,
		})
		if c != "" {
			prog.Full = false
			path, in = "/2/files/list_folder/continue", map[string]any{"cursor": c}
		}
		for pages := 0; pages < maxPages; pages++ {
			var body struct {
				Entries []dropboxEntry `json:"entries"`
				Cursor  string         `json:"cursor"`
				HasMore bool           `json:"has_more"`
			}
			err := d.rpc(ctx, path, m.ID, in, &body)
			if IsStatus(err, http.StatusConflict) && c != "" {
				// A reset cursor: list the member's files again.
				delete(next, key)
				path, in, c = "/2/files/list_folder", map[string]any{"path": "", "recursive": true, "limit": 2000}, ""
				prog.Full = false
				continue
			}
			if err != nil {
				return next, Progress{}, err
			}
			for _, e := range body.Entries {
				ref := m.ID + "|" + e.PathLower
				var it Item
				switch e.Tag {
				case "deleted":
					it = Item{Ref: ref, Deleted: true, Prefix: true}
				case "folder":
					continue
				default:
					it = Item{Ref: ref, Path: m.Email + e.PathDisplay, Size: e.Size, Modified: e.Modified,
						Owner: m.Email, Version: e.ContentHash}
				}
				if err := emit(it); err != nil {
					return next, Progress{}, err
				}
			}
			// The page is done: its cursor is a safe resume point.
			next[key] = body.Cursor
			if !body.HasMore {
				break
			}
			path, in = "/2/files/list_folder/continue", map[string]any{"cursor": body.Cursor}
		}
	}
	return next, prog, nil
}

func dropboxRef(ref string) (member, path string, err error) {
	member, path, ok := strings.Cut(ref, "|")
	if !ok || member == "" || !strings.HasPrefix(path, "/") {
		return "", "", errors.New("connectors: malformed item reference")
	}
	return member, path, nil
}

func (d *dropbox) Download(ctx context.Context, it Item, limit int64) ([]byte, bool, error) {
	member, path, err := dropboxRef(it.Ref)
	if err != nil {
		return nil, false, err
	}
	arg, _ := json.Marshal(map[string]string{"path": path})
	hdr := http.Header{
		"Dropbox-Api-Arg":         {asciiJSON(arg)},
		"Dropbox-Api-Select-User": {member},
		"Range":                   {"bytes=0-" + itoa(limit)},
		"Content-Type":            {"text/plain"},
	}
	resp, err := d.api.call(ctx, http.MethodPost, d.content+"/2/files/download", []byte{}, hdr)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	data, more, err := readCapped(resp.Body, limit)
	if err != nil {
		return nil, false, err
	}
	if it.Size > int64(len(data)) {
		more = true
	}
	return data, more, nil
}

func (d *dropbox) Shares(ctx context.Context, ref, owner string) ([]Share, error) {
	member, path, err := dropboxRef(ref)
	if err != nil {
		return nil, err
	}
	var links struct {
		Links []struct {
			URL   string `json:"url"`
			Perms struct {
				Visibility struct {
					Tag string `json:".tag"`
				} `json:"resolved_visibility"`
			} `json:"link_permissions"`
		} `json:"links"`
	}
	if err := d.rpc(ctx, "/2/sharing/list_shared_links", member, map[string]any{"path": path, "direct_only": true}, &links); err != nil {
		return nil, err
	}
	var out []Share
	for _, l := range links.Links {
		s := Share{ID: l.URL, Kind: "link"}
		// A password-protected link is still reachable by anyone who has
		// the link and its password, so its scope is unchanged; Who says
		// that a password guards it.
		switch l.Perms.Visibility.Tag {
		case "public":
			s.Scope, s.Who = ExposurePublic, "anyone with the link"
		case "password":
			s.Scope, s.Who = ExposurePublic, "anyone with the link and its password"
		case "team_only":
			s.Scope, s.Who = ExposureInternal, "team members with the link"
		case "team_and_password":
			s.Scope, s.Who = ExposureInternal, "team members with the link and its password"
		default:
			continue // shared_folder_only, no_one: no wider than the members
		}
		out = append(out, s)
	}
	var members struct {
		Users []struct {
			Access struct {
				Tag string `json:".tag"`
			} `json:"access_type"`
			User struct {
				Email    string `json:"email"`
				SameTeam bool   `json:"same_team"`
			} `json:"user"`
		} `json:"users"`
		Invitees []struct {
			Access struct {
				Tag string `json:".tag"`
			} `json:"access_type"`
			Invitee struct {
				Email string `json:"email"`
			} `json:"invitee"`
		} `json:"invitees"`
		Groups []struct {
			Group struct {
				Name string `json:"group_name"`
			} `json:"group"`
		} `json:"groups"`
	}
	err = d.rpc(ctx, "/2/sharing/list_file_members", member, map[string]any{"file": path, "include_inherited": true, "limit": 300}, &members)
	if err != nil && !IsStatus(err, http.StatusConflict) { // 409: not shared
		return nil, err
	}
	cls := newClassifier(d.cfg, owner)
	for _, u := range members.Users {
		if u.Access.Tag == "owner" {
			continue
		}
		scope := ExposureInternal
		if !u.User.SameTeam {
			scope = ExposureExternal
		}
		out = append(out, Share{ID: u.User.Email, Kind: "user", Scope: scope, Role: u.Access.Tag, Who: u.User.Email})
	}
	for _, i := range members.Invitees {
		out = append(out, Share{ID: i.Invitee.Email, Kind: "user", Scope: cls.scopeOfEmail(i.Invitee.Email),
			Role: i.Access.Tag, Who: i.Invitee.Email})
	}
	for _, g := range members.Groups {
		out = append(out, Share{Kind: "group", Scope: ExposureInternal, Who: g.Group.Name})
	}
	return out, nil
}

func (d *dropbox) RemoveShares(ctx context.Context, ref string, shares []Share) error {
	member, path, err := dropboxRef(ref)
	if err != nil {
		return err
	}
	for _, s := range shares {
		switch s.Kind {
		case "link":
			err = d.rpc(ctx, "/2/sharing/revoke_shared_link", member, map[string]any{"url": s.ID}, nil)
		case "user":
			err = d.rpc(ctx, "/2/sharing/remove_file_member_2", member, map[string]any{
				"file": path, "member": map[string]any{".tag": "email", "email": s.ID}}, nil)
		default:
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ApplyLabel: Dropbox has no sensitivity labels to apply.
func (d *dropbox) ApplyLabel(context.Context, string, string) error {
	return ErrUnsupported
}

// ErrUnsupported is a provider without the asked-for action.
var ErrUnsupported = errors.New("connectors: the provider does not support this action")

// asciiJSON escapes non-ASCII for an HTTP header (Dropbox-API-Arg).
func asciiJSON(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		if r < 0x80 {
			sb.WriteRune(r)
			continue
		}
		for _, u := range utf16Units(r) {
			sb.WriteString(`\u`)
			const hex = "0123456789abcdef"
			sb.WriteByte(hex[u>>12&0xf])
			sb.WriteByte(hex[u>>8&0xf])
			sb.WriteByte(hex[u>>4&0xf])
			sb.WriteByte(hex[u&0xf])
		}
	}
	return sb.String()
}

func utf16Units(r rune) []uint16 {
	if r < 0x10000 {
		return []uint16{uint16(r)}
	}
	r -= 0x10000
	return []uint16{uint16(0xd800 + (r >> 10)), uint16(0xdc00 + (r & 0x3ff))}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
