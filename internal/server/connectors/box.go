package connectors

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Box: a JWT (server authentication) app authorised in the enterprise, with
// "Read all files and folders", "Manage users" and "Manage enterprise
// properties" (for the admin events stream); "Write all files and folders"
// only for remediation. The secret is the app's config JSON as the Box
// developer console downloads it, passphrase-protected key included.
//
// The first sync walks each managed user's folders (as that user) and
// takes the enterprise event stream's position; later syncs read the
// admin_logs_streaming events from there and re-read only the files the
// events name.

type boxConfig struct {
	Settings struct {
		ClientID     string `json:"clientID"`
		ClientSecret string `json:"clientSecret"`
		AppAuth      struct {
			KeyID      string `json:"publicKeyID"`
			PrivateKey string `json:"privateKey"`
			Passphrase string `json:"passphrase"`
		} `json:"appAuth"`
	} `json:"boxAppSettings"`
	EnterpriseID string `json:"enterpriseID"`
}

type box struct {
	cfg   Config
	env   *Env
	api   *api
	hc    *http.Client
	base  string
	conf  boxConfig
	key   *rsa.PrivateKey
	users map[string]string // id -> login, filled by Sync
}

func newBox(cfg Config, secret []byte, env *Env) (*box, error) {
	var bc boxConfig
	if err := json.Unmarshal(secret, &bc); err != nil || bc.Settings.ClientID == "" ||
		bc.Settings.ClientSecret == "" || bc.EnterpriseID == "" || bc.Settings.AppAuth.PrivateKey == "" {
		return nil, errors.New("connectors: the Box credential must be the JWT app's config JSON")
	}
	key, err := parseRSAKey([]byte(bc.Settings.AppAuth.PrivateKey), []byte(bc.Settings.AppAuth.Passphrase))
	if err != nil {
		return nil, err
	}
	b := &box{cfg: cfg, env: env, hc: env.client(), base: env.host("box_api", "https://api.box.com"),
		conf: bc, key: key, users: map[string]string{}}
	b.api = &api{env: env, hc: b.hc, auth: bearer(oauth2.ReuseTokenSource(nil, boxTokens{b}))}
	return b, nil
}

// boxTokens exchanges a signed assertion for an enterprise token.
type boxTokens struct{ b *box }

func (t boxTokens) Token() (*oauth2.Token, error) {
	b := t.b
	assertion, err := b.assertion(time.Now())
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":     {assertion},
		"client_id":     {b.conf.Settings.ClientID},
		"client_secret": {b.conf.Settings.ClientSecret},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connectors: the Box token request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &RateLimited{After: max(retryAfter(resp.Header, time.Now()), 30*time.Second)}
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("connectors: the token endpoint refused the credential (%d)", resp.StatusCode)
	}
	var tok struct {
		Access  string `json:"access_token"`
		Expires int    `json:"expires_in"`
	}
	raw, _, err := readCapped(resp.Body, 64<<10)
	if err != nil || json.Unmarshal(raw, &tok) != nil || tok.Access == "" {
		return nil, errors.New("connectors: Box answered the token request with no token")
	}
	return &oauth2.Token{AccessToken: tok.Access, TokenType: "Bearer",
		Expiry: time.Now().Add(time.Duration(tok.Expires)*time.Second - time.Minute)}, nil
}

// assertion is the RS256 JWT Box's token endpoint takes.
func (b *box) assertion(now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": b.conf.Settings.AppAuth.KeyID})
	claims, _ := json.Marshal(map[string]any{
		"iss": b.conf.Settings.ClientID, "sub": b.conf.EnterpriseID, "box_sub_type": "enterprise",
		"aud": b.base + "/oauth2/token", "jti": hex.EncodeToString(jti), "exp": now.Add(45 * time.Second).Unix(),
	})
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(head) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, b.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

func (b *box) Resumable() bool { return false }

func (b *box) Test(ctx context.Context) error {
	var out struct {
		Total int `json:"total_count"`
	}
	return b.api.getJSON(ctx, b.base+"/2.0/users?limit=1", nil, &out)
}

func asUser(id string) http.Header {
	return http.Header{"As-User": {id}}
}

func (b *box) listUsers(ctx context.Context) ([]struct{ ID, Login string }, error) {
	var out []struct{ ID, Login string }
	for offset := 0; ; {
		var body struct {
			Total   int `json:"total_count"`
			Entries []struct {
				ID     string `json:"id"`
				Login  string `json:"login"`
				Status string `json:"status"`
			} `json:"entries"`
		}
		u := b.base + "/2.0/users?user_type=managed&fields=id,login,status&limit=1000&offset=" + strconv.Itoa(offset)
		if err := b.api.getJSON(ctx, u, nil, &body); err != nil {
			return nil, err
		}
		for _, e := range body.Entries {
			b.users[e.ID] = e.Login
			if e.Status == "active" || e.Status == "" {
				out = append(out, struct{ ID, Login string }{e.ID, e.Login})
			}
		}
		offset += len(body.Entries)
		if len(body.Entries) == 0 || offset >= body.Total {
			break
		}
	}
	if len(b.cfg.Users) > 0 {
		want := map[string]bool{}
		for _, u := range b.cfg.Users {
			want[strings.ToLower(u)] = true
		}
		var kept []struct{ ID, Login string }
		for _, u := range out {
			if want[strings.ToLower(u.Login)] {
				kept = append(kept, u)
			}
		}
		out = kept
	}
	return out, nil
}

const boxFields = "id,type,name,size,modified_at,sha1,owned_by,shared_link,path_collection"

type boxEntry struct {
	Type     string     `json:"type"`
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Size     int64      `json:"size"`
	Modified *time.Time `json:"modified_at"`
	SHA1     string     `json:"sha1"`
	OwnedBy  struct {
		ID    string `json:"id"`
		Login string `json:"login"`
	} `json:"owned_by"`
	Path struct {
		Entries []struct {
			Name string `json:"name"`
		} `json:"entries"`
	} `json:"path_collection"`
}

func (b *box) item(e boxEntry, userID string) Item {
	var parts []string
	for _, p := range e.Path.Entries {
		parts = append(parts, p.Name)
	}
	parts = append(parts, e.Name)
	owner := firstNonEmpty(e.OwnedBy.Login, b.users[userID])
	return Item{Ref: userID + "|" + e.ID, Path: owner + "/" + strings.Join(parts, "/"), Size: e.Size,
		Modified: e.Modified, Owner: owner, Version: e.SHA1,
		WebURL: "https://app.box.com/file/" + url.PathEscape(e.ID)}
}

// boxEvents are the admin events that change a file's content or sharing.
var boxEvents = "UPLOAD,EDIT,COPY,MOVE,UNDELETE,SHARE,UNSHARE,ITEM_SHARED_CREATE,ITEM_SHARED_UPDATE,ITEM_SHARED_UNSHARE," +
	"COLLABORATION_INVITE,COLLABORATION_ACCEPT,COLLABORATION_REMOVE,COLLABORATION_ROLE_CHANGE,DELETE,ITEM_TRASH"

func (b *box) Sync(ctx context.Context, cur Cursor, emit func(Item) error) (Cursor, Progress, error) {
	next := Cursor{}
	for k, v := range cur {
		next[k] = v
	}
	users, err := b.listUsers(ctx)
	if err != nil {
		return next, Progress{}, err
	}
	if pos := cur["events"]; pos != "" {
		inScope := map[string]bool{}
		for _, u := range users {
			inScope[u.ID] = true
		}
		return b.events(ctx, pos, inScope, next, emit)
	}
	// Take the stream position first: an event while the walk runs is read
	// again next time rather than missed.
	var now struct {
		Next json.Number `json:"next_stream_position"`
	}
	if err := b.api.getJSON(ctx, b.base+"/2.0/events?stream_type=admin_logs_streaming&stream_position=now", nil, &now); err != nil {
		return next, Progress{}, err
	}
	for _, u := range users {
		if err := b.walk(ctx, u.ID, emit); err != nil {
			return next, Progress{}, err
		}
	}
	next["events"] = now.Next.String()
	return next, Progress{Full: true, Complete: true}, nil
}

// walk lists a user's folders breadth first, as the user, reporting the
// files the user owns. Folders owned by someone else (collaborations) are
// not entered: their owner's walk covers them.
func (b *box) walk(ctx context.Context, userID string, emit func(Item) error) error {
	queue := []string{"0"}
	for pages := 0; len(queue) > 0 && pages < maxPages; {
		folder := queue[0]
		queue = queue[1:]
		for offset := 0; pages < maxPages; pages++ {
			var body struct {
				Total   int        `json:"total_count"`
				Entries []boxEntry `json:"entries"`
			}
			u := b.base + "/2.0/folders/" + url.PathEscape(folder) + "/items?fields=" + boxFields +
				"&limit=1000&offset=" + strconv.Itoa(offset)
			if err := b.api.getJSON(ctx, u, asUser(userID), &body); err != nil {
				return err
			}
			for _, e := range body.Entries {
				owned := e.OwnedBy.ID == "" || e.OwnedBy.ID == userID
				switch {
				case e.Type == "folder" && owned:
					queue = append(queue, e.ID)
				case e.Type == "file" && owned:
					if err := emit(b.item(e, userID)); err != nil {
						return err
					}
				}
			}
			offset += len(body.Entries)
			if len(body.Entries) == 0 || offset >= body.Total {
				break
			}
		}
	}
	return nil
}

func (b *box) events(ctx context.Context, pos string, inScope map[string]bool, next Cursor, emit func(Item) error) (Cursor, Progress, error) {
	seen := map[string]bool{}
	for pages := 0; pages < maxPages; pages++ {
		var body struct {
			Next    json.Number `json:"next_stream_position"`
			Count   int         `json:"chunk_size"`
			Entries []struct {
				Type   string `json:"event_type"`
				Source *struct {
					Type    string `json:"type"`
					ID      string `json:"id"`
					OwnedBy struct {
						ID string `json:"id"`
					} `json:"owned_by"`
				} `json:"source"`
				CreatedBy struct {
					ID string `json:"id"`
				} `json:"created_by"`
			} `json:"entries"`
		}
		u := b.base + "/2.0/events?stream_type=admin_logs_streaming&limit=500&stream_position=" +
			url.QueryEscape(pos) + "&event_type=" + boxEvents
		if err := b.api.getJSON(ctx, u, nil, &body); err != nil {
			return next, Progress{}, err
		}
		for _, e := range body.Entries {
			if e.Source == nil || e.Source.Type != "file" || seen[e.Source.ID] {
				continue
			}
			seen[e.Source.ID] = true
			owner := firstNonEmpty(e.Source.OwnedBy.ID, e.CreatedBy.ID)
			if !inScope[owner] {
				continue
			}
			ref := owner + "|" + e.Source.ID
			var it Item
			if e.Type == "DELETE" || e.Type == "ITEM_TRASH" {
				it = Item{Ref: ref, Deleted: true}
			} else {
				var f boxEntry
				err := b.api.getJSON(ctx, b.base+"/2.0/files/"+url.PathEscape(e.Source.ID)+"?fields="+boxFields, asUser(owner), &f)
				if IsStatus(err, http.StatusNotFound) {
					it = Item{Ref: ref, Deleted: true}
				} else if err != nil {
					return next, Progress{}, err
				} else {
					it = b.item(f, owner)
				}
			}
			if err := emit(it); err != nil {
				return next, Progress{}, err
			}
		}
		if body.Next.String() != "" {
			pos = body.Next.String()
			next["events"] = pos
		}
		if body.Count == 0 || len(body.Entries) == 0 {
			break
		}
	}
	return next, Progress{Complete: true}, nil
}

func boxRef(ref string) (user, file string, err error) {
	user, file, ok := strings.Cut(ref, "|")
	if !ok || user == "" || file == "" {
		return "", "", errors.New("connectors: malformed item reference")
	}
	return user, file, nil
}

// Download asks Box for the content, which answers with a redirect to a
// pre-authenticated URL; that is fetched without the bearer token.
func (b *box) Download(ctx context.Context, it Item, limit int64) ([]byte, bool, error) {
	user, file, err := boxRef(it.Ref)
	if err != nil {
		return nil, false, err
	}
	resp, err := b.api.call(ctx, http.MethodGet, b.base+"/2.0/files/"+url.PathEscape(file)+"/content", nil, asUser(user))
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther ||
		resp.StatusCode == http.StatusTemporaryRedirect:
		loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil {
			return nil, false, errors.New("connectors: Box gave an unusable download address")
		}
		return b.env.fetch(ctx, b.hc, loc.String(), limit)
	case resp.StatusCode == http.StatusOK:
		data, more, err := readCapped(resp.Body, limit)
		return data, more, err
	case resp.StatusCode == http.StatusAccepted:
		return nil, false, errors.New("connectors: Box has not finished preparing the file")
	}
	return nil, false, &StatusError{Host: resp.Request.URL.Host, Status: resp.StatusCode}
}

func (b *box) Shares(ctx context.Context, ref, owner string) ([]Share, error) {
	user, file, err := boxRef(ref)
	if err != nil {
		return nil, err
	}
	var f struct {
		Link *struct {
			Access string `json:"access"`
		} `json:"shared_link"`
	}
	if err := b.api.getJSON(ctx, b.base+"/2.0/files/"+url.PathEscape(file)+"?fields=shared_link", asUser(user), &f); err != nil {
		return nil, err
	}
	var out []Share
	if f.Link != nil {
		switch f.Link.Access {
		case "open":
			out = append(out, Share{ID: "shared_link", Kind: "link", Scope: ExposurePublic, Who: "anyone with the link"})
		case "company":
			out = append(out, Share{ID: "shared_link", Kind: "link", Scope: ExposureInternal, Who: "people in the company with the link"})
		}
	}
	var collabs struct {
		Entries []struct {
			ID     string `json:"id"`
			Role   string `json:"role"`
			Status string `json:"status"`
			By     *struct {
				Type  string `json:"type"`
				Login string `json:"login"`
				Name  string `json:"name"`
			} `json:"accessible_by"`
			InviteEmail string `json:"invite_email"`
		} `json:"entries"`
	}
	if err := b.api.getJSON(ctx, b.base+"/2.0/files/"+url.PathEscape(file)+"/collaborations?fields=id,role,status,accessible_by,invite_email",
		asUser(user), &collabs); err != nil {
		return nil, err
	}
	cls := newClassifier(b.cfg, owner)
	for _, c := range collabs.Entries {
		if c.Role == "owner" || c.Status == "rejected" {
			continue
		}
		s := Share{ID: c.ID, Kind: "user", Role: c.Role}
		switch {
		case c.By != nil && c.By.Type == "group":
			s.Kind, s.Scope, s.Who = "group", ExposureInternal, c.By.Name
		case c.By != nil:
			s.Who, s.Scope = c.By.Login, cls.scopeOfEmail(c.By.Login)
		default:
			s.Who, s.Scope = c.InviteEmail, cls.scopeOfEmail(c.InviteEmail)
		}
		out = append(out, s)
	}
	return out, nil
}

func (b *box) RemoveShares(ctx context.Context, ref string, shares []Share) error {
	user, file, err := boxRef(ref)
	if err != nil {
		return err
	}
	for _, s := range shares {
		switch s.Kind {
		case "link":
			err = b.api.doJSON(ctx, http.MethodPut, b.base+"/2.0/files/"+url.PathEscape(file)+"?fields=shared_link",
				map[string]any{"shared_link": nil}, asUser(user), nil)
		default:
			if s.ID == "" {
				continue
			}
			err = b.api.doJSON(ctx, http.MethodDelete, b.base+"/2.0/collaborations/"+url.PathEscape(s.ID), nil, asUser(user), nil)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// boxClassification is Box Shield's classification template.
const boxClassification = "securityClassification-6VMVochwUWo"

// ApplyLabel sets the file's Box classification to labelID (the
// classification key), creating the metadata instance or replacing it.
func (b *box) ApplyLabel(ctx context.Context, ref, labelID string) error {
	user, file, err := boxRef(ref)
	if err != nil {
		return err
	}
	u := b.base + "/2.0/files/" + url.PathEscape(file) + "/metadata/enterprise/" + boxClassification
	err = b.api.doJSON(ctx, http.MethodPost, u, map[string]any{"Box__Security__Classification__Key": labelID}, asUser(user), nil)
	if IsStatus(err, http.StatusConflict) {
		hdr := asUser(user)
		hdr.Set("Content-Type", "application/json-patch+json")
		err = b.api.doJSON(ctx, http.MethodPut, u, []map[string]any{
			{"op": "replace", "path": "/Box__Security__Classification__Key", "value": labelID}}, hdr, nil)
	}
	return err
}
