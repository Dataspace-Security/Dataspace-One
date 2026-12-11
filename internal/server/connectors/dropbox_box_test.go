package connectors

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// --- Dropbox ---------------------------------------------------------------

type fakeDropbox struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	revoked []string
	removed []string
	// links, when set, is the list_shared_links reply.
	links string
}

func newFakeDropbox(t *testing.T) *fakeDropbox {
	f := &fakeDropbox{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDropbox) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/oauth2/token" {
		_ = r.ParseForm()
		if r.Form.Get("refresh_token") != "rt" || r.Form.Get("client_secret") != "as" || r.Form.Get("client_id") != "appkey1" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok","token_type":"bearer","expires_in":14400}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		f.t.Errorf("%s without the token", r.URL.Path)
	}
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	member := r.Header.Get("Dropbox-API-Select-User")
	switch r.URL.Path {
	case "/2/team/get_info":
		fmt.Fprint(w, `{"name":"Alpha"}`)
	case "/2/team/members/list_v2":
		fmt.Fprint(w, `{"members":[{"profile":{"team_member_id":"dbmid:A","email":"asha@alpha.example","status":{".tag":"active"}}},{"profile":{"team_member_id":"dbmid:S","email":"s@alpha.example","status":{".tag":"suspended"}}}],"cursor":"mc","has_more":false}`)
	case "/2/files/list_folder":
		if member != "dbmid:A" {
			f.t.Errorf("listing as %q", member)
		}
		fmt.Fprint(w, `{"entries":[{".tag":"folder","path_lower":"/hr","path_display":"/HR"},{".tag":"file","id":"id:1","name":"Salaries.csv","path_lower":"/hr/salaries.csv","path_display":"/HR/Salaries.csv","size":250,"server_modified":"2019-01-01T00:00:00Z","content_hash":"h1"}],"cursor":"c1","has_more":false}`)
	case "/2/files/list_folder/continue":
		if in["cursor"] != "c1" {
			f.t.Errorf("continue from %v", in["cursor"])
		}
		fmt.Fprint(w, `{"entries":[{".tag":"deleted","name":"HR","path_lower":"/hr","path_display":"/HR"}],"cursor":"c2","has_more":false}`)
	case "/2/files/download":
		var arg map[string]string
		_ = json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg)
		if arg["path"] != "/hr/salaries.csv" || member != "dbmid:A" {
			f.t.Errorf("download %v as %s", arg, member)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, sensitiveSample)
	case "/2/sharing/list_shared_links":
		if f.links != "" {
			fmt.Fprint(w, f.links)
			return
		}
		fmt.Fprint(w, `{"links":[{"url":"https://www.dropbox.com/s/secret/salaries.csv","link_permissions":{"resolved_visibility":{".tag":"public"}}}]}`)
	case "/2/sharing/list_file_members":
		fmt.Fprint(w, `{"users":[{"access_type":{".tag":"owner"},"user":{"email":"asha@alpha.example","same_team":true}},{"access_type":{".tag":"editor"},"user":{"email":"x@partner.example","same_team":false}}],"invitees":[],"groups":[]}`)
	case "/2/sharing/revoke_shared_link":
		f.revoked = append(f.revoked, fmt.Sprint(in["url"]))
		fmt.Fprint(w, `null`)
	case "/2/sharing/remove_file_member_2":
		f.removed = append(f.removed, fmt.Sprint(in["member"]))
		fmt.Fprint(w, `{}`)
	default:
		f.t.Logf("unexpected %s", r.URL.Path)
		http.NotFound(w, r)
	}
}

func TestDropboxListingDeltaSharesAndRemediation(t *testing.T) {
	f := newFakeDropbox(t)
	cfg := Config{AppKey: "appkey1"}
	if err := cfg.Validate(KindDropbox); err != nil {
		t.Fatal(err)
	}
	env := testEnv(map[string]string{"dropbox_api": f.srv.URL, "dropbox_content": f.srv.URL}, nil)
	if _, err := New(KindDropbox, cfg, []byte("rt"), env); err == nil {
		t.Fatal("a bare token was accepted as the Dropbox credential")
	}
	p, err := New(KindDropbox, cfg, []byte(`{"app_secret":"as","refresh_token":"rt"}`), env)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}
	items, cur, prog := collect(t, p, nil)
	if !prog.Full || len(items) != 1 || cur["member:dbmid:A"] != "c1" {
		t.Fatalf("items %+v cur %v", items, cur)
	}
	it := items[0]
	if it.Ref != "dbmid:A|/hr/salaries.csv" || it.Path != "asha@alpha.example/HR/Salaries.csv" || it.Owner != "asha@alpha.example" {
		t.Fatalf("item %+v", it)
	}
	data, _, err := p.Download(ctx, it, 1<<20)
	if err != nil || !strings.Contains(string(data), "4556") {
		t.Fatalf("download %q %v", data, err)
	}
	shares, err := p.Shares(ctx, it.Ref, it.Owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 2 || Widest(shares) != ExposurePublic {
		t.Fatalf("shares %+v", shares)
	}
	for _, s := range shares {
		if strings.Contains(s.Who, "dropbox.com") {
			t.Fatal("a public link's URL is shown")
		}
	}
	b, _ := json.Marshal(shares)
	if strings.Contains(string(b), "secret") {
		t.Fatalf("the link URL would be stored: %s", b)
	}

	// The delta: the HR folder was deleted, reported as a prefix deletion.
	items, _, prog = collect(t, p, cur)
	if prog.Full || len(items) != 1 || !items[0].Deleted || !items[0].Prefix || items[0].Ref != "dbmid:A|/hr" {
		t.Fatalf("delta %+v", items)
	}

	rem := p.(Remediator)
	if err := rem.RemoveShares(ctx, it.Ref, shares); err != nil {
		t.Fatal(err)
	}
	if len(f.revoked) != 1 || len(f.removed) != 1 || !strings.Contains(f.removed[0], "x@partner.example") {
		t.Fatalf("revoked %v removed %v", f.revoked, f.removed)
	}
	if err := rem.ApplyLabel(ctx, it.Ref, "x"); err != ErrUnsupported {
		t.Fatalf("label: %v", err)
	}
}

// --- Box -------------------------------------------------------------------

// encryptedKeyPEM writes key as Box does: PKCS #8 encrypted with PBES2
// (PBKDF2-HMAC-SHA256, AES-256-CBC).
func encryptedKeyPEM(t *testing.T, key *rsa.PrivateKey, pass string) string {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	salt, iv := make([]byte, 16), make([]byte, 16)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(iv)
	dk, err := pbkdf2.Key(sha256.New, pass, salt, 2048, 32)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(der)%aes.BlockSize
	plain := append(append([]byte(nil), der...), make([]byte, pad)...)
	for i := len(der); i < len(plain); i++ {
		plain[i] = byte(pad)
	}
	block, _ := aes.NewCipher(dk)
	enc := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, plain)

	mustRaw := func(v any) asn1.RawValue {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: b}
	}
	kdf := pbkdf2Params{Salt: salt, Iterations: 2048, KeyLength: 32,
		PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue}}
	params := pbes2Params{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: mustRaw(kdf)},
		Cipher: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: mustRaw(iv)},
	}
	info := encryptedPrivateKeyInfo{Algo: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: mustRaw(params)}, Data: enc}
	out, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: out}))
}

func boxSecret(t *testing.T, pass string) []byte {
	b, _ := json.Marshal(map[string]any{
		"boxAppSettings": map[string]any{"clientID": "cid", "clientSecret": "csec",
			"appAuth": map[string]any{"publicKeyID": "kid1", "privateKey": encryptedKeyPEM(t, rsaKey(t), "pw"), "passphrase": pass}},
		"enterpriseID": "e123",
	})
	return b
}

// A password-protected shared link is told apart from a plain public one: the
// same scope (anyone with the link and the password can read it), but Who
// says a password guards it.
func TestDropboxPasswordLinkIsNamedAsSuch(t *testing.T) {
	f := newFakeDropbox(t)
	f.links = `{"links":[
		{"url":"https://www.dropbox.com/s/a","link_permissions":{"resolved_visibility":{".tag":"password"}}},
		{"url":"https://www.dropbox.com/s/b","link_permissions":{"resolved_visibility":{".tag":"team_and_password"}}}]}`
	env := testEnv(map[string]string{"dropbox_api": f.srv.URL, "dropbox_content": f.srv.URL}, nil)
	p, err := New(KindDropbox, Config{AppKey: "appkey1"}, []byte(`{"app_secret":"as","refresh_token":"rt"}`), env)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := p.Shares(context.Background(), "dbmid:A|/hr/salaries.csv", "asha@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	var links []Share
	for _, s := range shares {
		if s.Kind == "link" {
			links = append(links, s)
		}
	}
	if len(links) != 2 ||
		links[0].Scope != ExposurePublic || links[0].Who != "anyone with the link and its password" ||
		links[1].Scope != ExposureInternal || links[1].Who != "team members with the link and its password" {
		t.Fatalf("links %+v", links)
	}
}

func TestBoxEncryptedKeyIsDecrypted(t *testing.T) {
	cfg := Config{}
	if _, err := New(KindBox, cfg, boxSecret(t, "wrong"), testEnv(map[string]string{}, nil)); err == nil ||
		!strings.Contains(err.Error(), "passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, err := New(KindBox, cfg, boxSecret(t, "pw"), testEnv(map[string]string{}, nil)); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
}

type fakeBox struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	unlinked int
	uncollab []string
	labels   []string
}

func newFakeBox(t *testing.T) *fakeBox {
	f := &fakeBox{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeBox) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/oauth2/token" {
		_ = r.ParseForm()
		a := r.Form.Get("assertion")
		parts := strings.Split(a, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&rsaKey(f.t).PublicKey, crypto.SHA256, sum[:], sig); err != nil {
			f.t.Errorf("assertion signature: %v", err)
		}
		c := jwtClaims(f.t, a)
		if c["sub"] != "e123" || c["box_sub_type"] != "enterprise" || c["iss"] != "cid" || r.Form.Get("client_secret") != "csec" {
			f.t.Errorf("assertion claims %v", c)
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
		return
	}
	if r.URL.Path == "/dl/f1" {
		if r.Header.Get("Authorization") != "" {
			f.t.Error("the bearer token followed the download redirect")
		}
		fmt.Fprint(w, sensitiveSample)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		f.t.Errorf("%s without the token", r.URL.Path)
	}
	as := r.Header.Get("As-User")
	switch {
	case r.URL.Path == "/2.0/users":
		fmt.Fprint(w, `{"total_count":1,"entries":[{"id":"u1","login":"asha@alpha.example","status":"active"}]}`)
	case r.URL.Path == "/2.0/events" && r.URL.Query().Get("stream_position") == "now":
		fmt.Fprint(w, `{"next_stream_position":1000,"chunk_size":0,"entries":[]}`)
	case r.URL.Path == "/2.0/events":
		if r.URL.Query().Get("stream_position") == "1000" {
			fmt.Fprint(w, `{"next_stream_position":1005,"chunk_size":2,"entries":[
				{"event_type":"ITEM_SHARED_UPDATE","source":{"type":"file","id":"f1","owned_by":{"id":"u1"}}},
				{"event_type":"DELETE","source":{"type":"file","id":"f9","owned_by":{"id":"u1"}}}]}`)
			return
		}
		fmt.Fprint(w, `{"next_stream_position":1005,"chunk_size":0,"entries":[]}`)
	case r.URL.Path == "/2.0/folders/0/items":
		if as != "u1" {
			f.t.Errorf("walk as %q", as)
		}
		fmt.Fprint(w, `{"total_count":3,"entries":[
			{"type":"folder","id":"10","name":"Finance","owned_by":{"id":"u1"}},
			{"type":"folder","id":"20","name":"Shared with me","owned_by":{"id":"u9"}},
			{"type":"file","id":"f0","name":"empty.txt","size":0,"owned_by":{"id":"u1"}}]}`)
	case r.URL.Path == "/2.0/folders/10/items":
		fmt.Fprint(w, `{"total_count":1,"entries":[{"type":"file","id":"f1","name":"cards.csv","size":220,"sha1":"s1","modified_at":"2020-02-02T00:00:00Z","owned_by":{"id":"u1","login":"asha@alpha.example"},"path_collection":{"entries":[{"name":"All Files"},{"name":"Finance"}]}}]}`)
	case r.URL.Path == "/2.0/folders/20/items":
		f.t.Error("walked into a folder another user owns")
	case r.URL.Path == "/2.0/files/f1" && r.Method == http.MethodGet && r.URL.Query().Get("fields") == "shared_link":
		fmt.Fprint(w, `{"shared_link":{"access":"open","url":"https://app.box.com/s/secret"}}`)
	case r.URL.Path == "/2.0/files/f1" && r.Method == http.MethodGet:
		fmt.Fprint(w, `{"type":"file","id":"f1","name":"cards.csv","size":220,"sha1":"s2","owned_by":{"id":"u1","login":"asha@alpha.example"}}`)
	case r.URL.Path == "/2.0/files/f1" && r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"shared_link":null`) {
			f.t.Errorf("unlink body %s", body)
		}
		f.unlinked++
		fmt.Fprint(w, `{}`)
	case r.URL.Path == "/2.0/files/f1/collaborations":
		fmt.Fprint(w, `{"entries":[{"id":"c1","role":"editor","status":"accepted","accessible_by":{"type":"user","login":"v@vendor.example"}},
			{"id":"c2","role":"viewer","status":"accepted","accessible_by":{"type":"group","name":"Finance team"}}]}`)
	case r.URL.Path == "/2.0/files/f1/content":
		w.Header().Set("Location", f.srv.URL+"/dl/f1")
		w.WriteHeader(http.StatusFound)
	case strings.HasPrefix(r.URL.Path, "/2.0/collaborations/") && r.Method == http.MethodDelete:
		f.uncollab = append(f.uncollab, strings.TrimPrefix(r.URL.Path, "/2.0/collaborations/"))
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/2.0/files/f1/metadata/enterprise/"):
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if r.Header.Get("Content-Type") != "application/json-patch+json" {
			f.t.Errorf("patch content type %q", r.Header.Get("Content-Type"))
		}
		f.labels = append(f.labels, "replaced")
		fmt.Fprint(w, `{}`)
	default:
		f.t.Logf("unexpected %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func TestBoxWalkEventsSharesAndRemediation(t *testing.T) {
	f := newFakeBox(t)
	p, err := New(KindBox, Config{}, boxSecret(t, "pw"), testEnv(map[string]string{"box_api": f.srv.URL}, nil))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}
	items, cur, prog := collect(t, p, nil)
	if !prog.Full || cur["events"] != "1000" || len(items) != 2 {
		t.Fatalf("walk %+v cur %v", items, cur)
	}
	cards := items[1]
	if cards.Ref != "u1|f1" || cards.Path != "asha@alpha.example/All Files/Finance/cards.csv" || cards.Version != "s1" {
		t.Fatalf("cards %+v", cards)
	}
	data, _, err := p.Download(ctx, cards, 1<<20)
	if err != nil || !strings.Contains(string(data), "4556") {
		t.Fatalf("download %q %v", data, err)
	}
	shares, err := p.Shares(ctx, cards.Ref, cards.Owner)
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]string{}
	for _, s := range shares {
		scopes[s.ID] = s.Scope
	}
	if scopes["shared_link"] != ExposurePublic || scopes["c1"] != ExposureExternal || scopes["c2"] != ExposureInternal {
		t.Fatalf("shares %+v", shares)
	}

	items, cur, prog = collect(t, p, cur)
	if prog.Full || cur["events"] != "1005" || len(items) != 2 || items[0].Version != "s2" || !items[1].Deleted {
		t.Fatalf("events %+v cur %v", items, cur)
	}

	rem := p.(Remediator)
	if err := rem.RemoveShares(ctx, cards.Ref, []Share{{ID: "shared_link", Kind: "link"}, {ID: "c1", Kind: "user"}}); err != nil {
		t.Fatal(err)
	}
	if err := rem.ApplyLabel(ctx, cards.Ref, "Confidential"); err != nil {
		t.Fatal(err)
	}
	if f.unlinked != 1 || len(f.uncollab) != 1 || f.uncollab[0] != "c1" || len(f.labels) != 1 {
		t.Fatalf("unlinked %d uncollab %v labels %v", f.unlinked, f.uncollab, f.labels)
	}
}
