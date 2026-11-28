package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// A software authenticator: an ES256 key and a counter, producing the
// attestation and assertion responses a browser hands the console, so the
// passkey ceremonies run end to end against the real library.

const consoleOrigin = "https://console.example"

type softKey struct {
	key     *ecdsa.PrivateKey
	id      []byte
	counter uint32
	origin  string
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softKey{key: key, id: id, origin: consoleOrigin}
}

var b64 = base64.RawURLEncoding

func (k *softKey) authData(rpID string, flags byte, attested bool, t *testing.T) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, rpHash[:]...)
	out = append(out, flags)
	k.counter++
	out = binary.BigEndian.AppendUint32(out, k.counter)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(out, k.id...)
		x := k.key.PublicKey.X.FillBytes(make([]byte, 32))
		y := k.key.PublicKey.Y.FillBytes(make([]byte, 32))
		cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cose...)
	}
	return out
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

// create answers navigator.credentials.create for the options given.
func (k *softKey) create(t *testing.T, options map[string]any) json.RawMessage {
	t.Helper()
	pk := options["publicKey"].(map[string]any)
	rpID := pk["rp"].(map[string]any)["id"].(string)
	cd := k.clientData("webauthn.create", pk["challenge"].(string))
	att, err := webauthncbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(rpID, flagUP|flagUV|flagAT, true, t),
	})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att),
			"transports": []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// get answers navigator.credentials.get, for the account userHandle names.
func (k *softKey) get(t *testing.T, options map[string]any, userHandle []byte) json.RawMessage {
	t.Helper()
	pk := options["publicKey"].(map[string]any)
	rpID, _ := pk["rpId"].(string)
	if rpID == "" {
		rpID = "console.example"
	}
	cd := k.clientData("webauthn.get", pk["challenge"].(string))
	ad := k.authData(rpID, flagUP|flagUV, false, t)
	sum := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]any{
		"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
		"signature": b64.EncodeToString(sig),
	}
	if userHandle != nil {
		resp["userHandle"] = b64.EncodeToString(userHandle)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": resp, "clientExtensionResults": map[string]any{},
	})
	return out
}

func passkeyFixture(t *testing.T) *fixture {
	return newFixtureWithOptions(t, func(o *api.Options) { o.ConsoleURL = consoleOrigin })
}

type ceremony struct {
	Ceremony string         `json:"ceremony"`
	Options  map[string]any `json:"options"`
}

func (f *fixture) begin(t *testing.T, path string, cookie *http.Cookie, body any) ceremony {
	t.Helper()
	rec := f.idReq(t, http.MethodPost, path, cookie, body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
	}
	var c ceremony
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fixture) registerPasskey(t *testing.T, cookie *http.Cookie, k *softKey) {
	t.Helper()
	c := f.begin(t, "/api/v1/me/passkeys/register/begin", cookie, nil)
	rec := f.idReq(t, http.MethodPost, "/api/v1/me/passkeys/register/finish", cookie,
		map[string]any{"ceremony": c.Ceremony, "name": "Laptop", "credential": k.create(t, c.Options)}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register finish = %d %s", rec.Code, rec.Body)
	}
}

func TestPasskeyRegisterVerifyAndSignIn(t *testing.T) {
	f := passkeyFixture(t)
	admin := f.userIn(t, "admin@alpha.example")
	cookie := f.signIn(t, "token-a")
	k := newSoftKey(t)
	f.registerPasskey(t, cookie, k)

	rec := f.idReq(t, http.MethodGet, "/api/v1/me/mfa", cookie, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"Laptop"`) ||
		!strings.Contains(rec.Body.String(), `"webauthn":true`) {
		t.Fatalf("me/mfa = %d %s", rec.Code, rec.Body)
	}
	if len(f.auditDetails(t, "mfa.passkey_add")) != 1 {
		t.Error("adding a passkey is not audited")
	}

	// A new sign-in owes the factor; the passkey proves it.
	second := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", second, nil, nil); errorCode(t, rec) != "mfa_required" {
		t.Fatalf("before the passkey = %d", rec.Code)
	}
	c := f.begin(t, "/api/v1/me/mfa/passkey/begin", second, nil)
	rec = f.idReq(t, http.MethodPost, "/api/v1/me/mfa/passkey/finish", second,
		map[string]any{"ceremony": c.Ceremony, "credential": k.get(t, c.Options, admin.ID[:])}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey verify = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", second, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("after the passkey = %d", rec.Code)
	}

	// Signing in with the passkey alone: a session with the factor proven.
	c = f.begin(t, "/api/v1/auth/passkey/begin", nil, map[string]string{"tenant": f.tenantA.Slug})
	rec = f.idReq(t, http.MethodPost, "/api/v1/auth/passkey/finish", nil, map[string]any{
		"tenant": f.tenantA.Slug, "ceremony": c.Ceremony, "credential": k.get(t, c.Options, admin.ID[:]),
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("passkey sign-in = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	mfa, _ := body["mfa"].(map[string]any)
	if body["auth_method"] != "passkey" || mfa["satisfied"] != true || mfa["method"] != "passkey" {
		t.Errorf("signed in = %v", body)
	}
	var signedIn *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			signedIn = c
		}
	}
	if signedIn == nil {
		t.Fatal("no session cookie")
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", signedIn, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("passkey session = %d", rec.Code)
	}

	// The same ceremony cannot be finished twice.
	rec = f.idReq(t, http.MethodPost, "/api/v1/auth/passkey/finish", nil, map[string]any{
		"tenant": f.tenantA.Slug, "ceremony": c.Ceremony, "credential": k.get(t, c.Options, admin.ID[:]),
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("ceremony replayed = %d", rec.Code)
	}
}

func TestPasskeyRefusals(t *testing.T) {
	f := passkeyFixture(t)
	admin := f.userIn(t, "admin@alpha.example")
	analyst := f.userIn(t, "analyst@alpha.example")
	cookie := f.signIn(t, "token-a")
	k := newSoftKey(t)
	f.registerPasskey(t, cookie, k)

	finish := func(cred json.RawMessage, c ceremony, tenant string) int {
		return f.idReq(t, http.MethodPost, "/api/v1/auth/passkey/finish", nil, map[string]any{
			"tenant": tenant, "ceremony": c.Ceremony, "credential": cred,
		}, nil).Code
	}
	start := func(tenant string) ceremony {
		return f.begin(t, "/api/v1/auth/passkey/begin", nil, map[string]string{"tenant": tenant})
	}

	// From another origin (a phishing page).
	c := start(f.tenantA.Slug)
	phish := *k
	phish.origin = "https://console-example.evil"
	if code := finish(phish.get(t, c.Options, admin.ID[:]), c, f.tenantA.Slug); code != http.StatusUnauthorized {
		t.Errorf("wrong origin = %d", code)
	}
	// Claiming to be someone else.
	c = start(f.tenantA.Slug)
	if code := finish(k.get(t, c.Options, analyst.ID[:]), c, f.tenantA.Slug); code != http.StatusUnauthorized {
		t.Errorf("another user's handle = %d", code)
	}
	// An unregistered key.
	c = start(f.tenantA.Slug)
	if code := finish(newSoftKey(t).get(t, c.Options, admin.ID[:]), c, f.tenantA.Slug); code != http.StatusUnauthorized {
		t.Errorf("unknown key = %d", code)
	}
	// A ceremony begun for one workspace, finished against another.
	c = start(f.tenantA.Slug)
	if code := finish(k.get(t, c.Options, admin.ID[:]), c, f.tenantB.Slug); code != http.StatusUnauthorized {
		t.Errorf("cross-workspace = %d", code)
	}
	// A cloned authenticator: its counter goes backwards.
	c = start(f.tenantA.Slug)
	clone := *k
	clone.counter = 0
	if code := finish(clone.get(t, c.Options, admin.ID[:]), c, f.tenantA.Slug); code != http.StatusUnauthorized {
		t.Errorf("counter going backwards = %d", code)
	}

	// Registering the same key twice is refused.
	b := f.begin(t, "/api/v1/me/passkeys/register/begin", cookie, nil)
	if rec := f.idReq(t, http.MethodPost, "/api/v1/me/passkeys/register/finish", cookie,
		map[string]any{"ceremony": b.Ceremony, "credential": k.create(t, b.Options)}, nil); rec.Code == http.StatusCreated {
		t.Error("the same key registered twice")
	}

	// Removing a passkey is a step-up action.
	rec := f.idReq(t, http.MethodGet, "/api/v1/me/mfa", cookie, nil, nil)
	var me struct {
		Passkeys []struct{ ID string } `json:"passkeys"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if len(me.Passkeys) != 1 {
		t.Fatalf("passkeys = %s", rec.Body)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/me/passkeys/"+me.Passkeys[0].ID, cookie, nil, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("remove without step-up = %d %s", rec.Code, rec.Body)
	}
}

func TestPasskeysNeedThePublicAddress(t *testing.T) {
	f := newFixture(t)
	rec := f.idReq(t, http.MethodPost, "/api/v1/auth/passkey/begin", nil, map[string]string{"tenant": f.tenantA.Slug}, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without -base-url = %d", rec.Code)
	}
	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "").Body)
	if methods["passkey"] != false {
		t.Errorf("methods = %v", methods)
	}
}
