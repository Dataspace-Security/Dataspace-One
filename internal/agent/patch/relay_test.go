package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tenant CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return testCA{c, key, pool}
}

// device issues a certificate shaped like a real one: ClientAuth only.
func (ca testCA) device(t *testing.T, id string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:   pkix.Name{CommonName: id, OrganizationalUnit: []string{agentOU}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func shaOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func startRelay(t *testing.T, s *RelayServer) protocol.RelayEndpoint {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", s.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.ServeListener(ctx, ln) }()
	return protocol.RelayEndpoint{URL: "https://" + ln.Addr().String(), DeviceID: "relay-1"}
}

func TestARelayServesItsSiteAndNobodyElse(t *testing.T) {
	ca := newTestCA(t)
	payload := bytes.Repeat([]byte("kb5048667 "), 1000)
	sha := shaOf(payload)
	dir := t.TempDir()
	relay := &RelayServer{Dir: dir, Cert: ca.device(t, "relay-1"), CA: ca.pool}
	src := filepath.Join(t.TempDir(), "payload.bin")
	os.WriteFile(src, payload, 0o600)
	if err := relay.Add(src, sha); err != nil {
		t.Fatal(err)
	}
	if err := relay.Add(src, shaOf([]byte("other"))); err == nil {
		t.Fatal("added bytes under the wrong name")
	}
	ep := startRelay(t, relay)
	peer := &RelayClient{Cert: ca.device(t, "peer-1"), CA: ca.pool}

	resp, err := peer.Get(context.Background(), ep, sha, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("wrong bytes")
	}
	// Resume from the middle.
	resp, err = peer.Get(context.Background(), ep, sha, 5000)
	if err != nil || resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("range: %v %v", resp, err)
	}
	resp.Body.Close()
	if relay.Served() < int64(len(payload)) {
		t.Fatalf("served %d", relay.Served())
	}

	// The peer refuses a relay that is not the one it was sent to.
	if _, err := peer.Get(context.Background(), protocol.RelayEndpoint{URL: ep.URL, DeviceID: "relay-2"}, sha, 0); err == nil {
		t.Fatal("accepted the wrong relay")
	}
	// Another workspace's device is refused by the relay, and its relay by
	// the peer.
	other := newTestCA(t)
	stranger := &RelayClient{Cert: other.device(t, "peer-x"), CA: ca.pool}
	if _, err := stranger.Get(context.Background(), ep, sha, 0); err == nil {
		t.Fatal("a device of another workspace was served")
	}
	strangerRelay := &RelayServer{Dir: t.TempDir(), Cert: other.device(t, "relay-1"), CA: other.pool}
	sep := startRelay(t, strangerRelay)
	if _, err := peer.Get(context.Background(), sep, sha, 0); err == nil {
		t.Fatal("trusted another workspace's relay")
	}
	// No object, no gateway: not found.
	if _, err := peer.Get(context.Background(), ep, shaOf([]byte("absent")), 0); err == nil {
		t.Fatal("served an object it does not hold")
	}
}

func TestAGatewayFetchesWhatItLacksAndKeepsOnlyGoodBytes(t *testing.T) {
	ca := newTestCA(t)
	good := []byte("approved package bytes")
	var calls atomic.Int32
	relay := &RelayServer{Dir: t.TempDir(), Cert: ca.device(t, "relay-1"), CA: ca.pool,
		Fetch: func(_ context.Context, sha string) (io.ReadCloser, error) {
			calls.Add(1)
			if sha == shaOf(good) {
				return io.NopCloser(bytes.NewReader(good)), nil
			}
			return io.NopCloser(bytes.NewReader([]byte("tampered"))), nil
		}}
	ep := startRelay(t, relay)
	peer := &RelayClient{Cert: ca.device(t, "peer-1"), CA: ca.pool}
	if _, err := peer.Get(context.Background(), ep, shaOf(good), 0); err == nil {
		t.Fatal("answered before fetching")
	}
	var resp *http.Response
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if r, err := peer.Get(context.Background(), ep, shaOf(good), 0); err == nil {
			resp = r
			break
		}
	}
	if resp == nil {
		t.Fatal("the gateway never served the fetched object")
	}
	resp.Body.Close()
	bad := shaOf([]byte("what the site wanted"))
	peer.Get(context.Background(), ep, bad, 0)
	time.Sleep(200 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(relay.Dir, bad)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("kept bytes that do not hash to their name")
	}
}

func TestTheCacheEvictsTheLeastRecentlyUsed(t *testing.T) {
	ca := newTestCA(t)
	relay := &RelayServer{Dir: t.TempDir(), Cert: ca.device(t, "r"), CA: ca.pool, CapBytes: 25}
	var names []string
	for i, b := range [][]byte{bytes.Repeat([]byte("a"), 10), bytes.Repeat([]byte("b"), 10), bytes.Repeat([]byte("c"), 10)} {
		p := filepath.Join(t.TempDir(), "x")
		os.WriteFile(p, b, 0o600)
		if err := relay.Add(p, shaOf(b)); err != nil {
			t.Fatal(err)
		}
		// Older objects get clearly older times (file timestamps are coarse).
		at := time.Now().Add(time.Duration(i-3) * time.Hour)
		os.Chtimes(filepath.Join(relay.Dir, shaOf(b)), at, at)
		names = append(names, shaOf(b))
	}
	relay.evict()
	if _, err := os.Stat(filepath.Join(relay.Dir, names[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the oldest object was kept")
	}
	if _, err := os.Stat(filepath.Join(relay.Dir, names[2])); err != nil {
		t.Fatal("the newest object was evicted")
	}
}

// The downloader takes a relay's bytes first and still checks them; a relay
// serving the wrong bytes is dropped and the server's copy used.
func TestDownloadPrefersTheSiteRelayAndChecksItsBytes(t *testing.T) {
	ca := newTestCA(t)
	payload := []byte("the approved package from the relay")
	var origin atomic.Int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.Add(1)
		w.Write(payload)
	}))
	defer central.Close()

	good := &RelayServer{Dir: t.TempDir(), Cert: ca.device(t, "relay-1"), CA: ca.pool}
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, payload, 0o600)
	good.Add(p, shaOf(payload))
	ep := startRelay(t, good)

	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: central.URL + "/obj", Relays: []protocol.RelayEndpoint{ep}}}
	dl := tpDownloader(src)
	dl.Relay = &RelayClient{Cert: ca.device(t, "peer-1"), CA: ca.pool}
	var fetched string
	dl.OnFetched = func(_, sha string) { fetched = sha }
	if err := dl.Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatal(err)
	}
	if origin.Load() != 0 || fetched != shaOf(payload) {
		t.Fatalf("origin hits %d, fetched %q", origin.Load(), fetched)
	}

	// A relay holding other bytes under the name: rejected, origin used.
	liar := &RelayServer{Dir: t.TempDir(), Cert: ca.device(t, "relay-1"), CA: ca.pool}
	os.MkdirAll(liar.Dir, 0o700)
	os.WriteFile(filepath.Join(liar.Dir, shaOf(payload)), []byte("not the approved package at all!!!!"), 0o600)
	lep := startRelay(t, liar)
	it2, tk2 := tpStageItem(t, payload, nil)
	src2 := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: central.URL + "/obj", Relays: []protocol.RelayEndpoint{lep}}}
	dl2 := tpDownloader(src2)
	dl2.Relay = dl.Relay
	if err := dl2.Fetch(context.Background(), it2, tk2, nil); err != nil {
		t.Fatal(err)
	}
	if origin.Load() != 1 {
		t.Fatalf("origin hits %d after a lying relay", origin.Load())
	}
	// An unreachable relay costs a short dial, then the origin.
	dead := protocol.RelayEndpoint{URL: "https://" + freeAddr(t), DeviceID: "relay-9"}
	it3, tk3 := tpStageItem(t, payload, nil)
	src3 := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: central.URL + "/obj", Relays: []protocol.RelayEndpoint{dead}}}
	dl3 := tpDownloader(src3)
	dl3.Relay = &RelayClient{Cert: ca.device(t, "peer-1"), CA: ca.pool, Dial: 500 * time.Millisecond}
	if err := dl3.Fetch(context.Background(), it3, tk3, nil); err != nil {
		t.Fatal(err)
	}
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}
