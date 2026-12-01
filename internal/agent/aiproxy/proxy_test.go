package aiproxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPromptTextReadsTheMessage(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"account 1234"}]}`)
	if got := PromptText(body); got != "account 1234" {
		t.Fatalf("prompt = %q", got)
	}
}

func TestPlainPostToAnAIHostIsJudged(t *testing.T) {
	var saw bool
	p, err := New(func(host string, body []byte) (bool, string) {
		saw = true
		if !strings.Contains(host, "api.openai.com") || !bytesContains(body, "secret") {
			t.Errorf("judged host %q body %q", host, body)
		}
		return true, "blocked"
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a blocked request reached the upstream")
	}))
	defer upstream.Close()
	p.Forward = func(r *http.Request) (*http.Response, error) {
		req, err := http.NewRequest(r.Method, upstream.URL, r.Body)
		if err != nil {
			return nil, err
		}
		return http.DefaultClient.Do(req)
	}
	proxy := httptest.NewServer(p)
	defer proxy.Close()

	req, err := http.NewRequest(http.MethodPost, proxy.URL, strings.NewReader(`{"prompt":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "api.openai.com"
	req.URL.Host = "api.openai.com"
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, proxy.URL))}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !saw {
		t.Fatal("the body was not judged")
	}
}

func TestOtherHostsAreRefused(t *testing.T) {
	p, err := New(func(string, []byte) (bool, string) {
		t.Error("a refused host was judged")
		return true, "no"
	})
	if err != nil {
		t.Fatal(err)
	}
	p.TunnelDial = func(network, addr string) (net.Conn, error) {
		t.Errorf("dialed %s", addr)
		return nil, io.EOF
	}
	proxy := httptest.NewServer(p)
	defer proxy.Close()

	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "403") {
		t.Fatalf("connect status %q %v", status, err)
	}
}

func TestHTTPSToAnAIHostIsJudged(t *testing.T) {
	upCA, upLeaf := upstreamCert(t, "api.openai.com")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{upLeaf}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reached := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		body, _ := io.ReadAll(req.Body)
		if bytesContains(body, "secret") {
			reached <- struct{}{}
		}
		resp := &http.Response{StatusCode: 200, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2, Request: req}
		_ = resp.Write(c)
	}()

	p, err := New(func(host string, body []byte) (bool, string) {
		if !strings.Contains(PromptText(body), "secret") {
			t.Errorf("body %q", body)
		}
		return false, ""
	})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(upCA)
	p.UpstreamRoots = pool
	p.TunnelDial = func(network, addr string) (net.Conn, error) {
		return net.Dial(network, ln.Addr().String())
	}
	proxy := httptest.NewServer(p)
	defer proxy.Close()

	client := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(mustURL(t, proxy.URL)),
		TLSClientConfig: &tls.Config{
			RootCAs:    p.CAPool(),
			ServerName: "api.openai.com",
		},
	}}
	resp, err := client.Post("https://api.openai.com/v1/messages", "application/json", strings.NewReader(`{"messages":[{"content":"secret"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	select {
	case <-reached:
	case <-time.After(3 * time.Second):
		t.Fatal("the allowed request did not reach the API")
	}
}

func bytesContains(b []byte, s string) bool { return strings.Contains(string(b), s) }

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func upstreamCert(t *testing.T, host string) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	cakey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "upstream"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, cakey.Public(), cakey)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, parent, key.Public(), cakey)
	if err != nil {
		t.Fatal(err)
	}
	return parent, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
