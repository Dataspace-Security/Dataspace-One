// Package aiproxy is the agent's explicit proxy for direct calls to a named
// set of AI APIs. A script or CLI that posts to api.openai.com never passes
// the browser extension. Traffic for any other host is tunneled and not read.
package aiproxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MaxBody is how much of an AI request the proxy will read. A larger body is
// refused: the proxy will not forward bytes it did not judge.
const MaxBody = 1 << 20

// DefaultHosts are the APIs the proxy decrypts. Anything else is a tunnel.
func DefaultHosts() map[string]struct{} {
	return map[string]struct{}{
		"api.openai.com":    {},
		"api.anthropic.com": {},
	}
}

// Proxy is an HTTP proxy. Judge reports whether an AI request is stopped.
// A nil Judge allows the request. Forward and TunnelDial are test seams;
// nil uses the network.
type Proxy struct {
	Hosts      map[string]struct{}
	Judge      func(host string, body []byte) (block bool, reason string)
	Forward    func(r *http.Request) (*http.Response, error)
	TunnelDial func(network, addr string) (net.Conn, error)
	// UpstreamRoots verifies the real API certificate. Nil uses the system pool.
	UpstreamRoots *x509.CertPool

	ca    tls.Certificate
	caPEM *x509.Certificate
	leaf  sync.Map // host -> *tls.Certificate
}

// New builds a proxy with its own certificate authority. Clients that use
// the proxy for the named hosts must trust CAPool.
func New(judge func(host string, body []byte) (bool, string)) (*Proxy, error) {
	ca, parent, err := newCA()
	if err != nil {
		return nil, err
	}
	return &Proxy{Hosts: DefaultHosts(), Judge: judge, ca: ca, caPEM: parent}, nil
}

// CAPool is the trust anchor a client needs for the hosts this proxy decrypts.
func (p *Proxy) CAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.caPEM)
	return pool
}

// PromptText pulls the prompt out of a vendor JSON body. A body that is not
// that shape is returned as text, so a detector still sees it.
func PromptText(body []byte) string {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return string(body)
	}
	var parts []string
	if raw, ok := doc["prompt"]; ok {
		parts = append(parts, jsonString(raw))
	}
	if raw, ok := doc["input"]; ok {
		parts = append(parts, jsonString(raw))
	}
	if raw, ok := doc["messages"]; ok {
		var msgs []struct {
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(raw, &msgs) == nil {
			for _, m := range msgs {
				if s := jsonString(m.Content); s != "" {
					parts = append(parts, s)
				}
			}
		}
	}
	if len(parts) == 0 {
		return string(body)
	}
	return strings.Join(parts, "\n")
}

func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func (p *Proxy) watched(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	_, ok := p.Hosts[host]
	return ok
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	p.plain(w, r)
}

func (p *Proxy) plain(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if r.URL != nil && r.URL.Host != "" {
		host = r.URL.Host
	}
	if p.watched(host) {
		body, err := readLimited(r.Body)
		if err != nil {
			http.Error(w, "the request was not forwarded because it could not be read", http.StatusForbidden)
			return
		}
		if block, reason := p.judge(host, body); block {
			if reason == "" {
				reason = "blocked by policy"
			}
			http.Error(w, reason, http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	resp, err := p.forward(r)
	if err != nil {
		http.Error(w, "the upstream did not answer", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) judge(host string, body []byte) (bool, string) {
	if p.Judge == nil {
		return false, ""
	}
	return p.Judge(host, body)
}

func (p *Proxy) forward(r *http.Request) (*http.Response, error) {
	if p.Forward != nil {
		return p.Forward(r)
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	return (&http.Transport{Proxy: nil}).RoundTrip(out)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	if !p.watched(r.Host) {
		http.Error(w, "this proxy only accepts the named AI APIs", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy cannot take this connection", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		return
	}
	p.mitm(client, r.Host)
}

func (p *Proxy) dial(addr string) (net.Conn, error) {
	if p.TunnelDial != nil {
		return p.TunnelDial("tcp", addr)
	}
	return net.Dial("tcp", addr) // #nosec G704 -- forward proxy by design: dials the host the intercepted client asked for
}

func (p *Proxy) mitm(client net.Conn, hostport string) {
	defer client.Close()
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	leaf, err := p.leafFor(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(client, &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	req, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		return
	}
	body, err := readLimited(req.Body)
	if err != nil {
		writeStatus(tlsConn, req, http.StatusForbidden, "the request was not forwarded because it could not be read")
		return
	}
	if block, reason := p.judge(hostport, body); block {
		if reason == "" {
			reason = "blocked by policy"
		}
		writeStatus(tlsConn, req, http.StatusForbidden, reason)
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	raw, err := p.dial(hostport)
	if err != nil {
		writeStatus(tlsConn, req, http.StatusBadGateway, "the upstream did not answer")
		return
	}
	defer raw.Close()
	up := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: p.UpstreamRoots})
	if err := up.Handshake(); err != nil {
		writeStatus(tlsConn, req, http.StatusBadGateway, "the upstream certificate was not accepted")
		return
	}
	defer up.Close()
	if err := req.Write(up); err != nil {
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(tlsConn)
}

func writeStatus(conn net.Conn, req *http.Request, code int, msg string) {
	resp := &http.Response{
		StatusCode:    code,
		Status:        http.StatusText(code),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(msg)),
		ContentLength: int64(len(msg)),
		Request:       req,
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	_ = resp.Write(conn)
}

func readLimited(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if n > MaxBody {
		return nil, io.ErrUnexpectedEOF
	}
	return buf.Bytes(), nil
}

func (p *Proxy) leafFor(host string) (tls.Certificate, error) {
	if v, ok := p.leaf.Load(host); ok {
		return v.(tls.Certificate), nil
	}
	cert, err := signLeaf(p.ca, p.caPEM, host)
	if err != nil {
		return tls.Certificate{}, err
	}
	p.leaf.Store(host, cert)
	return cert, nil
}

func newCA() (tls.Certificate, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DSS ONE AI proxy"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	parent, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parent, nil
}

func signLeaf(ca tls.Certificate, parent *x509.Certificate, host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), ca.PrivateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
