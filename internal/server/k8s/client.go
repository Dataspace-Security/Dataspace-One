// Package k8s is the Kubernetes half of PRD 7.17 and 14: a cluster
// connector (API server URL and a service-account token), the inventory a
// read gives (version, nodes, add-ons, the images running), upgrade
// readiness (version skew and deprecated APIs the cluster still serves), and
// a guided rolling node maintenance workflow.
//
// Read-only by default. The only writes this package can make are the
// three a node maintenance needs -- marking a node unschedulable or
// schedulable again, and asking the Eviction API to evict a pod (which
// honours PodDisruptionBudgets) -- and they are refused unless the
// connection was saved with writes allowed. There is no exec, attach,
// port-forward, proxy, delete or apply in this package.
package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Client talks to one cluster's API server.
type Client struct {
	// APIURL is the API server's https origin.
	APIURL string
	Token  string
	// CAPEM verifies the API server; empty uses the system roots.
	CAPEM string
	// Write allows the maintenance writes. False refuses them before a
	// request is built.
	Write bool
	// HTTP replaces the client (tests). Dial, when set, is used by the
	// default client (the server's outbound reach policy).
	HTTP *http.Client
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

const maxBody = 32 << 20

// ErrWriteNotAllowed is a write on a read-only connection.
var ErrWriteNotAllowed = errors.New("k8s: this cluster connection is read-only")

// CheckAPIURL validates an API server address: https, a host, no path.
func CheckAPIURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errors.New("k8s: the API server address must be https://host[:port] with no path")
	}
	return "https://" + u.Host, nil
}

// CheckCA validates a CA bundle (empty is allowed).
func CheckCA(pemText string) error {
	if strings.TrimSpace(pemText) == "" {
		return nil
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(pemText)) {
		return errors.New("k8s: the CA bundle is not PEM certificates")
	}
	return nil
}

func (c *Client) client() (*http.Client, error) {
	if c.HTTP != nil {
		return c.HTTP, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(c.CAPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, errors.New("k8s: the CA bundle is not PEM certificates")
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tc, Proxy: nil, TLSHandshakeTimeout: 15 * time.Second}
	if c.Dial != nil {
		tr.DialContext = c.Dial
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// readPaths are the GETs this package makes; a path not matching one is
// refused before a request is built.
var readPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/version$`),
	regexp.MustCompile(`^/apis$`),
	regexp.MustCompile(`^/api/v1/nodes$`),
	regexp.MustCompile(`^/api/v1/nodes/[a-z0-9.-]{1,253}$`),
	regexp.MustCompile(`^/api/v1/pods$`),
	regexp.MustCompile(`^/apis/apps/v1/(deployments|daemonsets)$`),
	regexp.MustCompile(`^/apis/policy/v1/poddisruptionbudgets$`),
	regexp.MustCompile(`^/apis/storage\.k8s\.io/v1/csidrivers$`),
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// ValidName checks a node, pod or namespace name before it is put in a path.
func ValidName(s string) bool { return nameRE.MatchString(s) }

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	ok := false
	for _, re := range readPaths {
		if re.MatchString(path) {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("k8s: %s is not a read this product makes", path)
	}
	u := strings.TrimRight(c.APIURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	_, err := c.send(ctx, http.MethodGet, u, "", nil, out)
	return err
}

// Status is a non-2xx answer.
type Status struct {
	Code    int
	Message string
}

func (s *Status) Error() string { return fmt.Sprintf("k8s: the API server answered %d", s.Code) }

func (c *Client) send(ctx context.Context, method, u, contentType string, body []byte, out any) (int, error) {
	if strings.TrimSpace(c.Token) == "" {
		return 0, errors.New("k8s: no token")
	}
	hc, err := c.client()
	if err != nil {
		return 0, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, fmt.Errorf("k8s: request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, err
	}
	if len(data) > maxBody {
		return resp.StatusCode, errors.New("k8s: an answer larger than 32 MB")
	}
	if resp.StatusCode/100 != 2 {
		var st struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &st)
		msg := st.Message
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return resp.StatusCode, &Status{Code: resp.StatusCode, Message: msg}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, errors.New("k8s: an answer that is not the expected JSON")
		}
	}
	return resp.StatusCode, nil
}

// SetUnschedulable cordons (true) or uncordons (false) a node: a strategic
// merge patch of spec.unschedulable, the same change kubectl cordon makes.
func (c *Client) SetUnschedulable(ctx context.Context, node string, on bool) error {
	if !c.Write {
		return ErrWriteNotAllowed
	}
	if !ValidName(node) {
		return errors.New("k8s: not a node name")
	}
	body := []byte(fmt.Sprintf(`{"spec":{"unschedulable":%t}}`, on))
	_, err := c.send(ctx, http.MethodPatch, strings.TrimRight(c.APIURL, "/")+"/api/v1/nodes/"+node,
		"application/strategic-merge-patch+json", body, nil)
	return err
}

// ErrDisruptionBudget is an eviction a PodDisruptionBudget refused (429).
var ErrDisruptionBudget = errors.New("k8s: a disruption budget does not allow this eviction now")

// Evict asks the Eviction API to evict one pod. The API server checks the
// pod's PodDisruptionBudgets and answers 429 when evicting it now would
// break one; that is ErrDisruptionBudget, and the drain waits.
func (c *Client) Evict(ctx context.Context, namespace, pod string) error {
	if !c.Write {
		return ErrWriteNotAllowed
	}
	if !ValidName(namespace) || !ValidName(pod) {
		return errors.New("k8s: not a pod name")
	}
	body, _ := json.Marshal(map[string]any{"apiVersion": "policy/v1", "kind": "Eviction",
		"metadata": map[string]string{"name": pod, "namespace": namespace}})
	code, err := c.send(ctx, http.MethodPost, strings.TrimRight(c.APIURL, "/")+"/api/v1/namespaces/"+namespace+"/pods/"+pod+"/eviction",
		"application/json", body, nil)
	switch {
	case code == http.StatusTooManyRequests:
		return ErrDisruptionBudget
	case code == http.StatusNotFound:
		return nil // already gone
	}
	return err
}
