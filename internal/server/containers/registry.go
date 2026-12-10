package containers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/awssig"
)

// Registry providers. All of them speak the Docker Registry HTTP API v2 /
// OCI distribution API; they differ only in how a pull credential is had.
const (
	ProviderGeneric = "generic" // any v2 registry, Docker Hub included
	ProviderGHCR    = "ghcr"    // user name + personal access token (read:packages)
	ProviderECR     = "ecr"     // AWS access key id + secret; the ECR token is fetched per read
	ProviderACR     = "acr"     // token or service principal user name + password
	ProviderHarbor  = "harbor"  // robot account name + secret
)

// ValidProvider reports whether p is one of the providers.
func ValidProvider(p string) bool {
	switch p {
	case ProviderGeneric, ProviderGHCR, ProviderECR, ProviderACR, ProviderHarbor:
		return true
	}
	return false
}

var (
	repoRE   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ecrHost  = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?$`)
)

// ValidRepository, ValidTag and ValidDigest check names before they are put
// in a request path.
func ValidRepository(s string) bool { return len(s) <= 255 && repoRE.MatchString(s) }
func ValidTag(s string) bool        { return tagRE.MatchString(s) }
func ValidDigest(s string) bool     { return digestRE.MatchString(s) }

// Media types read.
const (
	MediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	MediaDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	MediaOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	MediaOCIIndex       = "application/vnd.oci.image.index.v1+json"
)

var manifestAccept = strings.Join([]string{MediaOCIIndex, MediaDockerList, MediaOCIManifest, MediaDockerManifest}, ", ")

// Credentials are a registry's pull credentials, opened from their sealed
// form only for the length of a read.
type Credentials struct {
	Provider string
	Username string
	Secret   string
}

// Client reads one registry. It makes GET and HEAD requests only: there is
// no push, delete or tag call in this type.
type Client struct {
	// Base is the registry's https origin, e.g. https://ghcr.io.
	Base  string
	Creds Credentials
	HTTP  *http.Client
	Now   func() time.Time
	// ECREndpoint overrides https://api.ecr.<region>.amazonaws.com (tests).
	ECREndpoint string

	mu     sync.Mutex
	tokens map[string]string // scope -> bearer token
	basic  string            // user:password for Basic, once known
}

const (
	maxManifest = 4 << 20
	maxToken    = 64 << 10
	maxLayers   = 128
	// MaxLayerBytes bounds one layer's compressed size as its descriptor
	// states it (and as read).
	MaxLayerBytes = 4 << 30
)

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// CheckBase validates a registry origin: https, a host, nothing else.
func CheckBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errors.New("containers: the registry address must be https://host with no path")
	}
	return "https://" + u.Host, nil
}

// RedirectPolicy is the CheckRedirect for registry clients: blob downloads
// are commonly redirected to object storage, so up to three https redirects
// are followed. Go drops the Authorization header when the host changes.
func RedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("containers: too many redirects")
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != via[0].URL.Scheme {
		return errors.New("containers: refusing a redirect away from https")
	}
	return nil
}

// do sends one request with the registry's credentials, answering a Bearer
// challenge once. scope is the token scope for a repository read.
func (c *Client) do(ctx context.Context, method, p string, accept, scope string) (*http.Response, error) {
	if err := c.ensureBasic(ctx); err != nil {
		return nil, err
	}
	send := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, c.Base+p, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		c.mu.Lock()
		tok, basic := c.tokens[scope], c.basic
		c.mu.Unlock()
		switch {
		case tok != "":
			req.Header.Set("Authorization", "Bearer "+tok)
		case basic != "":
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(basic)))
		}
		resp, err := c.client().Do(req)
		if err != nil {
			return nil, fmt.Errorf("containers: request failed: %w", scrub(err))
		}
		return resp, nil
	}
	resp, err := send()
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	resp.Body.Close()
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return nil, errors.New("containers: the registry refused the credentials")
	}
	if err := c.fetchToken(ctx, challenge, scope); err != nil {
		return nil, err
	}
	resp, err = send()
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, errors.New("containers: the registry refused the token it issued")
	}
	return resp, err
}

// ensureBasic sets the Basic credential: the stored user name and secret,
// or for ECR a fresh authorization token from the ECR API.
func (c *Client) ensureBasic(ctx context.Context) error {
	c.mu.Lock()
	have := c.basic != ""
	c.mu.Unlock()
	if have || c.Creds.Secret == "" {
		return nil
	}
	basic := c.Creds.Username + ":" + c.Creds.Secret
	if c.Creds.Provider == ProviderECR {
		var err error
		if basic, err = c.ecrToken(ctx); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.basic = basic
	c.mu.Unlock()
	return nil
}

// ecrToken calls ECR GetAuthorizationToken with the access key and returns
// "AWS:<password>". The credential needs ecr:GetAuthorizationToken and the
// pull actions (ecr:BatchGetImage, ecr:GetDownloadUrlForLayer).
func (c *Client) ecrToken(ctx context.Context) (string, error) {
	u, _ := url.Parse(c.Base)
	m := ecrHost.FindStringSubmatch(u.Hostname())
	endpoint := c.ECREndpoint
	region := "us-east-1"
	if m != nil {
		region = m[1]
	}
	if endpoint == "" {
		if m == nil {
			return "", errors.New("containers: an ECR registry address is <account>.dkr.ecr.<region>.amazonaws.com")
		}
		endpoint = "https://api.ecr." + region + ".amazonaws.com"
	}
	body := []byte("{}")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	awssig.Sign(req, body, c.Creds.Username, c.Creds.Secret, region, "ecr", c.now())
	resp, err := c.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("containers: ECR token request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("containers: ECR answered %s to the token request", resp.Status)
	}
	var out struct {
		AuthorizationData []struct {
			AuthorizationToken string `json:"authorizationToken"`
		} `json:"authorizationData"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxToken)).Decode(&out); err != nil || len(out.AuthorizationData) == 0 {
		return "", errors.New("containers: ECR's token answer was not readable")
	}
	raw, err := base64.StdEncoding.DecodeString(out.AuthorizationData[0].AuthorizationToken)
	if err != nil || !strings.HasPrefix(string(raw), "AWS:") {
		return "", errors.New("containers: ECR's token answer was not readable")
	}
	return string(raw), nil
}

// fetchToken answers a Bearer challenge (realm, service, scope) at the realm,
// with Basic credentials when there are any, and caches the token for scope.
// The realm must be https (or the registry's own scheme, for tests).
func (c *Client) fetchToken(ctx context.Context, challenge, scope string) error {
	params := parseChallenge(challenge[len("bearer "):])
	realm, err := url.Parse(params["realm"])
	base, _ := url.Parse(c.Base)
	if err != nil || realm.Host == "" || (realm.Scheme != "https" && realm.Scheme != base.Scheme) {
		return errors.New("containers: the registry's token service address is not https")
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if scope != "" {
		q.Set("scope", scope)
	} else if s := params["scope"]; s != "" {
		q.Set("scope", s)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	c.mu.Lock()
	basic := c.basic
	c.mu.Unlock()
	if basic != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(basic)))
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("containers: token request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("containers: the token service answered %s", resp.Status)
	}
	var out struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxToken)).Decode(&out); err != nil {
		return errors.New("containers: the token answer was not readable")
	}
	tok := out.Token
	if tok == "" {
		tok = out.AccessToken
	}
	if tok == "" {
		return errors.New("containers: the token service issued no token")
	}
	c.mu.Lock()
	if c.tokens == nil {
		c.tokens = map[string]string{}
	}
	c.tokens[scope] = tok
	c.mu.Unlock()
	return nil
}

func parseChallenge(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		var v string
		if strings.HasPrefix(rest, `"`) {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				break
			}
			v, s = rest[1:1+end], rest[2+end:]
		} else {
			v, s, _ = strings.Cut(rest, ",")
		}
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out
}

func pullScope(repo string) string { return "repository:" + repo + ":pull" }

// Catalog lists the registry's repositories (GET /v2/_catalog), up to max.
// Registries that do not offer the catalogue (Docker Hub, GHCR) answer an
// error; the connection then names its repositories.
func (c *Client) Catalog(ctx context.Context, max int) ([]string, error) {
	var out []string
	last := ""
	for page := 0; page < 100 && len(out) < max; page++ {
		p := "/v2/_catalog?n=100"
		if last != "" {
			p += "&last=" + url.QueryEscape(last)
		}
		var body struct {
			Repositories []string `json:"repositories"`
		}
		if err := c.getJSON(ctx, p, "registry:catalog:*", &body); err != nil {
			return nil, err
		}
		for _, r := range body.Repositories {
			if ValidRepository(r) {
				out = append(out, r)
			}
		}
		if len(body.Repositories) < 100 {
			break
		}
		last = body.Repositories[len(body.Repositories)-1]
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Tags lists a repository's tags, up to max.
func (c *Client) Tags(ctx context.Context, repo string, max int) ([]string, error) {
	if !ValidRepository(repo) {
		return nil, errors.New("containers: not a repository name")
	}
	var out []string
	last := ""
	for page := 0; page < 50 && len(out) < max; page++ {
		p := "/v2/" + repo + "/tags/list?n=100"
		if last != "" {
			p += "&last=" + url.QueryEscape(last)
		}
		var body struct {
			Tags []string `json:"tags"`
		}
		if err := c.getJSON(ctx, p, pullScope(repo), &body); err != nil {
			return nil, err
		}
		for _, t := range body.Tags {
			if ValidTag(t) {
				out = append(out, t)
			}
		}
		if len(body.Tags) < 100 {
			break
		}
		last = body.Tags[len(body.Tags)-1]
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

func (c *Client) getJSON(ctx context.Context, p, scope string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, p, "application/json", scope)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("containers: the registry answered %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxManifest)).Decode(out); err != nil {
		return errors.New("containers: the registry's answer was not readable")
	}
	return nil
}

// ErrNotFound is a manifest or tag the registry does not have.
var ErrNotFound = errors.New("containers: not found")

// Manifest fetches a manifest by tag or digest and returns its bytes, media
// type and digest. A manifest fetched by digest must hash to that digest.
func (c *Client) Manifest(ctx context.Context, repo, ref string) ([]byte, string, string, error) {
	if !ValidRepository(repo) || !(ValidTag(ref) || ValidDigest(ref)) {
		return nil, "", "", errors.New("containers: not a repository and tag or digest")
	}
	resp, err := c.do(ctx, http.MethodGet, "/v2/"+repo+"/manifests/"+ref, manifestAccept, pullScope(repo))
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", "", ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("containers: the registry answered %s for a manifest", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, "", "", err
	}
	if len(body) > maxManifest {
		return nil, "", "", errors.New("containers: a manifest larger than 4 MB")
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if ValidDigest(ref) && ref != digest {
		return nil, "", "", errors.New("containers: the manifest does not match its digest")
	}
	mt := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	var probe struct {
		MediaType string `json:"mediaType"`
	}
	if json.Unmarshal(body, &probe) == nil && probe.MediaType != "" {
		mt = probe.MediaType
	}
	return body, mt, digest, nil
}

// Blob opens a blob. The reader checks the bytes against the digest when it
// reaches the end and fails the read if they differ.
func (c *Client) Blob(ctx context.Context, repo, digest string, limit int64) (io.ReadCloser, error) {
	if !ValidRepository(repo) || !ValidDigest(digest) {
		return nil, errors.New("containers: not a repository and digest")
	}
	resp, err := c.do(ctx, http.MethodGet, "/v2/"+repo+"/blobs/"+digest, "", pullScope(repo))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("containers: the registry answered %s for a blob", resp.Status)
	}
	return &verifiedReader{rc: resp.Body, r: io.LimitReader(resp.Body, limit+1), h: sha256.New(), want: digest, limit: limit}, nil
}

type verifiedReader struct {
	rc    io.ReadCloser
	r     io.Reader
	h     hash.Hash
	want  string
	n     int64
	limit int64
}

func (v *verifiedReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	v.h.Write(p[:n])
	v.n += int64(n)
	if v.n > v.limit {
		return n, errors.New("containers: a blob larger than its limit")
	}
	if err == io.EOF && "sha256:"+hex.EncodeToString(v.h.Sum(nil)) != v.want {
		return n, errors.New("containers: a blob does not match its digest")
	}
	return n, err
}

func (v *verifiedReader) Close() error { return v.rc.Close() }

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform,omitempty"`
}

type manifestDoc struct {
	MediaType   string            `json:"mediaType"`
	Config      Descriptor        `json:"config"`
	Layers      []Descriptor      `json:"layers"`
	Manifests   []Descriptor      `json:"manifests"`
	Annotations map[string]string `json:"annotations"`
}

// Image is one resolved image: the digest a tag points at (an index for a
// multi-platform image), and the platform manifest read for linux/amd64 (or
// the first linux platform).
type Image struct {
	Repository     string            `json:"repository"`
	Digest         string            `json:"digest"`
	PlatformDigest string            `json:"platform_digest"`
	Platform       string            `json:"platform,omitempty"`
	Created        *time.Time        `json:"created,omitempty"`
	BaseName       string            `json:"base_name,omitempty"`
	BaseDigest     string            `json:"base_digest,omitempty"`
	Layers         []Descriptor      `json:"-"`
	Labels         map[string]string `json:"-"`
}

// Resolve reads the manifest at ref and, for an index, the platform manifest
// and its config.
func (c *Client) Resolve(ctx context.Context, repo, ref string) (Image, error) {
	body, mt, digest, err := c.Manifest(ctx, repo, ref)
	if err != nil {
		return Image{}, err
	}
	img := Image{Repository: repo, Digest: digest, PlatformDigest: digest}
	var doc manifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return Image{}, errors.New("containers: a manifest that is not JSON")
	}
	if mt == MediaOCIIndex || mt == MediaDockerList || (len(doc.Manifests) > 0 && len(doc.Layers) == 0) {
		var pick *Descriptor
		for i := range doc.Manifests {
			d := &doc.Manifests[i]
			if d.Platform == nil || d.Platform.OS != "linux" || !ValidDigest(d.Digest) {
				continue
			}
			if d.Platform.Architecture == "amd64" {
				pick = d
				break
			}
			if pick == nil {
				pick = d
			}
		}
		if pick == nil {
			return Image{}, errors.New("containers: the image index has no linux platform")
		}
		img.Platform = "linux/" + pick.Platform.Architecture
		body, _, _, err = c.Manifest(ctx, repo, pick.Digest)
		if err != nil {
			return Image{}, err
		}
		img.PlatformDigest = pick.Digest
		ann := doc.Annotations
		doc = manifestDoc{}
		if err := json.Unmarshal(body, &doc); err != nil {
			return Image{}, errors.New("containers: a manifest that is not JSON")
		}
		if doc.Annotations == nil {
			doc.Annotations = ann
		}
	}
	if len(doc.Layers) > maxLayers {
		return Image{}, errors.New("containers: an image with more than 128 layers")
	}
	img.Layers = doc.Layers
	img.BaseName = doc.Annotations["org.opencontainers.image.base.name"]
	img.BaseDigest = doc.Annotations["org.opencontainers.image.base.digest"]
	if ValidDigest(doc.Config.Digest) && doc.Config.Size <= maxManifest {
		rc, err := c.Blob(ctx, repo, doc.Config.Digest, maxManifest)
		if err == nil {
			var cfg struct {
				Created      *time.Time `json:"created"`
				OS           string     `json:"os"`
				Architecture string     `json:"architecture"`
				Config       struct {
					Labels map[string]string `json:"Labels"`
				} `json:"config"`
			}
			if json.NewDecoder(rc).Decode(&cfg) == nil {
				img.Created = cfg.Created
				img.Labels = cfg.Config.Labels
				if img.Platform == "" && cfg.OS != "" {
					img.Platform = cfg.OS + "/" + cfg.Architecture
				}
				if img.BaseName == "" {
					img.BaseName = cfg.Config.Labels["org.opencontainers.image.base.name"]
				}
				if img.BaseDigest == "" {
					img.BaseDigest = cfg.Config.Labels["org.opencontainers.image.base.digest"]
				}
			}
			rc.Close()
		}
	}
	return img, nil
}

// ScanPackages streams every layer of img, lowest first, and reads the
// package databases from the merged result. Nothing is executed: layers are
// tar archives read for a handful of file paths.
func (c *Client) ScanPackages(ctx context.Context, img Image) (Inventory, error) {
	fs := NewFilesystem()
	var notes []string
	for _, l := range img.Layers {
		if !ValidDigest(l.Digest) {
			return Inventory{}, errors.New("containers: a layer with a malformed digest")
		}
		if l.Size > MaxLayerBytes {
			return Inventory{}, errors.New("containers: a layer larger than 4 GB")
		}
		if strings.Contains(l.MediaType, "zstd") {
			notes = append(notes, "a zstd-compressed layer was not read")
			continue
		}
		rc, err := c.Blob(ctx, img.Repository, l.Digest, MaxLayerBytes)
		if err != nil {
			return Inventory{}, err
		}
		err = fs.ApplyLayer(rc)
		if err == nil {
			// Drain the rest so the digest check runs over the whole blob.
			_, err = io.Copy(io.Discard, rc)
		}
		rc.Close()
		if err != nil {
			return Inventory{}, err
		}
	}
	inv := fs.Inventory()
	inv.Notes = append(notes, inv.Notes...)
	return inv, nil
}

// scrub drops the URL from a transport error, which can carry a token.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
