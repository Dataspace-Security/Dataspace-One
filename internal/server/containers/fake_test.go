package containers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeRegistry is a Docker Registry v2 server with token auth: every /v2/
// request needs a Bearer token from /token, which needs Basic user:pass.
type fakeRegistry struct {
	t         *testing.T
	srv       *httptest.Server
	mu        sync.Mutex
	blobs     map[string][]byte
	manifests map[string][]byte // repo + "@" + ref -> body
	types     map[string]string
	catalog   []string
	tags      map[string][]string
	requests  []string
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	f := &fakeRegistry{t: t, blobs: map[string][]byte{}, manifests: map[string][]byte{}, types: map[string]string{},
		tags: map[string][]string{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) client() *Client {
	return &Client{Base: f.srv.URL, Creds: Credentials{Provider: ProviderGeneric, Username: "robot", Secret: "s3cret"},
		HTTP: f.srv.Client()}
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		f.t.Errorf("registry got %s %s", r.Method, r.URL.Path)
		w.WriteHeader(405)
		return
	}
	if r.URL.Path == "/token" {
		u, p, ok := r.BasicAuth()
		if !ok || u != "robot" || p != "s3cret" {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"token": "tok-" + r.URL.Query().Get("scope")})
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-") {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="fake"`, f.srv.URL))
		w.WriteHeader(401)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v2/")
	switch {
	case path == "_catalog":
		json.NewEncoder(w).Encode(map[string]any{"repositories": f.catalog})
	case strings.HasSuffix(path, "/tags/list"):
		repo := strings.TrimSuffix(path, "/tags/list")
		json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": f.tags[repo]})
	case strings.Contains(path, "/manifests/"):
		i := strings.Index(path, "/manifests/")
		key := path[:i] + "@" + path[i+len("/manifests/"):]
		body, ok := f.manifests[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", f.types[key])
		w.Write(body)
	case strings.Contains(path, "/blobs/"):
		d := path[strings.Index(path, "/blobs/")+len("/blobs/"):]
		b, ok := f.blobs[d]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write(b)
	default:
		w.WriteHeader(404)
	}
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func (f *fakeRegistry) blob(b []byte) Descriptor {
	d := digestOf(b)
	f.blobs[d] = b
	return Descriptor{Digest: d, Size: int64(len(b)), MediaType: "application/vnd.oci.image.layer.v1.tar+gzip"}
}

func (f *fakeRegistry) manifest(repo, ref, mediaType string, doc any) string {
	b, _ := json.Marshal(doc)
	d := digestOf(b)
	for _, k := range []string{repo + "@" + d, repo + "@" + ref} {
		f.manifests[k] = b
		f.types[k] = mediaType
	}
	return d
}

// pushImage stores a one-platform image behind an index, with layers made
// from files, and returns the index digest.
func (f *fakeRegistry) pushImage(t *testing.T, repo, tag, created string, layers ...map[string]string) string {
	var descs []Descriptor
	for _, files := range layers {
		descs = append(descs, f.blob(tarGz(t, files)))
	}
	cfg := f.blob([]byte(`{"created":"` + created + `","os":"linux","architecture":"amd64","config":{"Labels":{"org.opencontainers.image.base.name":"docker.io/library/debian:12"}}}`))
	cfg.MediaType = "application/vnd.oci.image.config.v1+json"
	mdig := f.manifest(repo, "", MediaOCIManifest, map[string]any{"schemaVersion": 2, "mediaType": MediaOCIManifest, "config": cfg, "layers": descs})
	return f.manifest(repo, tag, MediaOCIIndex, map[string]any{"schemaVersion": 2, "mediaType": MediaOCIIndex,
		"manifests": []map[string]any{
			{"mediaType": MediaOCIManifest, "digest": "sha256:" + strings.Repeat("0", 64), "size": 1, "platform": map[string]string{"os": "windows", "architecture": "amd64"}},
			{"mediaType": MediaOCIManifest, "digest": mdig, "size": 1, "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		}})
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}
