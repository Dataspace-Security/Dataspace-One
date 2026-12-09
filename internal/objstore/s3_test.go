package objstore

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccessKey = "AKIATESTACCESSKEY"
	testSecret    = "super-secret-value-do-not-leak"
)

// fakeS3 is just enough of path-style S3 to exercise the client: PUT, GET, HEAD,
// DELETE and ListObjectsV2 with delimiter and continuation tokens.
type fakeS3 struct {
	mu      sync.Mutex
	objs    map[string]string
	badAuth int
	status  int // when non-zero, every request fails with this status
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+testAccessKey+"/") ||
		r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
		f.badAuth++
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = io.WriteString(w, "<Error><Code>InternalError</Code></Error>")
		return
	}
	const bucket = "/bkt"
	if r.URL.Path == bucket && r.Method == http.MethodGet {
		f.list(w, r)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, bucket+"/")
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		f.objs[key] = string(b)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		v, ok := f.objs[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(v)))
		w.Header().Set("Content-Type", "text/plain")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, v)
		}
	case http.MethodDelete:
		delete(f.objs, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeS3) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prefix, delim, token := q.Get("prefix"), q.Get("delimiter"), q.Get("continuation-token")
	max := 1000
	fmt.Sscan(q.Get("max-keys"), &max)

	names := map[string]bool{}
	for k := range f.objs {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if delim != "" {
			if i := strings.Index(rest, delim); i >= 0 {
				names[prefix+rest[:i+1]] = true
				continue
			}
		}
		names[k] = false // false = object, true = common prefix
	}
	// names holds both kinds; sort and page by name like S3 does.
	var sorted []string
	for n := range names {
		if token == "" || n > token {
			sorted = append(sorted, n)
		}
	}
	sort.Strings(sorted)
	truncated := len(sorted) > max
	if truncated {
		sorted = sorted[:max]
	}

	type content struct {
		Key          string
		Size         int
		LastModified string
	}
	type cp struct{ Prefix string }
	out := struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		Contents              []content
		CommonPrefixes        []cp
	}{IsTruncated: truncated}
	for _, n := range sorted {
		if names[n] {
			out.CommonPrefixes = append(out.CommonPrefixes, cp{n})
		} else {
			out.Contents = append(out.Contents, content{n, len(f.objs[n]), "2024-01-02T03:04:05.000Z"})
		}
	}
	if truncated {
		out.NextContinuationToken = sorted[len(sorted)-1]
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(out)
}

func newFakeS3Store(t *testing.T, prefix string) (Store, *fakeS3) {
	t.Helper()
	f := &fakeS3{objs: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s, err := NewS3(S3Config{
		Endpoint: srv.URL, Region: "us-east-1", Bucket: "bkt", Prefix: prefix,
		AccessKeyID: testAccessKey, SecretAccessKey: testSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, f
}

func TestS3RoundTrip(t *testing.T) {
	ctx := context.Background()
	s, f := newFakeS3Store(t, "pre")
	if err := s.Put(ctx, "dir/obj one.txt", strings.NewReader("hello"), PutOptions{ContentType: "text/plain"}); err != nil {
		t.Fatal(err)
	}
	// The prefix is prepended on the wire.
	if _, ok := f.objs["pre/dir/obj one.txt"]; !ok {
		t.Fatalf("object not stored under prefix: %v", f.objs)
	}
	if got := readAll(t, s, "dir/obj one.txt"); got != "hello" {
		t.Fatalf("got %q", got)
	}
	info, err := s.Head(ctx, "dir/obj one.txt")
	if err != nil || info.Size != 5 || info.ContentType != "text/plain" {
		t.Fatalf("head: %+v %v", info, err)
	}
	if err := s.Put(ctx, "empty", strings.NewReader(""), PutOptions{}); err != nil {
		t.Fatalf("empty put: %v", err)
	}
	if err := s.Delete(ctx, "dir/obj one.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(ctx, "dir/obj one.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Delete(ctx, "never-existed"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if f.badAuth != 0 {
		t.Fatalf("%d requests lacked a SigV4 Authorization / X-Amz-* headers", f.badAuth)
	}
}

func TestS3NotFound(t *testing.T) {
	s, _ := newFakeS3Store(t, "")
	if _, _, err := s.Get(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}
}

func TestS3ListPagingAndPrefixes(t *testing.T) {
	ctx := context.Background()
	s, _ := newFakeS3Store(t, "pre")
	for _, k := range []string{"d/a", "d/b", "d/sub/x", "d/z", "other"} {
		if err := s.Put(ctx, k, strings.NewReader("v"), PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.List(ctx, "d/", ListOptions{Delimiter: "/"})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range res.Objects {
		keys = append(keys, o.Key)
	}
	// Keys come back without the configured prefix.
	if strings.Join(keys, ",") != "d/a,d/b,d/z" || strings.Join(res.Prefixes, ",") != "d/sub/" {
		t.Fatalf("keys=%v prefixes=%v", keys, res.Prefixes)
	}
	if res.Objects[0].ModTime.IsZero() {
		t.Error("ModTime not parsed")
	}

	var all []string
	token := ""
	for i := 0; i < 10; i++ {
		page, err := s.List(ctx, "d/", ListOptions{Limit: 2, Token: token})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range page.Objects {
			all = append(all, o.Key)
		}
		if page.NextToken == "" {
			break
		}
		token = page.NextToken
	}
	if strings.Join(all, ",") != "d/a,d/b,d/sub/x,d/z" {
		t.Fatalf("paged: %v", all)
	}
}

func TestS3ServerErrorIsTransientAndLeaksNoSecrets(t *testing.T) {
	s, f := newFakeS3Store(t, "")
	f.status = http.StatusInternalServerError
	err := s.Put(context.Background(), "k", strings.NewReader("x"), PutOptions{})
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("want ErrTransient, got %v", err)
	}
	for _, secret := range []string{testSecret, testAccessKey} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error text leaks credential: %v", err)
		}
	}
}

func TestS3NetworkErrorIsTransientAndLeaksNoSecrets(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more
	s, err := NewS3(S3Config{Endpoint: url, Region: "r", Bucket: "bkt", AccessKeyID: testAccessKey, SecretAccessKey: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Head(context.Background(), "k")
	if !errors.Is(err, ErrTransient) || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("network error: %v", err)
	}
}

func TestS3PresignAndValidation(t *testing.T) {
	s, _ := newFakeS3Store(t, "pre")
	u, err := s.Presign(context.Background(), "a/b.txt", PresignGet, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u, "/bkt/pre/a/b.txt?") || !strings.Contains(u, "X-Amz-Signature=") || strings.Contains(u, testSecret) {
		t.Fatalf("presigned url: %s", u)
	}
	if _, err := s.Presign(context.Background(), "k", PresignGet, 8*24*time.Hour); err == nil {
		t.Error("ttl over 7 days accepted")
	}
	if _, err := s.Presign(context.Background(), "../k", PresignGet, time.Hour); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("bad key: %v", err)
	}
	if _, err := NewS3(S3Config{Bucket: "b", Region: "r"}); err == nil {
		t.Error("missing credentials accepted")
	}
}

func TestEnsureBucketCreatesAMissingBucketOnce(t *testing.T) {
	var puts int
	exists := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/b" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch r.Method {
		case http.MethodHead:
			if !exists {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPut:
			puts++
			exists = true
		}
	}))
	defer srv.Close()
	st, err := NewS3(S3Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "b", AccessKeyID: "id", SecretAccessKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := EnsureBucket(context.Background(), st); err != nil {
			t.Fatalf("EnsureBucket %d: %v", i, err)
		}
	}
	if puts != 1 {
		t.Fatalf("bucket created %d times, want once", puts)
	}
	fs, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureBucket(context.Background(), fs); err != nil {
		t.Fatalf("filesystem store: %v", err)
	}
}

func TestEnsureBucketAnswers(t *testing.T) {
	cases := []struct {
		name       string
		head, put  int
		putBody    string
		wantErr    bool
		wantPutHit bool
	}{
		{name: "cannot list but exists", head: http.StatusForbidden},
		{name: "already ours", head: http.StatusNotFound, put: http.StatusConflict, putBody: "<Code>BucketAlreadyOwnedByYou</Code>", wantPutHit: true},
		{name: "someone else's", head: http.StatusNotFound, put: http.StatusConflict, putBody: "<Code>BucketAlreadyExists</Code>", wantErr: true, wantPutHit: true},
		{name: "server error", head: http.StatusInternalServerError, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			put := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodHead:
					w.WriteHeader(c.head)
				case http.MethodPut:
					put = true
					w.WriteHeader(c.put)
					_, _ = w.Write([]byte(c.putBody))
				}
			}))
			defer srv.Close()
			st, err := NewS3(S3Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "b", AccessKeyID: "id", SecretAccessKey: "s"})
			if err != nil {
				t.Fatal(err)
			}
			err = EnsureBucket(context.Background(), st)
			if (err != nil) != c.wantErr || put != c.wantPutHit {
				t.Fatalf("err = %v, put = %v", err, put)
			}
		})
	}
}

// Outside us-east-1 the create names the region, as S3 requires.
func TestEnsureBucketNamesTheRegion(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
	}))
	defer srv.Close()
	st, err := NewS3(S3Config{Endpoint: srv.URL, Region: "ap-south-1", Bucket: "b", AccessKeyID: "id", SecretAccessKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureBucket(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "<LocationConstraint>ap-south-1</LocationConstraint>") {
		t.Fatalf("create body = %q", body)
	}
}
