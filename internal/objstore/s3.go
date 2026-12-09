package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrTransient wraps failures worth retrying: a 5xx answer, a 429, or a network
// error. Callers test it with errors.Is and back off; every other error from
// this package is final for that request.
var ErrTransient = errors.New("objstore: transient failure")

// maxErrBody bounds how much of an error response is read. The body is only
// used to name the S3 error code, and an unbounded read of a hostile or broken
// endpoint's reply is a memory hazard.
const maxErrBody = 4 << 10

// maxPresignTTL is the SigV4 ceiling of seven days.
const maxPresignTTL = 7 * 24 * time.Hour

// S3Config configures the S3-compatible backend.
//
// With Endpoint set (MinIO, Ceph, any private store) requests are path-style,
// https://endpoint/bucket/key, because such stores rarely have wildcard DNS.
// With Endpoint empty the AWS regional endpoint is used, virtual-hosted style
// unless PathStyle is set.
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	PathStyle       bool
	AccessKeyID     string
	SecretAccessKey string
	HTTPClient      *http.Client
}

type s3Store struct {
	client    *http.Client
	base      *url.URL
	bucket    string
	prefix    string // "" or ends in "/"
	region    string
	pathStyle bool
	creds     creds
	now       func() time.Time
}

var _ Store = (*s3Store)(nil)

// NewS3 returns an S3-compatible Store. It makes no network call.
func NewS3(cfg S3Config) (Store, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("objstore: s3 bucket is empty")
	}
	if cfg.Region == "" {
		return nil, errors.New("objstore: s3 region is empty")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("objstore: s3 credentials are empty")
	}
	endpoint := cfg.Endpoint
	pathStyle := cfg.PathStyle || endpoint != ""
	if endpoint == "" {
		endpoint = "https://s3." + cfg.Region + ".amazonaws.com"
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	base, err := url.Parse(endpoint)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, errors.New("objstore: s3 endpoint is not a valid http(s) URL")
	}
	prefix := strings.TrimLeft(cfg.Prefix, "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	return &s3Store{
		client:    client,
		base:      base,
		bucket:    cfg.Bucket,
		prefix:    prefix,
		region:    cfg.Region,
		pathStyle: pathStyle,
		creds:     creds{AccessKeyID: cfg.AccessKeyID, SecretAccessKey: cfg.SecretAccessKey},
		now:       time.Now,
	}, nil
}

// url builds the request URL for a full (prefix-included) key; an empty key
// addresses the bucket itself, for listing. The encoded path is stored in
// RawPath so the bytes on the wire are the bytes that were signed.
func (s *s3Store) url(fullKey string) *url.URL {
	u := *s.base
	basePath := strings.TrimRight(s.base.Path, "/")
	var p string
	if s.pathStyle {
		p = basePath + "/" + s.bucket
		if fullKey != "" {
			p += "/" + fullKey
		}
	} else {
		u.Host = s.bucket + "." + s.base.Host
		p = basePath + "/" + fullKey
	}
	u.Path = p
	u.RawPath = uriEncode(p, false)
	u.RawQuery = ""
	return &u
}

// do signs and sends one request. payloadHash is the hex SHA-256 of the body or
// UNSIGNED-PAYLOAD.
func (s *s3Store) do(ctx context.Context, method string, u *url.URL, body io.Reader, size int64, payloadHash, contentType string) (*http.Response, error) {
	u.RawQuery = canonicalQuery(u.Query())
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("objstore: build request: %w", err)
	}
	if body != nil {
		req.ContentLength = size
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	signRequest(req, payloadHash, s.creds, s.region, "s3", s.now())
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("objstore: s3 %s: %w: %w", method, ErrTransient, err)
	}
	return resp, nil
}

// s3Error is the subset of S3's XML error body that names the failure.
type s3Error struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

// statusError converts a non-success response into an error and closes it. 404
// is ErrNotFound; 5xx and 429 wrap ErrTransient. Only the status and S3's error
// code are included: never request headers, which carry the credential scope.
func statusError(method string, resp *http.Response) error {
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	var e s3Error
	_ = xml.Unmarshal(raw, &e)
	detail := e.Code
	if detail == "" {
		detail = http.StatusText(resp.StatusCode)
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("objstore: s3 %s: %w: status %d %s", method, ErrTransient, resp.StatusCode, detail)
	}
	return fmt.Errorf("objstore: s3 %s: status %d %s", method, resp.StatusCode, detail)
}

func infoFromHeaders(key string, h http.Header, size int64) ObjectInfo {
	info := ObjectInfo{Key: key, Size: size, ContentType: h.Get("Content-Type")}
	if lm := h.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			info.ModTime = t
		}
	}
	return info
}

// Put buffers the body first. S3 refuses a chunked upload (it needs
// Content-Length up front) and an io.Reader does not know its length; the
// buffer also yields the SHA-256 that plain-http endpoints require. Over
// https the payload is sent UNSIGNED-PAYLOAD and TLS provides integrity.
func (s *s3Store) Put(ctx context.Context, key string, r io.Reader, opts PutOptions) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	// Buffered in memory, not on disk: the production image is FROM scratch
	// and runs as a non-root user, so there is no writable temp directory.
	buf, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("objstore: buffer: %w", err)
	}
	size := int64(len(buf))
	payload := unsignedBody
	if s.base.Scheme != "https" {
		sum := sha256.Sum256(buf)
		payload = hex.EncodeToString(sum[:])
	}
	var body io.Reader = bytes.NewReader(buf)
	if size == 0 {
		// An empty reader body may be sent as "unknown length" by net/http;
		// nil with ContentLength 0 is the unambiguous empty upload.
		body = nil
		if s.base.Scheme != "https" {
			payload = emptyBodyHash
		}
	}
	resp, err := s.do(ctx, http.MethodPut, s.url(s.prefix+key), body, size, payload, opts.ContentType)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return statusError("PUT", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrBody))
	return resp.Body.Close()
}

func (s *s3Store) Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if err := ValidateKey(key); err != nil {
		return nil, ObjectInfo{}, err
	}
	resp, err := s.do(ctx, http.MethodGet, s.url(s.prefix+key), nil, 0, emptyBodyHash, "")
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, ObjectInfo{}, statusError("GET", resp)
	}
	return resp.Body, infoFromHeaders(key, resp.Header, resp.ContentLength), nil
}

func (s *s3Store) Head(ctx context.Context, key string) (ObjectInfo, error) {
	if err := ValidateKey(key); err != nil {
		return ObjectInfo{}, err
	}
	resp, err := s.do(ctx, http.MethodHead, s.url(s.prefix+key), nil, 0, emptyBodyHash, "")
	if err != nil {
		return ObjectInfo{}, err
	}
	if resp.StatusCode/100 != 2 {
		return ObjectInfo{}, statusError("HEAD", resp)
	}
	defer resp.Body.Close()
	return infoFromHeaders(key, resp.Header, resp.ContentLength), nil
}

// Delete is idempotent; see Store. S3 answers 204 for a missing key, and some
// compatible stores answer 404, which is treated the same.
func (s *s3Store) Delete(ctx context.Context, key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	resp, err := s.do(ctx, http.MethodDelete, s.url(s.prefix+key), nil, 0, emptyBodyHash, "")
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		if err := statusError("DELETE", resp); !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrBody))
	return resp.Body.Close()
}

type listBucketResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
	CommonPrefixes []struct {
		Prefix string `xml:"Prefix"`
	} `xml:"CommonPrefixes"`
}

func (s *s3Store) List(ctx context.Context, prefix string, opts ListOptions) (ListResult, error) {
	if err := validatePrefix(prefix); err != nil {
		return ListResult{}, err
	}
	limit := opts.Limit
	if limit <= 0 || limit > defaultListLimit {
		limit = defaultListLimit
	}
	u := s.url("")
	q := url.Values{}
	q.Set("list-type", "2")
	q.Set("prefix", s.prefix+prefix)
	q.Set("max-keys", strconv.Itoa(limit))
	if opts.Delimiter != "" {
		q.Set("delimiter", opts.Delimiter)
	}
	if opts.Token != "" {
		q.Set("continuation-token", opts.Token)
	}
	u.RawQuery = q.Encode()

	resp, err := s.do(ctx, http.MethodGet, u, nil, 0, emptyBodyHash, "")
	if err != nil {
		return ListResult{}, err
	}
	if resp.StatusCode/100 != 2 {
		return ListResult{}, statusError("LIST", resp)
	}
	defer resp.Body.Close()
	// A listing page is at most max-keys entries; the bound stops a broken
	// endpoint streaming forever into the decoder.
	var out listBucketResult
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out); err != nil {
		return ListResult{}, fmt.Errorf("objstore: s3 LIST: decode response: %w", err)
	}

	var res ListResult
	for _, c := range out.Contents {
		if !strings.HasPrefix(c.Key, s.prefix) {
			continue
		}
		info := ObjectInfo{Key: strings.TrimPrefix(c.Key, s.prefix), Size: c.Size}
		if t, err := time.Parse(time.RFC3339, c.LastModified); err == nil {
			info.ModTime = t
		}
		res.Objects = append(res.Objects, info)
	}
	for _, cp := range out.CommonPrefixes {
		if !strings.HasPrefix(cp.Prefix, s.prefix) {
			continue
		}
		res.Prefixes = append(res.Prefixes, strings.TrimPrefix(cp.Prefix, s.prefix))
	}
	if out.IsTruncated {
		res.NextToken = out.NextContinuationToken
	}
	return res, nil
}

func (s *s3Store) Presign(_ context.Context, key string, op PresignOp, ttl time.Duration) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	if op != PresignGet && op != PresignPut {
		return "", fmt.Errorf("objstore: unsupported presign operation %q", op)
	}
	if ttl < time.Second || ttl > maxPresignTTL {
		return "", errors.New("objstore: presign ttl must be between 1 second and 7 days")
	}
	return presignURL(string(op), s.url(s.prefix+key), s.creds, s.region, ttl, s.now()), nil
}

// EnsureBucket creates the store's bucket when it does not exist yet, for a
// self-hosted S3-compatible service (RustFS, MinIO, Garage) handed over with no
// bucket in it. It is a no-op for any backend but S3 and for a bucket that is
// already there. A 403 on the check means the bucket exists but these
// credentials may not list it, which is not this function's business; a
// bucket that exists under another owner is an error, since nothing could be
// written to it.
func EnsureBucket(ctx context.Context, st Store) error {
	s, ok := st.(*s3Store)
	if !ok {
		return nil
	}
	resp, err := s.do(ctx, http.MethodHead, s.url(""), nil, 0, emptyBodyHash, "")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrBody))
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 2, resp.StatusCode == http.StatusForbidden:
		return nil
	case resp.StatusCode != http.StatusNotFound:
		return fmt.Errorf("objstore: check bucket %q: HTTP %d", s.bucket, resp.StatusCode)
	}
	// Outside us-east-1, S3 wants the region named in the request body.
	var body []byte
	if s.region != "" && s.region != "us-east-1" {
		body = []byte(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>` +
			s.region + `</LocationConstraint></CreateBucketConfiguration>`)
	}
	sum := sha256.Sum256(body)
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	resp, err = s.do(ctx, http.MethodPut, s.url(""), reader, int64(len(body)), hex.EncodeToString(sum[:]), "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrBody))
		return nil
	}
	if resp.StatusCode == http.StatusConflict {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
		// Created meanwhile by another replica, or already ours: fine. Taken
		// by someone else (BucketAlreadyExists): not.
		if bytes.Contains(raw, []byte("BucketAlreadyOwnedByYou")) {
			return nil
		}
		return fmt.Errorf("objstore: bucket %q exists and belongs to someone else", s.bucket)
	}
	return statusError("PUT bucket", resp)
}
