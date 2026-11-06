package objstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AWS Signature Version 4, written against crypto/hmac and crypto/sha256 so the
// S3 backend adds no dependency. Only what S3 and S3-compatible stores need is
// here: header signing for ordinary requests and query-string signing for
// presigned URLs.

const (
	sigAlgorithm  = "AWS4-HMAC-SHA256"
	unsignedBody  = "UNSIGNED-PAYLOAD"
	emptyBodyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	amzDateLayout = "20060102T150405Z"
)

type creds struct {
	AccessKeyID     string
	SecretAccessKey string
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// signingKey derives the per-day, per-region, per-service key from the secret.
func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

// uriEncode percent-encodes everything except the RFC 3986 unreserved set. Go's
// own escaping leaves characters like ':' and '=' alone in a path, which SigV4
// does not, so the signer and the wire format must both use this function.
func uriEncode(s string, encodeSlash bool) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&15])
		}
	}
	return b.String()
}

// canonicalQuery is the sorted, SigV4-encoded query string. Callers must send
// exactly this string as the request's RawQuery.
func canonicalQuery(q url.Values) string {
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{uriEncode(k, true), uriEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func canonicalPath(u *url.URL) string {
	p := u.Path
	if p == "" {
		p = "/"
	}
	return uriEncode(p, false)
}

func trimHeaderValue(v string) string {
	return strings.Join(strings.Fields(v), " ")
}

// signRequest adds X-Amz-Date and Authorization (and, for service "s3",
// X-Amz-Content-Sha256) to req. The signed headers are host plus every x-amz-*
// header present. payloadHash is the hex SHA-256 of the body or UNSIGNED-PAYLOAD.
func signRequest(req *http.Request, payloadHash string, c creds, region, service string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format(amzDateLayout)
	date := amzDate[:8]

	req.Header.Set("X-Amz-Date", amzDate)
	if service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": host}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") {
			headers[lk] = trimHeaderValue(strings.Join(vs, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signedHeaders := strings.Join(names, ";")

	canonical := strings.Join([]string{
		req.Method,
		canonicalPath(req.URL),
		canonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := strings.Join([]string{sigAlgorithm, amzDate, scope, sha256Hex([]byte(canonical))}, "\n")
	sig := hex.EncodeToString(hmacSHA256(signingKey(c.SecretAccessKey, date, region, service), toSign))

	req.Header.Set("Authorization", sigAlgorithm+" Credential="+c.AccessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+sig)
}

// presignURL returns u with the signature carried in the query string, valid
// for ttl from now. Only the host header is signed, so the holder can fetch it
// with any client. The service is always s3.
func presignURL(method string, u *url.URL, c creds, region string, ttl time.Duration, now time.Time) string {
	now = now.UTC()
	amzDate := now.Format(amzDateLayout)
	date := amzDate[:8]
	scope := date + "/" + region + "/s3/aws4_request"

	q := u.Query()
	q.Set("X-Amz-Algorithm", sigAlgorithm)
	q.Set("X-Amz-Credential", c.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.FormatInt(int64(ttl/time.Second), 10))
	q.Set("X-Amz-SignedHeaders", "host")
	cq := canonicalQuery(q)

	canonical := strings.Join([]string{
		method,
		canonicalPath(u),
		cq,
		"host:" + u.Host + "\n",
		"host",
		unsignedBody,
	}, "\n")
	toSign := strings.Join([]string{sigAlgorithm, amzDate, scope, sha256Hex([]byte(canonical))}, "\n")
	sig := hex.EncodeToString(hmacSHA256(signingKey(c.SecretAccessKey, date, region, "s3"), toSign))

	out := *u
	out.RawPath = canonicalPath(u)
	out.RawQuery = cq + "&X-Amz-Signature=" + sig
	return out.String()
}
