package kms

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// AWSConfig describes one AWS KMS customer-managed key.
//
// No AWS SDK: the Encrypt/Decrypt JSON API is two POSTs of a 32-byte DEK, the
// same shape Vault Transit already covers, and an SDK would break the air-gap
// dep discipline this package exists to protect. SigV4 is implemented below.
type AWSConfig struct {
	Region          string
	KeyID           string // key id or ARN
	AccessKeyID     string
	SecretAccessKey string
	// AccessKeyFile / SecretKeyFile are reread every call, same reason Vault's
	// TokenFile is: a sidecar can rotate credentials without restarting us.
	AccessKeyFile string
	SecretKeyFile string
	SessionToken  string
	// SessionTokenFile is reread every call like the key files, so short-lived
	// STS credentials rotated by a sidecar keep working (R7).
	SessionTokenFile string
	// Endpoint overrides the regional host (httptest tests, LocalStack). Empty
	// means https://kms.<region>.amazonaws.com.
	Endpoint string
	Timeout  time.Duration
	Metrics  *metrics.Registry
}

// AWS wraps and unwraps data keys with AWS KMS Encrypt/Decrypt.
type AWS struct {
	cfg  AWSConfig
	http *http.Client
	host string
}

// NewAWS builds a client. It does not reach the network; call Check for that.
func NewAWS(cfg AWSConfig) (*AWS, error) {
	if cfg.Region == "" || cfg.KeyID == "" {
		return nil, errors.New("kms: aws region and key id are required")
	}
	if cfg.AccessKeyID == "" && cfg.AccessKeyFile == "" {
		return nil, errors.New("kms: aws access key id or access key file is required")
	}
	if cfg.SecretAccessKey == "" && cfg.SecretKeyFile == "" {
		return nil, errors.New("kms: aws secret access key or secret key file is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	host := strings.TrimRight(cfg.Endpoint, "/")
	if host == "" {
		host = "https://kms." + cfg.Region + ".amazonaws.com"
	}
	switch u, err := url.Parse(host); {
	case err != nil || u.Host == "":
		return nil, fmt.Errorf("kms: aws endpoint %q is not a URL", host)
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		// LocalStack and tests on this machine only (R7).
	default:
		return nil, fmt.Errorf("kms: aws endpoint %q must use https:// (http:// only for a loopback host)", host)
	}
	return &AWS{
		cfg:  cfg,
		host: host,
		http: &http.Client{
			Transport: breaker.Default.Transport("kms", &http.Transport{
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			}),
		},
	}, nil
}

// Name identifies the key. Never a secret.
func (a *AWS) Name() string {
	return fmt.Sprintf("aws-kms:%s/%s", a.cfg.Region, a.cfg.KeyID)
}

// Wrap encrypts a data key with KMS Encrypt.
func (a *AWS) Wrap(ctx context.Context, dek []byte) ([]byte, error) {
	var out struct {
		CiphertextBlob string `json:"CiphertextBlob"`
	}
	err := a.call(ctx, "TrentService.Encrypt", map[string]any{
		"KeyId":             a.cfg.KeyID,
		"Plaintext":         base64.StdEncoding.EncodeToString(dek),
		"EncryptionContext": awsEncryptionContext,
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.CiphertextBlob == "" {
		return nil, fmt.Errorf("%w: encrypt returned no ciphertext", ErrUnavailable)
	}
	// Store the AWS CiphertextBlob (base64) verbatim — same as Vault's
	// vault:v1:… marker: decryption needs the blob AWS issued, not a re-encode.
	return []byte(out.CiphertextBlob), nil
}

// Unwrap decrypts a data key with KMS Decrypt.
func (a *AWS) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	var out struct {
		Plaintext string `json:"Plaintext"`
	}
	// R7: pin the key and the encryption context, so a blob wrapped under
	// another key or for another purpose is refused by KMS.
	err := a.call(ctx, "TrentService.Decrypt", map[string]any{
		"CiphertextBlob":    string(wrapped),
		"KeyId":             a.cfg.KeyID,
		"EncryptionContext": awsEncryptionContext,
	}, &out)
	if err != nil && errors.Is(err, errAWSInvalidCiphertext) {
		// A blob wrapped before the context was added: same key, no context.
		err = a.call(ctx, "TrentService.Decrypt", map[string]any{
			"CiphertextBlob": string(wrapped),
			"KeyId":          a.cfg.KeyID,
		}, &out)
	}
	if err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt returned a malformed key", ErrUnavailable)
	}
	return dek, nil
}

// Check proves wrap then unwrap round-trips.
func (a *AWS) Check(ctx context.Context) error {
	probe := []byte("dataspace-dlp:kms-probe:v1:0000000000000000")[:32]
	wrapped, err := a.Wrap(ctx, probe)
	if err != nil {
		return err
	}
	back, err := a.Unwrap(ctx, wrapped)
	if err != nil {
		return err
	}
	if !bytes.Equal(probe, back) {
		return fmt.Errorf("%w: a value wrapped and unwrapped did not round trip", ErrUnavailable)
	}
	return nil
}

func (a *AWS) call(ctx context.Context, target string, body map[string]any, out any) error {
	var err error
	for attempt := range 2 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		start := time.Now()
		err = a.attempt(ctx, target, body, out)
		a.observe(targetOp(target), err, time.Since(start))
		if err == nil || !errors.Is(err, ErrUnavailable) {
			return err
		}
	}
	return err
}

func targetOp(target string) string {
	switch {
	case strings.HasSuffix(target, "Encrypt"):
		return "encrypt"
	case strings.HasSuffix(target, "Decrypt"):
		return "decrypt"
	default:
		return "other"
	}
}

func (a *AWS) attempt(parent context.Context, target string, body map[string]any, out any) error {
	ak, sk, token, err := a.creds()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(parent, a.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.host+"/", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	if err := signAWSV4(req, payload, ak, sk, token, a.cfg.Region, "kms", time.Now().UTC()); err != nil {
		return err
	}

	resp, err := a.http.Do(req)
	if err != nil {
		if parent.Err() != nil {
			return parent.Err()
		}
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("%w: reading response: %v", ErrUnavailable, err)
	}

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests, awsRetryable(raw):
		// R7: throttling and KMS-side transient errors are "try again", not denied.
		return fmt.Errorf("%w: %s returned %d: %s", ErrUnavailable, a.Name(), resp.StatusCode, awsError(raw))
	case awsErrorType(raw) == "InvalidCiphertextException":
		return fmt.Errorf("%w: %w: %s returned %d: %s", ErrDenied, errAWSInvalidCiphertext, a.Name(), resp.StatusCode, awsError(raw))
	default:
		return fmt.Errorf("%w: %s returned %d: %s", ErrDenied, a.Name(), resp.StatusCode, awsError(raw))
	}

	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: malformed response: %v", ErrUnavailable, err)
	}
	return nil
}

func (a *AWS) creds() (accessKey, secretKey, token string, err error) {
	token = a.cfg.SessionToken
	if a.cfg.SessionTokenFile != "" {
		raw, readErr := os.ReadFile(a.cfg.SessionTokenFile)
		if readErr != nil {
			return "", "", "", fmt.Errorf("%w: reading session token file: %v", ErrUnavailable, readErr)
		}
		token = strings.TrimSpace(string(raw))
	}
	accessKey = a.cfg.AccessKeyID
	if a.cfg.AccessKeyFile != "" {
		raw, readErr := os.ReadFile(a.cfg.AccessKeyFile)
		if readErr != nil {
			return "", "", "", fmt.Errorf("%w: reading access key file: %v", ErrUnavailable, readErr)
		}
		accessKey = strings.TrimSpace(string(raw))
		if accessKey == "" {
			return "", "", "", fmt.Errorf("%w: access key file is empty", ErrUnavailable)
		}
	}
	secretKey = a.cfg.SecretAccessKey
	if a.cfg.SecretKeyFile != "" {
		raw, readErr := os.ReadFile(a.cfg.SecretKeyFile)
		if readErr != nil {
			return "", "", "", fmt.Errorf("%w: reading secret key file: %v", ErrUnavailable, readErr)
		}
		secretKey = strings.TrimSpace(string(raw))
		if secretKey == "" {
			return "", "", "", fmt.Errorf("%w: secret key file is empty", ErrUnavailable)
		}
	}
	return accessKey, secretKey, token, nil
}

func awsError(raw []byte) string {
	var body struct {
		Message string `json:"message"`
		Msg     string `json:"Message"`
		Type    string `json:"__type"`
	}
	if err := json.Unmarshal(raw, &body); err == nil {
		msg := body.Message
		if msg == "" {
			msg = body.Msg
		}
		if msg != "" {
			return truncate(msg, 200)
		}
		if body.Type != "" {
			return truncate(body.Type, 200)
		}
	}
	return "no error message"
}

func (a *AWS) observe(op string, err error, took time.Duration) {
	if a.cfg.Metrics == nil {
		return
	}
	outcome := "ok"
	switch {
	case errors.Is(err, ErrDenied):
		outcome = "denied"
	case errors.Is(err, ErrUnavailable):
		outcome = "unavailable"
	case err != nil:
		outcome = "error"
	}
	labels := map[string]string{"operation": op, "outcome": outcome}
	a.cfg.Metrics.Counter(metrics.KMSRequests, "Key manager operations.", labels, 1)
	a.cfg.Metrics.Observe(metrics.KMSDuration, "Key manager round trip.",
		map[string]string{"operation": op}, took.Seconds())
}

// signAWSV4 attaches Signature Version 4 headers for a single POST.
func signAWSV4(req *http.Request, payload []byte, accessKey, secretKey, sessionToken, region, service string, now time.Time) error {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	payloadHash := sha256Hex(payload)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	canonicalHeaders := "content-type:" + req.Header.Get("Content-Type") + "\n" +
		"host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n" +
		"x-amz-target:" + req.Header.Get("X-Amz-Target") + "\n"
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target"
	if sessionToken != "" {
		canonicalHeaders += "x-amz-security-token:" + sessionToken + "\n"
		signedHeaders += ";x-amz-security-token"
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		"/",
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := awsSigningKey(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	req.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential="+accessKey+"/"+credentialScope+
			", SignedHeaders="+signedHeaders+
			", Signature="+signature)
	return nil
}

func awsSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// awsEncryptionContext is bound into every data key this deployment wraps.
var awsEncryptionContext = map[string]string{"dssone:purpose": "data-key"}

var errAWSInvalidCiphertext = errors.New("kms: aws invalid ciphertext")

func awsErrorType(raw []byte) string {
	var body struct {
		Type string `json:"__type"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	t := body.Type
	if i := strings.LastIndex(t, "#"); i >= 0 {
		t = t[i+1:]
	}
	return t
}

// awsRetryable names the 4xx error types AWS documents as transient.
func awsRetryable(raw []byte) bool {
	switch awsErrorType(raw) {
	case "ThrottlingException", "LimitExceededException", "KMSInternalException",
		"DependencyTimeoutException", "RequestLimitExceeded":
		return true
	}
	return false
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
