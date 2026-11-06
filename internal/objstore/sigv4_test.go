package objstore

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The "get-vanilla" vector from the AWS Signature Version 4 test suite.
func TestSignRequestGetVanilla(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	c := creds{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	signRequest(req, emptyBodyHash, c, "us-east-1", "service", now)

	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization\n got: %s\nwant: %s", got, want)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Fatalf("X-Amz-Date = %q", got)
	}
}

// The presigned-URL example from the AWS S3 documentation (GET /test.txt,
// 24-hour expiry, fixed time).
func TestPresignAWSExample(t *testing.T) {
	u, err := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	c := creds{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	got := presignURL(http.MethodGet, u, c, "us-east-1", 86400*time.Second, now)

	const sig = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if !strings.HasSuffix(got, "&X-Amz-Signature="+sig) {
		t.Fatalf("signature mismatch: %s", got)
	}
	for _, part := range []string{
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request",
		"X-Amz-Date=20130524T000000Z",
		"X-Amz-Expires=86400",
		"X-Amz-SignedHeaders=host",
	} {
		if !strings.Contains(got, part) {
			t.Errorf("presigned URL lacks %q: %s", part, got)
		}
	}
}

func TestUriEncode(t *testing.T) {
	if got := uriEncode("a b/c:d=e~", false); got != "a%20b/c%3Ad%3De~" {
		t.Fatalf("path encode = %q", got)
	}
	if got := uriEncode("a/b", true); got != "a%2Fb" {
		t.Fatalf("slash encode = %q", got)
	}
}
