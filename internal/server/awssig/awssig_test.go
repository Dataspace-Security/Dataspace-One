package awssig

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSignNamesScopeAndHeadersAndIsDeterministic(t *testing.T) {
	sign := func() string {
		req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		Sign(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "iam",
			time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
		return req.Header.Get("Authorization")
	}
	auth := sign()
	if !strings.Contains(auth, "Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request") ||
		!strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date") {
		t.Fatalf("authorization = %s", auth)
	}
	if sign() != auth {
		t.Fatal("signature is not deterministic")
	}
}

func TestBodyChangesTheSignature(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sig := func(body string) string {
		req, _ := http.NewRequest(http.MethodPost, "https://api.ecr.eu-west-1.amazonaws.com/", nil)
		Sign(req, []byte(body), "AKID", "secret", "eu-west-1", "ecr", at)
		return req.Header.Get("Authorization")
	}
	if sig("{}") == sig(`{"x":1}`) {
		t.Fatal("the body is not covered")
	}
}

func TestCanonicalQuerySortsAndEscapes(t *testing.T) {
	q := url.Values{"b": {"two words"}, "a": {"x~y"}}
	if got := CanonicalQuery(q); got != "a=x~y&b=two%20words" {
		t.Fatalf("got %s", got)
	}
}
