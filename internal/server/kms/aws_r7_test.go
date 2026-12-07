package kms

import "testing"

func TestAWSRetryableAndEndpointRules(t *testing.T) {
	if !awsRetryable([]byte(`{"__type":"com.amazonaws.kms#ThrottlingException"}`)) {
		t.Fatal("throttling must be retryable")
	}
	if awsRetryable([]byte(`{"__type":"AccessDeniedException"}`)) {
		t.Fatal("access denied must not be retryable")
	}
	base := AWSConfig{Region: "us-east-1", KeyID: "k", AccessKeyID: "a", SecretAccessKey: "s"}
	for ep, ok := range map[string]bool{
		"":                        true,
		"https://kms.example.com": true,
		"http://127.0.0.1:4566":   true,
		"http://localhost:4566":   true,
		"http://kms.example.com":  false,
		"ftp://kms.example.com":   false,
	} {
		c := base
		c.Endpoint = ep
		if _, err := NewAWS(c); (err == nil) != ok {
			t.Fatalf("endpoint %q: err=%v, want ok=%v", ep, err, ok)
		}
	}
}
