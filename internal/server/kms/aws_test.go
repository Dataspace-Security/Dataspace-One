package kms_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/kms"
)

// fakeAWS answers Encrypt/Decrypt the way KMS JSON does, and records the
// SigV4 headers so a regression that drops signing fails the suite.
type fakeAWS struct {
	server *httptest.Server
	blobs  map[string][]byte
	denied bool
	fail   bool
}

func startFakeAWS(t *testing.T) *fakeAWS {
	t.Helper()
	f := &fakeAWS{blobs: map[string][]byte{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" || !strings.Contains(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			http.Error(w, `{"message":"missing signature"}`, http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Target") == "" {
			http.Error(w, `{"message":"missing target"}`, http.StatusBadRequest)
			return
		}
		if f.fail {
			http.Error(w, `{"message":"internal"}`, http.StatusInternalServerError)
			return
		}
		if f.denied {
			http.Error(w, `{"__type":"AccessDeniedException","message":"denied"}`, http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.Encrypt":
			var in struct {
				KeyID     string `json:"KeyId"`
				Plaintext string `json:"Plaintext"`
			}
			if err := json.Unmarshal(body, &in); err != nil || in.Plaintext == "" {
				http.Error(w, `{"message":"bad encrypt"}`, http.StatusBadRequest)
				return
			}
			plain, err := base64.StdEncoding.DecodeString(in.Plaintext)
			if err != nil {
				http.Error(w, `{"message":"bad plaintext"}`, http.StatusBadRequest)
				return
			}
			blob := base64.StdEncoding.EncodeToString(append([]byte("aws-blob:"), plain...))
			f.blobs[blob] = plain
			_ = json.NewEncoder(w).Encode(map[string]string{"CiphertextBlob": blob})
		case "TrentService.Decrypt":
			var in struct {
				CiphertextBlob string `json:"CiphertextBlob"`
			}
			if err := json.Unmarshal(body, &in); err != nil {
				http.Error(w, `{"message":"bad decrypt"}`, http.StatusBadRequest)
				return
			}
			plain, ok := f.blobs[in.CiphertextBlob]
			if !ok {
				http.Error(w, `{"message":"unknown blob"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"Plaintext": base64.StdEncoding.EncodeToString(plain),
			})
		default:
			http.Error(w, `{"message":"unknown target"}`, http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func TestAWSWrapUnwrapRoundTrip(t *testing.T) {
	f := startFakeAWS(t)
	client, err := kms.NewAWS(kms.AWSConfig{
		Region:          "ap-south-1",
		KeyID:           "alias/dssone",
		AccessKeyID:     "AKIATEST",
		SecretAccessKey: "secret",
		Endpoint:        f.server.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	dek := []byte("0123456789abcdef0123456789abcdef")
	wrapped, err := client.Wrap(context.Background(), dek)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if len(wrapped) == 0 {
		t.Fatal("empty ciphertext")
	}
	back, err := client.Unwrap(context.Background(), wrapped)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if string(back) != string(dek) {
		t.Fatalf("round trip mismatch")
	}
}

func TestAWSCheckRoundTrip(t *testing.T) {
	f := startFakeAWS(t)
	client, err := kms.NewAWS(kms.AWSConfig{
		Region: "eu-west-1", KeyID: "key", AccessKeyID: "AKIA", SecretAccessKey: "s",
		Endpoint: f.server.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAWSDeniedIsNotUnavailable(t *testing.T) {
	f := startFakeAWS(t)
	f.denied = true
	client, err := kms.NewAWS(kms.AWSConfig{
		Region: "us-east-1", KeyID: "key", AccessKeyID: "AKIA", SecretAccessKey: "s",
		Endpoint: f.server.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Wrap(context.Background(), make([]byte, 32))
	if !errors.Is(err, kms.ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", err)
	}
}

func TestAWSUnavailableOn5xx(t *testing.T) {
	f := startFakeAWS(t)
	f.fail = true
	client, err := kms.NewAWS(kms.AWSConfig{
		Region: "us-east-1", KeyID: "key", AccessKeyID: "AKIA", SecretAccessKey: "s",
		Endpoint: f.server.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Wrap(context.Background(), make([]byte, 32))
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
}

func TestAWSNameHasNoSecret(t *testing.T) {
	client, err := kms.NewAWS(kms.AWSConfig{
		Region: "ap-south-1", KeyID: "alias/bank", AccessKeyID: "AKIASECRET", SecretAccessKey: "topsecret",
		Endpoint: "http://127.0.0.1:9",
	})
	if err != nil {
		t.Fatal(err)
	}
	name := client.Name()
	if strings.Contains(name, "topsecret") || strings.Contains(name, "AKIASECRET") {
		t.Fatalf("Name() leaked a credential: %q", name)
	}
}

func TestAWSRequiresRegionAndKey(t *testing.T) {
	if _, err := kms.NewAWS(kms.AWSConfig{}); err == nil {
		t.Fatal("expected error")
	}
}
