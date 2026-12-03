package aitier_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/aitier"
)

func TestAHostnameIsKeptAndAURLIsRefused(t *testing.T) {
	got, err := aitier.Host("ChatGPT.com")
	if err != nil || got != "chatgpt.com" {
		t.Fatalf("host = %s (%v)", got, err)
	}
	for _, raw := range []string{"https://chatgpt.com/c", "chatgpt.com:443", "*.openai.com", "localhost", ""} {
		if _, err := aitier.Host(raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if _, err := aitier.Tier("consumer"); err != nil {
		t.Fatal(err)
	}
	if _, err := aitier.Tier("free"); err == nil {
		t.Fatal("an unknown tier was accepted")
	}
}
