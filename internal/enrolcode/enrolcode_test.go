package enrolcode

import (
	"errors"
	"strings"
	"testing"
)

const tok = "dsdlp_ent_5LLG65RSTGN4ABGPXRQCBK5I4H44CDBUI4SF3SUGTWLTCOFOCG2A"

func TestACodeCarriesTheAddressAndTheToken(t *testing.T) {
	code, err := Encode("https://Agents.Example.com:8443/", tok)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, Prefix) {
		t.Fatalf("code %q lacks the prefix", code)
	}
	addr, got, err := Decode(code)
	if err != nil || addr != "https://agents.example.com:8443" || got != tok {
		t.Fatalf("Decode = %q, %q, %v", addr, got, err)
	}
}

func TestAPlainTokenIsNotACode(t *testing.T) {
	if _, _, err := Decode(tok); !errors.Is(err, ErrNotACode) {
		t.Fatalf("err = %v, want ErrNotACode", err)
	}
}

func TestADamagedCodeSaysSoRatherThanEnrollingSomewhereElse(t *testing.T) {
	code, _ := Encode("https://a.example:8443", tok)
	for _, bad := range []string{
		code[:len(code)-9],
		Prefix,
		Prefix + "!!!!",
		Prefix + "bm90aGluZw", // "nothing": decodes, but is no address and token
	} {
		if _, _, err := Decode(bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("Decode(%q) = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestEncodeRefusesWhatNoMachineCouldUse(t *testing.T) {
	for _, addr := range []string{
		"", "agents.example.com", "ftp://a.example", "https://a.example/path",
		"https://a.example?x=1", "https://u:p@a.example", "https://<control-plane>:8443",
	} {
		if _, err := Encode(addr, tok); err == nil {
			t.Errorf("Encode(%q) accepted", addr)
		}
	}
	if _, err := Encode("https://a.example:8443", "not-a-token"); err == nil {
		t.Error("Encode accepted something that is not a token")
	}
}

func TestResolve(t *testing.T) {
	code, _ := Encode("https://a.example:8443", tok)

	s, tk, err := Resolve("", code)
	if err != nil || s != "https://a.example:8443" || tk != tok {
		t.Fatalf("code alone: %q %q %v", s, tk, err)
	}
	// An explicit -server wins, so one fleet can be redirected without new tokens.
	if s, _, _ := Resolve("https://b.example:9443", code); s != "https://b.example:9443" {
		t.Errorf("explicit server lost: %q", s)
	}
	// A plain token still needs -server, exactly as before.
	s, tk, err = Resolve("https://c.example:8443", tok)
	if err != nil || s != "https://c.example:8443" || tk != tok {
		t.Fatalf("plain token: %q %q %v", s, tk, err)
	}
	if s, _, _ := Resolve("", tok); s != "" {
		t.Errorf("invented a server for a plain token: %q", s)
	}
	if _, _, err := Resolve("", Prefix+"x"); !errors.Is(err, ErrMalformed) {
		t.Errorf("damaged code: %v", err)
	}
}
