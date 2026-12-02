package detection

import (
	"fmt"
	"testing"
)

// Test identifiers are generated from the check-digit helpers rather than taken
// from real documents. No real Aadhaar, PAN, or GSTIN value belongs in this
// repository, in a fixture, or in a test log.

func synthAadhaar(t *testing.T, payload string) string {
	t.Helper()
	if len(payload) != 11 {
		t.Fatalf("aadhaar payload must be 11 digits, got %d", len(payload))
	}
	cd, ok := VerhoeffCheckDigit(payload)
	if !ok {
		t.Fatalf("check digit generation failed for %q", payload)
	}
	return payload + string(cd)
}

func TestVerhoeffRoundTrip(t *testing.T) {
	payloads := []string{
		"23456789012", "98765432100", "50000000001", "71234567890",
	}
	for _, p := range payloads {
		n := synthAadhaar(t, p)
		if !VerhoeffValid(n) {
			t.Errorf("VerhoeffValid(%q) = false, want true", n)
		}
	}
}

func TestVerhoeffDetectsSingleDigitErrors(t *testing.T) {
	// Verhoeff's whole point is catching the transcription errors humans make.
	n := synthAadhaar(t, "23456789012")
	for i := 0; i < len(n); i++ {
		for d := byte('0'); d <= '9'; d++ {
			if d == n[i] {
				continue
			}
			mutated := n[:i] + string(d) + n[i+1:]
			if VerhoeffValid(mutated) {
				t.Errorf("single-digit error at %d (%c→%c) not detected: %q", i, n[i], d, mutated)
			}
		}
	}
}

func TestVerhoeffDetectsAdjacentTranspositions(t *testing.T) {
	n := synthAadhaar(t, "23456789012")
	for i := 0; i+1 < len(n); i++ {
		if n[i] == n[i+1] {
			continue
		}
		mutated := n[:i] + string(n[i+1]) + string(n[i]) + n[i+2:]
		if VerhoeffValid(mutated) {
			t.Errorf("transposition at %d not detected: %q", i, mutated)
		}
	}
}

func TestAadhaarValid(t *testing.T) {
	valid := synthAadhaar(t, "23456789012")
	if !AadhaarValid(valid) {
		t.Errorf("AadhaarValid(%q) = false, want true", valid)
	}

	// A checksum-valid number starting 0 or 1 is still not a real Aadhaar.
	if lead0 := synthAadhaar(t, "03456789012"); AadhaarValid(lead0) {
		t.Errorf("AadhaarValid(%q) = true, want false (leading zero)", lead0)
	}

	for _, bad := range []string{
		"",
		"234567890",     // too short
		"2345678901234", // too long
		"234567890123",  // wrong check digit
		"222222222222",  // repdigit: placeholder, not an identifier
		"23456789012a",  // non-digit
	} {
		if AadhaarValid(bad) {
			t.Errorf("AadhaarValid(%q) = true, want false", bad)
		}
	}
}

func TestLuhn(t *testing.T) {
	// Publicly documented test card numbers.
	for _, good := range []string{"4111111111111111", "5500005555555559", "4242424242424242"} {
		if !LuhnValid(good) {
			t.Errorf("LuhnValid(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"4111111111111112", "1234567890123456", "411111", ""} {
		if LuhnValid(bad) {
			t.Errorf("LuhnValid(%q) = true, want false", bad)
		}
	}
}

func TestPANStructure(t *testing.T) {
	for _, good := range []string{"AAPCA1234H", "ABCPD5678K", "ZZZTZ0000A"} {
		if !PANStructureValid(good) {
			t.Errorf("PANStructureValid(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"AAPXA1234H", // 'X' is not a valid holder type
		"AAPC12345H", // digit where a letter belongs
		"AAPCA1234",  // too short
		"",
	} {
		if PANStructureValid(bad) {
			t.Errorf("PANStructureValid(%q) = true, want false", bad)
		}
	}
}

func TestGSTIN(t *testing.T) {
	first14 := "27AAPCA1234H1Z"
	cc, ok := GSTINCheckChar(first14)
	if !ok {
		t.Fatal("GSTINCheckChar failed")
	}
	valid := first14 + string(cc)
	if !GSTINValid(valid) {
		t.Errorf("GSTINValid(%q) = false, want true", valid)
	}

	// Wrong check character.
	wrong := "A"
	if string(cc) == wrong {
		wrong = "B"
	}
	if GSTINValid(first14 + wrong) {
		t.Errorf("GSTINValid accepted a bad check character")
	}

	// State code 99 does not exist.
	if GSTINValid("99AAPCA1234H1Z5") {
		t.Errorf("GSTINValid accepted invalid state code 99")
	}
	if GSTINValid("") || GSTINValid("27AAPCA1234H1Z") {
		t.Errorf("GSTINValid accepted a wrong-length value")
	}
}

func TestIFSC(t *testing.T) {
	for _, good := range []string{"HDFC0001234", "SBIN0ABCDEF", "ICIC0000001"} {
		if !IFSCValid(good) {
			t.Errorf("IFSCValid(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"HDFC1001234", // fifth character must be 0
		"HDF00001234", // bank code must be four letters
		"HDFC000123",  // too short
	} {
		if IFSCValid(bad) {
			t.Errorf("IFSCValid(%q) = true, want false", bad)
		}
	}
}

func synthNHS(t *testing.T) string {
	t.Helper()
	for i := 0; i < 100000; i++ {
		payload := fmt.Sprintf("%09d", 200000000+i)
		d, ok := nhsCheckDigit(payload)
		if ok {
			return payload + string(d)
		}
	}
	t.Fatal("no NHS payload produced a check digit")
	return ""
}

func TestNHSCheckRejectsABrokenDigit(t *testing.T) {
	good := synthNHS(t)
	if !NHSValid(good) {
		t.Fatalf("NHSValid(%q) = false", good)
	}
	bad := good[:9] + string(byte('0'+(good[9]-'0'+1)%10))
	if NHSValid(bad) {
		t.Fatalf("NHSValid(%q) = true for a changed check digit", bad)
	}
}

func TestSpanishNIFAndDutchBSNRejectAWrongCheck(t *testing.T) {
	n := 12345678
	letter := nifLetters[n%23]
	good := fmt.Sprintf("%08d%c", n, letter)
	if !SpanishNIFValid(good) {
		t.Fatalf("SpanishNIFValid(%q) = false", good)
	}
	badLetter := letter + 1
	if badLetter > 'Z' {
		badLetter = 'A'
	}
	if SpanishNIFValid(fmt.Sprintf("%08d%c", n, badLetter)) {
		t.Fatal("a wrong NIF letter was accepted")
	}
	var bsn string
	for i := 100000000; i < 100010000; i++ {
		s := fmt.Sprintf("%d", i)
		if BSNValid(s) {
			bsn = s
			break
		}
	}
	if bsn == "" {
		t.Fatal("no BSN in the search window")
	}
	broken := bsn[:8] + string(byte('0'+(bsn[8]-'0'+1)%10))
	if BSNValid(broken) {
		t.Fatalf("BSNValid(%q) = true after changing the check digit", broken)
	}
}
