package uninstallcode

import (
	"bytes"
	"strings"
	"testing"
)

var key = bytes.Repeat([]byte{7}, KeySize)

const device = "6f1c2a8e-4d1b-4c39-9f3e-0b9d2f6a1c11"

func TestDeriveIsStableAndShaped(t *testing.T) {
	a := Derive(key, device, 1)
	if a != Derive(key, device, 1) {
		t.Fatal("the same inputs gave two codes")
	}
	if len(a) != Length+3 || strings.Count(a, "-") != 3 {
		t.Fatalf("code %q is not XXXX-XXXX-XXXX-XXXX", a)
	}
	if _, err := Normalize(a); err != nil {
		t.Fatalf("a derived code does not normalise: %v", err)
	}
	// Upper-case and lower-case device ids are the same device.
	if a != Derive(key, strings.ToUpper(device), 1) {
		t.Error("the device id's case changed the code")
	}
}

func TestEveryInputChangesTheCode(t *testing.T) {
	base := Derive(key, device, 1)
	other := bytes.Repeat([]byte{8}, KeySize)
	for name, code := range map[string]string{
		"generation": Derive(key, device, 2),
		"device":     Derive(key, "0b0b0b0b-4d1b-4c39-9f3e-0b9d2f6a1c11", 1),
		"key":        Derive(other, device, 1),
	} {
		if code == base {
			t.Errorf("changing the %s left the code the same", name)
		}
	}
}

func TestNormalizeForgivesWhatPeopleType(t *testing.T) {
	code := Derive(key, device, 3)
	want, _ := Normalize(code)
	for _, typed := range []string{
		code,
		strings.ToLower(code),
		strings.ReplaceAll(code, "-", ""),
		strings.ReplaceAll(code, "-", " "),
		"  " + code + "\t",
	} {
		got, err := Normalize(typed)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", typed, got, err, want)
		}
	}
	// O, I and L are read as 0, 1 and 1.
	if got, _ := Normalize("OIL0-0000-0000-0000"); got != "0110000000000000" {
		t.Errorf("look-alike letters were not mapped: %q", got)
	}
	for _, bad := range []string{"", "ABCD", "ABCD-EFGH-JKMN-PQRSX", "ABCD-EFGH-JKMN-PQR!", "ÄBCD-EFGH-JKMN-PQRS"} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) accepted a malformed code", bad)
		}
	}
}

func TestVerifierAcceptsOnlyItsCodeOnItsDevice(t *testing.T) {
	code := Derive(key, device, 4)
	v, err := NewVerifier(device, 4, code)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Check(device, code) {
		t.Fatal("the right code was refused")
	}
	if !v.Check(device, strings.ToLower(strings.ReplaceAll(code, "-", ""))) {
		t.Error("the right code, typed loosely, was refused")
	}
	if v.Check(device, Derive(key, device, 3)) {
		t.Error("the previous generation's code was accepted")
	}
	if v.Check("0b0b0b0b-4d1b-4c39-9f3e-0b9d2f6a1c11", code) {
		t.Error("the verifier accepted the code on another device")
	}
	if v.Check(device, "") || v.Check(device, "not a code") {
		t.Error("an empty or malformed code was accepted")
	}
	// A verifier that has been tampered with, or is of an unknown kind, accepts
	// nothing rather than everything.
	broken := v
	broken.Hash = nil
	if broken.Check(device, code) {
		t.Error("a verifier without a hash accepted a code")
	}
	unknown := v
	unknown.Algorithm = "md5"
	if unknown.Check(device, code) {
		t.Error("an unknown verifier algorithm accepted a code")
	}
	// The hash carries nothing that reads as the code.
	if bytes.Contains(v.Hash, []byte(code)) {
		t.Error("the verifier contains the code")
	}
}
