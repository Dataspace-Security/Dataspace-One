package connectors

import (
	"strings"
	"testing"
)

// sensitiveSample is a customer export: card numbers that pass Luhn beside
// the words that make them cards, the shape the endpoint scan flags.
const sensitiveSample = `customer,card number,expiry
Asha Rao,4556 7375 8689 9855,04/29
Ravi Iyer,5425 2334 3010 9903,11/28
Meena Das,4024 0071 8364 2390,02/27
aws_access_key_id = AKIA686MRZBFFXOIL4CS
`

func TestInspectFlagsSensitiveContentAndHashesWholeFiles(t *testing.T) {
	got := Inspect(nil, []byte(sensitiveSample), false, 1<<20)
	if !got.Sensitive() {
		t.Fatalf("label = %v, matches %s", got.Label, got.Matches)
	}
	if got.Hash == "" || len(got.Hash) != 64 {
		t.Fatalf("hash %q", got.Hash)
	}
	if strings.Contains(string(got.Matches), "4556") || strings.Contains(string(got.Matches), "AKIA") {
		t.Fatalf("matches carry a value: %s", got.Matches)
	}
	cut := Inspect(nil, []byte(sensitiveSample), true, 1<<20)
	if cut.Hash != "" || !cut.Truncated {
		t.Fatalf("a truncated read must not be hashed: %+v", cut)
	}
	plain := Inspect(nil, []byte("minutes of the weekly meeting; nothing to see"), false, 1<<20)
	if plain.Sensitive() {
		t.Fatalf("plain text flagged: %v", plain.Label)
	}
}
