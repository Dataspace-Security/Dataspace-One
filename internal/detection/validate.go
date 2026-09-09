package detection

import "strings"

// Validators for the identifier formats that carry a checksum. These are what
// turn "twelve digits" into "an Aadhaar number" and are the difference between a
// usable product and an alert firehose; see docs/DETECTION.md §2a.

// --- Verhoeff (Aadhaar) ---------------------------------------------------

// verhoeffD is the multiplication table of the dihedral group D5.
var verhoeffD = [10][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
	{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
	{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

// verhoeffP is the permutation table, applied by position.
var verhoeffP = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
	{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
	{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
	{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

// verhoeffInv is the multiplicative inverse table for D5.
var verhoeffInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}

// VerhoeffValid reports whether digits (including its trailing check digit)
// satisfies the Verhoeff checksum.
func VerhoeffValid(digits string) bool {
	if digits == "" {
		return false
	}
	c := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		pos := (len(digits) - 1 - i) % 8
		c = verhoeffD[c][verhoeffP[pos][d]]
	}
	return c == 0
}

// VerhoeffCheckDigit returns the check digit for a payload that does not yet
// have one. Used by tests to build synthetic identifiers, so that no real
// Aadhaar number ever appears in this repository.
func VerhoeffCheckDigit(payload string) (byte, bool) {
	c := 0
	for i := len(payload) - 1; i >= 0; i-- {
		d := int(payload[i] - '0')
		if d < 0 || d > 9 {
			return 0, false
		}
		pos := (len(payload) - i) % 8 // one position further along, for the appended digit
		c = verhoeffD[c][verhoeffP[pos][d]]
	}
	return byte('0' + verhoeffInv[c]), true
}

// AadhaarValid applies the full Aadhaar rule set: twelve digits, Verhoeff-valid,
// and a leading digit of 2-9 (UIDAI does not issue numbers starting 0 or 1).
func AadhaarValid(digits string) bool {
	if len(digits) != 12 {
		return false
	}
	if digits[0] == '0' || digits[0] == '1' {
		return false
	}
	if allSameDigit(digits) {
		return false
	}
	return VerhoeffValid(digits)
}

// --- Luhn (payment cards) -------------------------------------------------

// LuhnValid reports whether digits satisfies the Luhn checksum.
func LuhnValid(digits string) bool {
	if len(digits) < 12 {
		return false
	}
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// --- GSTIN ----------------------------------------------------------------

const gstinAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// gstinStateCodes are the valid leading two-digit state codes (01-38).
func validGSTStateCode(s string) bool {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return false
	}
	code := int(s[0]-'0')*10 + int(s[1]-'0')
	return code >= 1 && code <= 38
}

// GSTINValid checks length, state code, embedded PAN structure, and the mod-36
// check character.
func GSTINValid(s string) bool {
	if len(s) != 15 {
		return false
	}
	s = strings.ToUpper(s)
	if !validGSTStateCode(s[0:2]) {
		return false
	}
	if !PANStructureValid(s[2:12]) {
		return false
	}
	sum := 0
	for i := 0; i < 14; i++ {
		cp := strings.IndexByte(gstinAlphabet, s[i])
		if cp < 0 {
			return false
		}
		factor := 1
		if i%2 == 1 {
			factor = 2
		}
		addend := factor * cp
		sum += addend/36 + addend%36
	}
	want := gstinAlphabet[(36-sum%36)%36]
	return s[14] == want
}

// GSTINCheckChar returns the mod-36 check character for the first 14 characters
// of a GSTIN. Used for generating synthetic test data and for validating tenant
// -supplied exact-match datasets before indexing them.
func GSTINCheckChar(first14 string) (byte, bool) {
	if len(first14) != 14 {
		return 0, false
	}
	first14 = strings.ToUpper(first14)
	sum := 0
	for i := 0; i < 14; i++ {
		cp := strings.IndexByte(gstinAlphabet, first14[i])
		if cp < 0 {
			return 0, false
		}
		factor := 1
		if i%2 == 1 {
			factor = 2
		}
		addend := factor * cp
		sum += addend/36 + addend%36
	}
	return gstinAlphabet[(36-sum%36)%36], true
}

// --- Structural-only validators -------------------------------------------

// panHolderTypes are the valid fourth characters of a PAN: the entity type.
const panHolderTypes = "ABCFGHJLPTKE"

// PANStructureValid checks the AAAAA9999A shape plus the holder-type character.
// PAN carries no checksum, so this is structural validation only and the
// detector must lean on context scoring.
func PANStructureValid(s string) bool {
	if len(s) != 10 {
		return false
	}
	s = strings.ToUpper(s)
	for i := 0; i < 5; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	for i := 5; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	if s[9] < 'A' || s[9] > 'Z' {
		return false
	}
	return strings.IndexByte(panHolderTypes, s[3]) >= 0
}

// IFSCValid checks the four-letter bank code, the mandatory zero, and the
// six-character branch code.
func IFSCValid(s string) bool {
	if len(s) != 11 {
		return false
	}
	s = strings.ToUpper(s)
	for i := 0; i < 4; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	if s[4] != '0' {
		return false
	}
	for i := 5; i < 11; i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func allSameDigit(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

// digitsOnly strips the separators people write identifiers with.
func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
