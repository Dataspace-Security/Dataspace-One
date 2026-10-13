package detection

import (
	"strings"
)

// Validators for the banking, healthcare and identity detectors. Each is the
// strongest check the format allows: a checksum where one exists (IBAN,
// NPI, DEA), the issuing rules where it does not (SSN ranges, state codes,
// ISO country codes). A detector is only as precise as its validator, and
// precision is what keeps a DLP switched on.

// ibanLengths is the IBAN length per country (ISO 13616 registry), for the
// countries an Indian or global enterprise's payments most often touch. A
// country not listed is rejected rather than guessed at.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
	"BH": 22, "BR": 29, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
	"EE": 20, "EG": 29, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GE": 22,
	"GI": 23, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
	"IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "MU": 30, "NL": 18,
	"NO": 15, "OM": 23, "PK": 24, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
	"RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26, "UA": 29,
}

// IBANValid checks an International Bank Account Number: a known country,
// that country's length, and the ISO 7064 mod-97 check (remainder 1).
func IBANValid(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 {
		return false
	}
	want, ok := ibanLengths[s[:2]]
	if !ok || len(s) != want {
		return false
	}
	// Move the first four characters to the end, letters to 10..35, and
	// reduce mod 97 digit by digit so no big integer is needed.
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// NPIValid checks a US National Provider Identifier: ten digits beginning 1
// or 2, Luhn-valid with the 80840 health-industry prefix.
func NPIValid(s string) bool {
	if len(s) != 10 || (s[0] != '1' && s[0] != '2') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return LuhnValid("80840" + s)
}

// DEAValid checks a US DEA registration number: a registrant-type letter, a
// letter (or 9), seven digits, the last a check digit over the other six.
func DEAValid(s string) bool {
	if len(s) != 9 || !strings.ContainsRune("ABCDEFGHJKLMPRSTUX", rune(s[0])) {
		return false
	}
	if !(s[1] >= 'A' && s[1] <= 'Z') && s[1] != '9' {
		return false
	}
	d := make([]int, 7)
	for i := 0; i < 7; i++ {
		c := s[2+i]
		if c < '0' || c > '9' {
			return false
		}
		d[i] = int(c - '0')
	}
	sum := d[0] + d[2] + d[4] + 2*(d[1]+d[3]+d[5])
	return sum%10 == d[6]
}

// SSNValid checks a US Social Security Number written ddd-dd-dddd against
// the ranges that are never issued: area 000, 666 and 900-999, group 00,
// serial 0000.
func SSNValid(s string) bool {
	d := digitsOnly(s)
	if len(d) != 9 {
		return false
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	if area == "000" || area == "666" || area[0] == '9' || group == "00" || serial == "0000" {
		return false
	}
	return true
}

// indianStateCodes are the two-letter state and union-territory codes used
// on Indian driving licences and vehicle registrations.
var indianStateCodes = map[string]bool{
	"AN": true, "AP": true, "AR": true, "AS": true, "BR": true, "CG": true, "CH": true,
	"DD": true, "DL": true, "DN": true, "GA": true, "GJ": true, "HP": true, "HR": true,
	"JH": true, "JK": true, "KA": true, "KL": true, "LA": true, "LD": true, "MH": true,
	"ML": true, "MN": true, "MP": true, "MZ": true, "NL": true, "OD": true, "OR": true,
	"PB": true, "PY": true, "RJ": true, "SK": true, "TN": true, "TR": true, "TS": true,
	"UK": true, "UP": true, "WB": true,
}

// DrivingLicenceINValid checks the current Indian licence format: state
// code, two-digit RTO, four-digit year of issue (1950-2099), seven digits.
func DrivingLicenceINValid(s string) bool {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
	if len(s) != 15 || !indianStateCodes[s[:2]] {
		return false
	}
	for i := 2; i < 15; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	year := s[4:8]
	return year >= "1950" && year <= "2099"
}

// isoCountries are ISO 3166-1 alpha-2 codes, for checking a SWIFT/BIC's
// country field. Every code is listed: a BIC can name any of them.
var isoCountries = func() map[string]bool {
	const all = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
		"CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
		"GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
		"KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT " +
		"MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
		"SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG " +
		"UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW"
	m := map[string]bool{}
	for _, c := range strings.Fields(all) {
		m[c] = true
	}
	return m
}()

// SWIFTValid checks a SWIFT/BIC code's shape: four letters of bank, an ISO
// country, two characters of location and an optional three of branch.
func SWIFTValid(s string) bool {
	if len(s) != 8 && len(s) != 11 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return isoCountries[s[4:6]]
}
