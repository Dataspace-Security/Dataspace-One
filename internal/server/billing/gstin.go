package billing

import (
	"errors"
	"strings"
)

const gstinAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// ErrGSTINFormat and ErrGSTINChecksum say why a GSTIN was refused, in words
// the console can show as they are.
var (
	ErrGSTINFormat   = errors.New("GSTIN must be 15 letters and digits, starting with the two-digit state code")
	ErrGSTINChecksum = errors.New("GSTIN's last character doesn't match the rest; check it for a typo")
)

// NormalizeGSTIN trims and upper-cases a GSTIN and checks it: 15 letters and
// digits, a two-digit state code first, and the last character the mod-36
// check character every GSTIN carries. An empty string is valid (not set).
//
// Only the shape and the check character are verified, never registration:
// that needs the GST portal. It is enough to stop a typo printing on an
// invoice and costing the customer their input-tax credit.
func NormalizeGSTIN(raw string) (string, error) {
	g := strings.ToUpper(strings.TrimSpace(raw))
	if g == "" {
		return "", nil
	}
	if len(g) != 15 || g[0] < '0' || g[0] > '9' || g[1] < '0' || g[1] > '9' {
		return "", ErrGSTINFormat
	}
	for i := 0; i < len(g); i++ {
		if strings.IndexByte(gstinAlphabet, g[i]) < 0 {
			return "", ErrGSTINFormat
		}
	}
	if gstinCheckChar(g[:14]) != g[14] {
		return "", ErrGSTINChecksum
	}
	return g, nil
}

// gstinCheckChar is the GSTN check character of the first 14 characters:
// alternate weights 1 and 2, each product folded as quotient + remainder of
// 36, and the character that brings the sum to a multiple of 36.
func gstinCheckChar(body string) byte {
	sum := 0
	for i := 0; i < len(body); i++ {
		v := strings.IndexByte(gstinAlphabet, body[i])
		p := v * (i%2 + 1)
		sum += p/36 + p%36
	}
	return gstinAlphabet[(36-sum%36)%36]
}
