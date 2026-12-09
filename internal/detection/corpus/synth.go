// Package corpus is the labelled test corpus for measuring detection accuracy.
//
// docs/DETECTION.md §3 sets a release gate — under one false positive per
// endpoint per week in blocking mode — and calls for it to be measured against a
// labelled corpus before every release. This package is that corpus and the
// harness that scores it. Without it, every precision claim the product makes is
// an assertion.
//
// # No real identifiers
//
// Every identifier here is generated from a fixed seed by the functions in this
// file, and each one is built to satisfy the same checksum the detector
// validates — because a corpus of invalid numbers would measure nothing but the
// regexes. There is no reserved "not a real Aadhaar" range to draw from: UIDAI
// does not publish one, so a checksum-valid synthetic could in principle collide
// with an issued number. Two things make that acceptable. The numbers are
// generated, never sourced, so nothing here was ever anybody's data; and a bare
// identifier with no name, address, or account attached to it is not a record of
// a person. Payment cards are drawn from the 4000 00 test BIN the card networks
// reserve for exactly this.
//
// Nothing in this package should ever be fed a real dataset. If we need to
// measure against customer data, that happens on the customer's machine against
// a corpus they build, and the results come back as numbers.
package corpus

import (
	"fmt"
	"math/rand/v2"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Seed fixes the generated corpus.
//
// A corpus that changes between runs cannot be a regression gate: a drop in
// precision would be indistinguishable from a different roll of the dice. Change
// this only deliberately, and re-record the measured numbers in DETECTION.md
// when you do.
const Seed = 0x0D15EA5E

// gen produces synthetic identifiers. Not safe for concurrent use; build the
// corpus once.
type gen struct{ r *rand.Rand }

func newGen() *gen {
	return &gen{r: rand.New(rand.NewPCG(Seed, Seed>>7))} // #nosec G404 -- deterministic test-corpus generator; must be seeded and reproducible
}

func (g *gen) digits(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(byte('0' + g.r.IntN(10)))
	}
	return b.String()
}

func (g *gen) letters(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(byte('A' + g.r.IntN(26)))
	}
	return b.String()
}

func (g *gen) pick(options []string) string { return options[g.r.IntN(len(options))] }

// Aadhaar returns a twelve-digit Verhoeff-valid number starting 2-9.
func (g *gen) Aadhaar() string {
	for {
		payload := string(byte('2'+g.r.IntN(8))) + g.digits(10)
		cd, ok := detection.VerhoeffCheckDigit(payload)
		if !ok {
			continue
		}
		full := payload + string(cd)
		if detection.AadhaarValid(full) {
			return full
		}
	}
}

// AadhaarSpaced is how people actually write it on a form.
func (g *gen) AadhaarSpaced() string {
	d := g.Aadhaar()
	return d[0:4] + " " + d[4:8] + " " + d[8:12]
}

// panHolderTypes mirrors the validator's fourth-character set. Duplicated rather
// than exported from the detection package: this is test-data generation, and
// widening the detector's API for it would be the tail wagging the dog.
const panHolderTypes = "ABCFGHJLPTKE"

// PAN returns a structurally valid PAN. There is no checksum to satisfy — which
// is precisely why the PAN detector is structural-only and leans on context.
func (g *gen) PAN() string {
	for {
		s := g.letters(3) +
			string(panHolderTypes[g.r.IntN(len(panHolderTypes))]) +
			g.letters(1) + g.digits(4) + g.letters(1)
		if detection.PANStructureValid(s) {
			return s
		}
	}
}

// GSTIN returns a mod-36-valid GSTIN built around a valid PAN.
func (g *gen) GSTIN() string {
	for {
		state := fmt.Sprintf("%02d", 1+g.r.IntN(38))
		first14 := state + g.PAN() + string(byte('1'+g.r.IntN(9))) + "Z"
		cc, ok := detection.GSTINCheckChar(first14)
		if !ok {
			continue
		}
		full := first14 + string(cc)
		if detection.GSTINValid(full) {
			return full
		}
	}
}

// IFSC returns a well-formed IFSC for one of a few fictional banks.
//
// The bank codes are invented. A real one would make the corpus look like it
// names a specific institution's branches, which it does not.
func (g *gen) IFSC() string {
	bank := g.pick([]string{"BHFC", "KMNB", "SVRB", "ARTB"})
	s := bank + "0" + g.digits(6)
	if !detection.IFSCValid(s) {
		panic("corpus: generated an invalid IFSC")
	}
	return s
}

// Card returns a Luhn-valid sixteen-digit number in the 4000 00 test BIN.
func (g *gen) Card() string {
	for {
		payload := "400000" + g.digits(9)
		var sum, alt = 0, true
		for i := len(payload) - 1; i >= 0; i-- {
			d := int(payload[i] - '0')
			if alt {
				if d *= 2; d > 9 {
					d -= 9
				}
			}
			sum += d
			alt = !alt
		}
		full := payload + string(byte('0'+(10-sum%10)%10))
		if detection.LuhnValid(full) {
			return full
		}
	}
}

// CardSpaced is the form that appears on a statement.
func (g *gen) CardSpaced() string {
	d := g.Card()
	return d[0:4] + " " + d[4:8] + " " + d[8:12] + " " + d[12:16]
}

// Mobile returns an Indian mobile number.
func (g *gen) Mobile() string {
	for {
		s := string(byte('6'+g.r.IntN(4))) + g.digits(9)
		if !allSame(s) {
			return s
		}
	}
}

// firstNames and surnames are ordinary Indian names, used to make documents read
// like records rather than like a regex test. They are common enough that no
// combination points at a person.
var firstNames = []string{
	"Priya", "Rahul", "Ananya", "Vikram", "Meera", "Arjun", "Kavya", "Sanjay",
	"Divya", "Rohit", "Nisha", "Karthik", "Shreya", "Aditya", "Pooja", "Manish",
}

var surnames = []string{
	"Sharma", "Iyer", "Reddy", "Nair", "Banerjee", "Desai", "Kulkarni", "Menon",
	"Chauhan", "Pillai", "Gowda", "Rao", "Joshi", "Mehta", "Verma", "Das",
}

func (g *gen) Name() string {
	return g.pick(firstNames) + " " + g.pick(surnames)
}

// mailDomains are fictional and deliberately avoid the words a documentation
// example would use. "example.com" in a document trips the engine's negative
// context rule and the address is dropped — correct behaviour, and a trap for
// anyone writing fixtures.
var mailDomains = []string{
	"bharatfin.co.in", "acme-retail.in", "kmnb-nbfc.in", "svrbank.in",
}

func (g *gen) Email() string {
	first := strings.ToLower(g.pick(firstNames))
	last := strings.ToLower(g.pick(surnames))
	return fmt.Sprintf("%s.%s@%s", first, last, g.pick(mailDomains))
}

func (g *gen) UPI() string {
	handle := g.pick([]string{"okhdfcbank", "okicici", "oksbi", "ybl", "paytm"})
	return strings.ToLower(g.pick(firstNames)) + g.digits(3) + "@" + handle
}

// Account returns an Indian bank account number. No checksum exists, which is
// why the detector that finds these is nearly worthless without context.
func (g *gen) Account() string {
	for {
		s := g.digits(11 + g.r.IntN(5))
		if !allSame(s) {
			return s
		}
	}
}

func (g *gen) AWSKey() string {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	b.WriteString("AKIA")
	for i := 0; i < 16; i++ {
		b.WriteByte(alnum[g.r.IntN(len(alnum))])
	}
	return b.String()
}

func (g *gen) JWT() string {
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	seg := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteByte(b64[g.r.IntN(len(b64))])
		}
		return b.String()
	}
	return "eyJ" + seg(28) + "." + seg(44) + "." + seg(43)
}

func allSame(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}
