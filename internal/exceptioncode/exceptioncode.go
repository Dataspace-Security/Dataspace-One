// Package exceptioncode is the offline one-time exception code: what an
// administrator reads to a person over the phone when their device cannot
// reach the server, and the check the agent runs on it with no network.
//
// # The scheme
//
// The server holds one random key per tenant, sealed under the deployment key
// (exception_code_keys, 0102). Every device has its own key derived from it:
//
//	device key = HMAC-SHA256(tenant key, "dssone-exception-device:v1" | device id)
//
// which the agent receives inside the signed exceptions document it already
// polls for (protocol.ExceptionGrants.CodeKey), over its mutual-TLS channel,
// and keeps in its data directory beside its private key and spool key.
//
// A code names a policy, an expiry and a per-device sequence number, and is
// authenticated with the device key:
//
//	tag  = HMAC-SHA256(device key, "dssone-exception-code:v1" | device | policy | seq | expiry)[:34 bits]
//	code = base32(seq mod 2^12 | expiry quarter-hour mod 2^14 | tag)   -- 60 bits, 12 characters
//
// The policy is not written into the code -- there is no room for a UUID in
// twelve characters -- so the agent tries the tag against each policy in its
// own verified bundle. The expiry is written as quarter-hours since the Unix
// epoch, modulo 2^14 (about 170 days); the agent restores the high bits from
// its own clock, taking the value nearest to now.
//
// # Why this is safe enough, and what it does not defend
//
//   - A code from one device does not unlock another. The device id is inside
//     both the key derivation and the tag, and another device checks with its
//     own key and its own id, so a code -- or a whole device key pulled off
//     one machine -- verifies nowhere else.
//   - A person cannot mint their own. Minting needs the device key, which only
//     the agent's own data directory holds: owner-only on Unix and the
//     service account's ACL on Windows, the same protection as the device's
//     private key. Someone who can read that file can already impersonate the
//     device to the server and stop the agent outright; a code adds nothing to
//     what they could do. Below that bar, a person on the machine cannot read
//     it and cannot compute a tag.
//   - Guessing. A tag is 34 bits and the agent tries at most a few hundred
//     policies, so one random guess succeeds with probability below 1 in 2^26.
//     The agent allows MaxFailures wrong codes per FailureWindow, which puts a
//     forged code years of patient typing away.
//   - Single use. The agent remembers every (sequence, expiry) it has accepted
//     until that expiry passes, and refuses it a second time. Expiry is checked
//     against the device's own clock, so an exception lapses on time offline.
//   - Lifetime. A code cannot grant more than MaxLifetime (a week, the longest
//     time box) plus Skew from the device's present, whatever the bits say.
//
// What it does not do: a code cannot be withdrawn from a device that never
// comes back online before it expires. Revoking one early reaches the device
// with the next exceptions document (protocol.ExceptionGrants.RevokedCodes).
//
// Shared by the server (which mints) and the agent (which checks), so the two
// cannot disagree about the layout or the normalisation.
package exceptioncode

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Length is the number of significant characters in a code.
const Length = 12

// KeySize is the size of a tenant's exception key and of a device key.
const KeySize = 32

// Quantum is the resolution of a code's expiry. The server rounds down, so a
// code never runs longer than the time box an administrator chose.
const Quantum = 15 * time.Minute

// MaxLifetime is the longest a code may run: the longest time box offered.
const MaxLifetime = 7 * 24 * time.Hour

// Skew is how far ahead of the device's clock an expiry may still be beyond
// MaxLifetime: a server clock a little ahead of the device's must not make a
// week-long code unusable.
const Skew = 2 * time.Hour

// SeqModulus is how many distinct sequence numbers a code can carry. The
// server counts on per device; only the low bits are written.
const SeqModulus = 1 << seqBits

const (
	seqBits     = 12
	quarterBits = 14
	tagBits     = 34
)

// alphabet is Crockford's base32: no I, L, O or U, so a code read aloud
// cannot be mistyped into a different valid one.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	// ErrMalformed means the input is not shaped like a code at all.
	ErrMalformed = errors.New("exceptioncode: that is not an exception code")
	// ErrInvalid means the code is well formed but was not made for this
	// device, or for any policy it holds, or was mistyped.
	ErrInvalid = errors.New("exceptioncode: that code is not valid on this device")
	// ErrExpired means the code is genuine and its time is up.
	ErrExpired = errors.New("exceptioncode: that code has expired")
	// ErrTooLong means the code claims to run further ahead than any code
	// may, which only a broken or wildly wrong clock produces.
	ErrTooLong = errors.New("exceptioncode: that code runs longer than any exception may; check this device's clock")
)

// DeviceKey derives one device's code key from the tenant key. The server
// sends it to that device and to no other.
func DeviceKey(tenantKey []byte, deviceID string) []byte {
	mac := hmac.New(sha256.New, tenantKey)
	mac.Write([]byte("dssone-exception-device:v1\x00"))
	mac.Write([]byte(strings.ToLower(deviceID)))
	return mac.Sum(nil)
}

// ExpiryFor is the expiry a code minted at now for d carries: now plus d,
// rounded down to Quantum.
func ExpiryFor(now time.Time, d time.Duration) time.Time {
	return time.Unix(now.Add(d).Unix()/int64(Quantum/time.Second)*int64(Quantum/time.Second), 0).UTC()
}

// Mint returns the code for one device, policy, sequence number and expiry,
// formatted for a person. expires should come from ExpiryFor; anything finer
// than Quantum is dropped.
func Mint(deviceKey []byte, deviceID, policyID string, seq int64, expires time.Time) string {
	q := quarterOf(expires)
	s := uint64(seq) % SeqModulus
	tag := tagOf(deviceKey, deviceID, policyID, s, q)
	v := s<<(quarterBits+tagBits) | (uint64(q)%(1<<quarterBits))<<tagBits | tag
	return Format(encode(v))
}

// Claim is what a verified code grants.
type Claim struct {
	PolicyID string
	// Seq is the low bits of the sequence number, which is what the device
	// can know; together with Expires it identifies the code for single use.
	Seq     int
	Expires time.Time
}

// Key identifies the code for the single-use record and for revocation.
func (c Claim) Key() string { return CodeKey(c.Seq, c.Expires) }

// CodeKey is the identity of a code by its sequence number (any width; only
// the low bits count) and expiry.
func CodeKey(seq int, expires time.Time) string {
	return strconv.Itoa(seq%SeqModulus) + "@" + strconv.FormatInt(quarterOf(expires), 10)
}

// Verify checks a typed code against this device's key, trying each of the
// policies it holds, at the device's own time now.
//
// The tag is checked before the expiry, so ErrExpired is only ever said of a
// genuine code. Constant time in each comparison.
func Verify(deviceKey []byte, deviceID, typed string, policyIDs []string, now time.Time) (Claim, error) {
	if len(deviceKey) != KeySize {
		return Claim{}, ErrInvalid
	}
	norm, err := Normalize(typed)
	if err != nil {
		return Claim{}, err
	}
	v := decode(norm)
	seq := v >> (quarterBits + tagBits)
	low := int64((v >> tagBits) & (1<<quarterBits - 1))
	tag := v & (1<<tagBits - 1)

	q := nearest(quarterOf(now), low)
	expires := time.Unix(q*int64(Quantum/time.Second), 0).UTC()

	var want [8]byte
	binary.BigEndian.PutUint64(want[:], tag)
	var matched string
	for _, p := range policyIDs {
		var got [8]byte
		binary.BigEndian.PutUint64(got[:], tagOf(deviceKey, deviceID, p, seq, q))
		if hmac.Equal(got[:], want[:]) && matched == "" {
			matched = p
		}
	}
	if matched == "" {
		return Claim{}, ErrInvalid
	}
	claim := Claim{PolicyID: matched, Seq: int(seq), Expires: expires}
	switch {
	case !now.Before(expires):
		return claim, ErrExpired
	case expires.Sub(now) > MaxLifetime+Skew:
		return claim, ErrTooLong
	}
	return claim, nil
}

// Format groups a normalised code in fours: ABCD-EFGH-JKMN.
func Format(code string) string {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Normalize turns what a person typed into the canonical code: case folded,
// separators and spaces dropped, and the letters Crockford reads as digits
// (O as 0, I and L as 1) mapped.
func Normalize(typed string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			continue
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		}
		if !strings.ContainsRune(alphabet, r) {
			return "", ErrMalformed
		}
		b.WriteRune(r)
	}
	if b.Len() != Length {
		return "", ErrMalformed
	}
	return b.String(), nil
}

func quarterOf(t time.Time) int64 { return t.Unix() / int64(Quantum/time.Second) }

// nearest is the value congruent to low modulo 2^quarterBits closest to now.
func nearest(now, low int64) int64 {
	const m = 1 << quarterBits
	base := now - now%m + low
	switch {
	case base-now > m/2:
		base -= m
	case now-base > m/2:
		base += m
	}
	return base
}

func tagOf(key []byte, deviceID, policyID string, seq uint64, quarter int64) uint64 {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dssone-exception-code:v1\x00"))
	mac.Write([]byte(strings.ToLower(deviceID)))
	mac.Write([]byte{0})
	mac.Write([]byte(strings.ToLower(policyID)))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatUint(seq, 10)))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatInt(quarter, 10)))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8]) >> (64 - tagBits)
}

func encode(v uint64) string {
	var out [Length]byte
	for i := Length - 1; i >= 0; i-- {
		out[i] = alphabet[v&31]
		v >>= 5
	}
	return string(out[:])
}

func decode(code string) uint64 {
	var v uint64
	for _, r := range code {
		v = v<<5 | uint64(strings.IndexRune(alphabet, r))
	}
	return v
}
