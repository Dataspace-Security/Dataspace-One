// Package enrolcode is the one string an administrator copies to enrol a
// machine: the address of the control plane's device listener and the
// enrolment token, together.
//
// Before this, enrolling took two values, -server and -token, and the console
// had to be told the address (-agent-url) just to print them side by side. A
// machine given only a token could not know where to go. The code carries both,
// so a command is "install -token <code>" and nothing else has to be typed,
// pushed to a fleet, or put in an imaging script next to the secret.
//
// It is a convenience, not a second credential. The token inside is the same
// secret as before, protected exactly as before (hashed at rest, capped, short
// lived, revocable); the code is no more sensitive than the token and no less.
// It is not encrypted, because the address is not a secret and the token must
// reach the agent in the clear anyway.
package enrolcode

import (
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// hostPattern is a DNS name or an address, with an optional port: enough to
// refuse a placeholder such as <control-plane> that url.Parse would let through.
var hostPattern = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$`)

// Prefix marks a code, and its format version. A raw token never begins with
// it, which is how an agent tells the two apart without being told.
const Prefix = "dsone1."

// TokenPrefix is what every enrolment token begins with.
const TokenPrefix = "dsdlp_ent_"

// sep separates the address from the token inside a code. A URL with no query
// or fragment cannot contain it unescaped, and a token never does.
const sep = "|"

var (
	// ErrNotACode means the value is a plain token, not a code.
	ErrNotACode = errors.New("enrolcode: not an enrolment code")
	// ErrMalformed means it began like a code but does not decode to an address
	// and a token. Almost always a truncated paste.
	ErrMalformed = errors.New("the enrolment code is damaged; copy it again in full")
)

// Encode joins the device listener address and a token into one code. It
// refuses an address that is not a bare http(s) origin, because a code is only
// useful if every machine that receives it can act on it as it stands.
func Encode(agentURL, token string) (string, error) {
	addr, err := normaliseAddress(agentURL)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(token, TokenPrefix) || strings.ContainsAny(token, sep+" \t\r\n") {
		return "", errors.New("enrolcode: not an enrolment token")
	}
	return Prefix + base64.RawURLEncoding.EncodeToString([]byte(addr+sep+token)), nil
}

// Decode splits a code back into its address and token. It returns
// ErrNotACode for a plain token and ErrMalformed for a damaged code.
func Decode(code string) (agentURL, token string, err error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, Prefix) {
		return "", "", ErrNotACode
	}
	raw, derr := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, Prefix))
	if derr != nil {
		return "", "", ErrMalformed
	}
	i := strings.LastIndex(string(raw), sep)
	if i < 0 {
		return "", "", ErrMalformed
	}
	addr, tok := string(raw[:i]), string(raw[i+1:])
	if _, aerr := normaliseAddress(addr); aerr != nil || !strings.HasPrefix(tok, TokenPrefix) {
		return "", "", ErrMalformed
	}
	return addr, tok, nil
}

// Resolve is what an agent calls with whatever it was given. A code supplies
// both halves; a plain token needs -server, as it always did. An explicit
// -server wins over the address in a code, so an operator can point one fleet's
// code at a different listener without minting new tokens.
func Resolve(server, tokenOrCode string) (resolvedServer, token string, err error) {
	tokenOrCode = strings.TrimSpace(tokenOrCode)
	addr, tok, derr := Decode(tokenOrCode)
	switch {
	case derr == nil:
		if strings.TrimSpace(server) != "" {
			addr = strings.TrimSpace(server)
		}
		return addr, tok, nil
	case errors.Is(derr, ErrNotACode):
		return strings.TrimSpace(server), tokenOrCode, nil
	default:
		return "", "", derr
	}
}

func normaliseAddress(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		!hostPattern.MatchString(u.Host) || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("enrolcode: the address must be https://host[:port] with no path")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}
