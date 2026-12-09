package api

import (
	"errors"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/namepage"
)

// readFailure is what a failed connector read is recorded and answered as.
// The connector packages' own errors (a response that was not a name list, a
// cursor that could not be used, a loop) are written for an administrator and
// say what to fix; a transport error from the HTTP client can carry
// addresses and resolver detail, so it is reported generically.
func readFailure(err error) string {
	if errors.Is(err, namepage.ErrLoop) {
		return "the read failed: " + err.Error()
	}
	msg := err.Error()
	for _, prefix := range []string{"vectors: ", "saas: ", "images: ", "cloud: ", "hr: ", "secrets: ", "indexed: ", "the list "} {
		if strings.HasPrefix(msg, prefix) {
			return msg
		}
	}
	return "the read failed"
}
