package cloud

import (
	"context"
	"net/http"

	"golang.org/x/oauth2"
)

// withClient makes the oauth2 package fetch tokens with c (its timeout and
// redirect rule) rather than http.DefaultClient.
func withClient(ctx context.Context, c *http.Client) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, c)
}
