package metrics

import (
	"encoding/json"
	"net/http"
	"strings"
)

// TokenAuthMiddleware returns an http.Handler middleware that requires a
// bearer token when token is non-empty. When token is empty, the middleware
// is a pass-through and metrics remain unauthenticated.
//
// The expected header is:
//
//	Authorization: Bearer <token>
//
// A missing or wrong token produces 401 with a JSON body:
//
//	{"error":"invalid token","request_id":""}
func TokenAuthMiddleware(token string) func(http.Handler) http.Handler {
	if token == "" {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := r.Header.Get("Authorization")
			if !strings.HasPrefix(hdr, "Bearer ") || len(hdr) <= 7 || hdr[7:] != token {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "invalid token",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
