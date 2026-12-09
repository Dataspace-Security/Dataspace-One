package protocol

import (
	"testing"

	"github.com/google/uuid"
)

// The device and the server must derive the same authorization id for an
// executable, and it must be a well-formed RFC 4122 version 5 UUID (the
// exception_grants.policy_id column is a uuid).
func TestAppAuthorizationIDIsAVersion5UUID(t *testing.T) {
	sum := "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	got := AppAuthorizationID(sum)
	want := uuid.NewSHA1(uuid.UUID(appAuthNamespace), []byte("sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"))
	if got != want.String() {
		t.Fatalf("AppAuthorizationID = %s, want %s", got, want)
	}
	if AppAuthorizationID(sum) != AppAuthorizationID("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") {
		t.Fatal("the id must not depend on the hash's letter case")
	}
	if AppAuthorizationID(sum) == AppAuthorizationID("00"+sum[2:]) {
		t.Fatal("two executables must not share an id")
	}
}
