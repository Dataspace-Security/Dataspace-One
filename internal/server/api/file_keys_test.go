package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/filecrypt"
)

func recoverReq(t *testing.T, f *opsFixture, token, reason string, file []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if reason != "" {
		mw.WriteField("reason", reason)
	}
	fw, _ := mw.CreateFormFile("file", "payroll.xlsx.dssenc")
	fw.Write(file)
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/encrypted-files/open", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestOwnerRecoversAnEncryptedFile(t *testing.T) {
	f := newOpsFixture(t)
	key := make([]byte, 32)
	rand.Read(key)
	sealed, err := f.sealer.Seal(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	row, err := f.env.DB.AddFileKey(t.Context(), f.tenantA.ID, sealed, "test")
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("salary,1234567\n")
	var enc bytes.Buffer
	if err := filecrypt.Encrypt(&enc, bytes.NewReader(plain), filecrypt.Key{ID: row.ID.String(), Key: key}, filecrypt.Header{Name: "payroll.xlsx"}); err != nil {
		t.Fatal(err)
	}

	if rec := recoverReq(t, f, "token-a", "investigation", enc.Bytes()); rec.Code != http.StatusForbidden {
		t.Errorf("admin recovery = %d", rec.Code)
	}
	if rec := recoverReq(t, f, "token-a-owner", "", enc.Bytes()); rec.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", rec.Code)
	}
	rec := recoverReq(t, f, "token-a-owner", "lost USB, user needs the file", enc.Bytes())
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), plain) ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "payroll.xlsx") {
		t.Fatalf("recover = %d %q", rec.Code, rec.Body)
	}
	bad := append([]byte{}, enc.Bytes()...)
	bad[len(bad)-1] ^= 1
	if rec := recoverReq(t, f, "token-a-owner", "check", bad); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("damaged = %d", rec.Code)
	}
	var foreign bytes.Buffer
	other := make([]byte, 32)
	rand.Read(other)
	filecrypt.Encrypt(&foreign, bytes.NewReader(plain), filecrypt.Key{ID: "elsewhere", Key: other}, filecrypt.Header{Name: "x"})
	if rec := recoverReq(t, f, "token-a-owner", "check", foreign.Bytes()); rec.Code != http.StatusConflict {
		t.Errorf("another workspace's file = %d", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "file.decrypt")); n != 1 {
		t.Errorf("recoveries audited %d times", n)
	}

	if rec := f.send(t, http.MethodPost, "/api/v1/file-keys/rotate", "token-a-owner", nil); rec.Code != http.StatusCreated {
		t.Fatalf("rotate = %d %s", rec.Code, rec.Body)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/file-keys", "token-a-owner", nil)
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), `"id"`) != 2 || strings.Contains(rec.Body.String(), `"key"`) {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	// Files under the older key still open after rotation.
	if rec := recoverReq(t, f, "token-a-owner", "after rotation", enc.Bytes()); rec.Code != http.StatusOK {
		t.Fatalf("old file after rotation = %d", rec.Code)
	}
}
