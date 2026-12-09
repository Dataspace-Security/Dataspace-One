package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
)

func TestGoldenImagePrepareAndLoad(t *testing.T) {
	dir := t.TempDir()
	if err := prepareGoldenImage(dir, "", "tok", false, "", goldenInstance{}); err == nil {
		t.Fatal("prepared without a server")
	}
	if err := prepareGoldenImage(dir, "https://dlp.example:8443", "dsdlp_ent_x", false, "", goldenInstance{}); err != nil {
		t.Fatal(err)
	}
	g, ok := loadGolden(dir)
	here, _ := collectors.MachineID()
	if !ok || g.Server != "https://dlp.example:8443" || g.TemplateMachineID != here {
		t.Fatalf("loaded %+v %v", g, ok)
	}
	if fi, err := os.Stat(goldenPath(dir)); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the pending enrolment holds a token and must be private: %v %v", fi.Mode(), err)
	}
}

// The template recognises itself and never enrols; it waits, as a running
// service, until stopped, and the pending enrolment stays for the copies.
func TestTheGoldenTemplateDoesNotEnrol(t *testing.T) {
	dir := t.TempDir()
	if err := prepareGoldenImage(dir, "https://127.0.0.1:1", "dsdlp_ent_x", false, "", goldenInstance{}); err != nil {
		t.Fatal(err)
	}
	g, _ := loadGolden(dir)
	old := goldenRetry
	goldenRetry = 10 * time.Millisecond
	t.Cleanup(func() { goldenRetry = old })

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := enrollFromGoldenImage(ctx, dir, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("template: %v", err)
	}
	if _, ok := loadGolden(dir); !ok {
		t.Fatal("the template removed the copies' pending enrolment")
	}
}

// A copy that cannot reach the control plane keeps the pending enrolment and
// keeps trying.
func TestAGoldenCopyRetriesUntilItEnrols(t *testing.T) {
	dir := t.TempDir()
	g := goldenEnrollment{Server: "https://127.0.0.1:1", Token: "dsdlp_ent_x", TemplateMachineID: "some-other-machine"}
	old := goldenRetry
	goldenRetry = 10 * time.Millisecond
	t.Cleanup(func() { goldenRetry = old })
	if err := prepareGoldenImage(dir, g.Server, g.Token, false, "", goldenInstance{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := enrollFromGoldenImage(ctx, dir, g, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("enrolled against nothing")
	}
	if _, ok := loadGolden(dir); !ok {
		t.Fatal("a failed enrolment removed the pending enrolment")
	}
}
