package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

func TestServerHealthProbes(t *testing.T) {
	old := listProcesses
	t.Cleanup(func() { listProcesses = old })
	listProcesses = func() ([]appcontrol.Proc, error) {
		return []appcontrol.Proc{{Exe: "/usr/sbin/nginx"}, {Exe: `C:\Program Files\Microsoft SQL Server\sqlservr.exe`}}, nil
	}
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer ok.Close()
	sick := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer sick.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sick.URL, http.StatusFound)
	}))
	defer redirect.Close()

	passed, detail := runHealth([]patchtypes.HealthCheck{
		{Type: "process_running", Name: "nginx"},
		{Type: "process_running", Name: "SQLSERVR"},
		{Type: "http_ok", Name: ok.URL + "/health"},
		{Type: "http_ok", Name: redirect.URL}, // 302 is an answer; not followed
	}, nil)
	if !passed {
		t.Fatalf("healthy checks failed: %s", detail)
	}
	passed, detail = runHealth([]patchtypes.HealthCheck{
		{Type: "process_running", Name: "postgres"},
		{Type: "http_ok", Name: sick.URL},
		{Type: "http_ok", Name: "http://example.com/"},
	}, nil)
	if passed || !strings.Contains(detail, "postgres not running") || !strings.Contains(detail, "503") ||
		!strings.Contains(detail, "probes this machine") {
		t.Fatalf("unhealthy = %v %s", passed, detail)
	}
}

// fakeDB answers like a database would, on a pipe.
func fakeDB(t *testing.T, answer func(c net.Conn)) {
	old := dial
	t.Cleanup(func() { dial = old })
	dial = func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); answer(b) }()
		return a, nil
	}
}

func TestDatabaseProbes(t *testing.T) {
	fakeDB(t, func(c net.Conn) {
		buf := make([]byte, 8)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("N"))
	})
	if err := dbConnect(context.Background(), "postgres://db1:5432"); err != nil {
		t.Fatalf("postgres: %v", err)
	}
	fakeDB(t, func(c net.Conn) { _, _ = c.Write([]byte{0x4a, 0, 0, 0, 10, '8', '.', '0'}) })
	if err := dbConnect(context.Background(), "mysql://db2"); err != nil {
		t.Fatalf("mysql: %v", err)
	}
	fakeDB(t, func(c net.Conn) {
		buf := make([]byte, 6)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
	})
	if err := dbConnect(context.Background(), "redis://cache:6379"); err != nil {
		t.Fatalf("redis: %v", err)
	}
	fakeDB(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")) })
	if err := dbConnect(context.Background(), "mysql://ssh-host:22"); err == nil {
		t.Fatal("an SSH server passed as MySQL")
	}
	if err := dbConnect(context.Background(), "postgres://user:pw@db1"); err == nil {
		t.Fatal("credentials accepted")
	}
}
