package protocol

import "testing"

func TestValidateHealthCheck(t *testing.T) {
	good := []HealthCheck{
		{Type: HealthServiceRunning, Name: "W3SVC"},
		{Type: HealthTCPListening, Name: "443"},
		{Type: HealthProcessRunning, Name: "sqlservr.exe"},
		{Type: HealthHTTPOK, Name: "https://localhost:8443/health"},
		{Type: HealthHTTPOK, Name: "http://[::1]/"},
		{Type: HealthDBConnect, Name: "postgres://db-1:5432"},
		{Type: HealthDBConnect, Name: "redis://cache"},
	}
	for _, c := range good {
		if err := ValidateHealthCheck(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []HealthCheck{
		{Type: HealthTCPListening, Name: "http"},
		{Type: HealthProcessRunning, Name: "/usr/sbin/nginx"},
		{Type: HealthHTTPOK, Name: "http://10.0.0.5/health"},
		{Type: HealthHTTPOK, Name: "ftp://localhost/"},
		{Type: HealthHTTPOK, Name: "http://user:pw@localhost/"},
		{Type: HealthDBConnect, Name: "oracle://db:1521"},
		{Type: HealthDBConnect, Name: "postgres://u:p@db:5432"},
		{Type: HealthDBConnect, Name: "postgres://db:5432/appdb"},
		{Type: "shell", Name: "rm -rf /"},
	}
	for _, c := range bad {
		if err := ValidateHealthCheck(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if kind, addr, err := ParseDBTarget("mysql://db-2"); err != nil || kind != "mysql" || addr != "db-2:3306" {
		t.Fatalf("default port: %s %s %v", kind, addr, err)
	}
}
